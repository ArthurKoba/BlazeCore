use std::net::{Ipv4Addr, Ipv6Addr};
use std::sync::Arc;
use std::time::SystemTime;

use async_trait::async_trait;
use aws_lc_rs::aead::{
    AES_128_GCM, Aad, BoundKey, CHACHA20_POLY1305, OpeningKey, SealingKey, UnboundKey,
};
use aws_lc_rs::cipher::{
    AES_128, EncryptingKey as CipherEncryptingKey, EncryptionContext, UnboundCipherKey,
};
use bytes::BytesMut;
use rand::{Rng, RngExt};
use shake::Shake128;
use shake::digest::{ExtendableOutput, Update};
use tokio::io::AsyncWriteExt;

use super::fnv1a::Fnv1aHasher;
use super::inbound_key::InboundKey;
use super::md5::{compute_md5, create_chacha_key};
use super::nonce::{SingleUseNonce, VmessNonceSequence};
use super::vmess_stream::{ReadHeaderInfo, VmessStream};
use crate::address::{Address, NetLocation, ResolvedLocation};
use crate::async_stream::{AsyncMessageStream, AsyncStream};
use crate::client_proxy_selector::ClientProxySelector;
use crate::h2mux::{MUX_DESTINATION_HOST, MUX_DESTINATION_PORT, handle_h2mux_session};
use crate::inbound_access::{AccessSession, InboundAccess, authenticated_setup};
use crate::resolver::Resolver;
use crate::routing::ingress::fixed::FixedUdpIngress;
use crate::routing::ingress::session::SessionUdpIngress;
use crate::stream_reader::StreamReader;
use crate::tcp::tcp_handler::{
    TcpClientHandler, TcpClientSetupResult, TcpServerHandler, TcpServerSetupResult,
};
use crate::util::{allocate_vec, write_all};
use crate::uuid_util::parse_uuid;
use crate::xudp::XudpMessageStream;

const TAG_LEN: usize = 16;
pub(super) const AUTH_ID_TIME_WINDOW_SECS: u64 = 120;

pub(super) fn unix_time_secs(time: SystemTime) -> std::io::Result<u64> {
    time.duration_since(SystemTime::UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .map_err(|_| std::io::Error::other("system clock is before the Unix epoch"))
}

fn random_auth_id_timestamp(clock: &crate::clock::RuntimeClock) -> std::io::Result<u64> {
    let now = unix_time_secs(clock.now()?)?;
    Ok(rand::rng().random_range(
        now.saturating_sub(AUTH_ID_TIME_WINDOW_SECS)..=now.saturating_add(AUTH_ID_TIME_WINDOW_SECS),
    ))
}

// VMess protocol command types
const COMMAND_TCP: u8 = 1;
const COMMAND_UDP: u8 = 2;
const COMMAND_MUX: u8 = 3; // MUX/XUDP mode

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum DataCipher {
    Any,
    Aes128Gcm,
    ChaCha20Poly1305,
    None,
}

impl TryFrom<&str> for DataCipher {
    type Error = std::io::Error;

    fn try_from(name: &str) -> Result<Self, Self::Error> {
        Ok(match name {
            "" | "any" => DataCipher::Any,
            "aes-128-gcm" => DataCipher::Aes128Gcm,
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => DataCipher::ChaCha20Poly1305,
            "none" => DataCipher::None,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("unsupported VMess cipher: {name}"),
                ));
            }
        })
    }
}

pub struct VmessTcpServerHandler {
    replay: Arc<super::Replay>,
    resources: Arc<crate::resources::ResourceScope>,
    data_cipher: DataCipher,
    authentication: VmessAuthentication,
    udp_enabled: bool,
    proxy_selector: Arc<ClientProxySelector>,
    fixed_udp: FixedUdpIngress,
    session_udp: SessionUdpIngress,
    resolver: Arc<dyn Resolver>,
    legacy_xudp_resolver: Option<Arc<dyn Resolver>>,
}

pub(crate) struct VmessRoutes {
    pub selector: Arc<ClientProxySelector>,
    pub fixed_udp: FixedUdpIngress,
    pub session_udp: SessionUdpIngress,
}

pub(crate) enum VmessAuthentication {
    Static(Box<InboundKey>),
    Managed(Arc<InboundAccess>),
}

impl VmessAuthentication {
    pub(crate) fn for_runtime(
        user_id: Option<&str>,
        managed: bool,
        resources: &crate::resources::ResourceScope,
    ) -> std::io::Result<Self> {
        match (user_id, managed) {
            (Some(user_id), false) => Ok(Self::Static(Box::new(InboundKey::new(&parse_uuid(
                user_id,
            )?)))),
            (None, true) => Ok(Self::Managed(resources.inbound_access().clone())),
            _ => Err(std::io::Error::other("invalid VMess authentication policy")),
        }
    }

    fn identify(
        &self,
        auth_id: [u8; 16],
        replay: &super::Replay,
    ) -> std::io::Result<([u8; 16], Option<AccessSession>)> {
        let (key, timestamp, session) = match self {
            Self::Static(key) => (key.instruction(), key.timestamp(auth_id)?, None),
            Self::Managed(access) => identify_managed(access, auth_id, replay.now()?)?,
        };
        replay.admit(key, auth_id, timestamp)?;
        Ok((key, session))
    }

    #[cfg(test)]
    fn static_timestamp(&self, auth_id: [u8; 16]) -> std::io::Result<u64> {
        let Self::Static(key) = self else {
            panic!("expected static test key")
        };
        key.timestamp(auth_id).map_err(Into::into)
    }
}

fn identify_managed(
    access: &InboundAccess,
    auth_id: [u8; 16],
    now: u64,
) -> std::io::Result<([u8; 16], u64, Option<AccessSession>)> {
    let (_permit, candidates) = access.vmess_candidates().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::WouldBlock,
            "VMess authentication is busy",
        )
    })?;
    for (digest, key) in candidates.iter() {
        if let Ok(timestamp) = key.timestamp(auth_id)
            && timestamp.abs_diff(now) <= AUTH_ID_TIME_WINDOW_SECS
            && let Some(session) = access.login(*digest)
        {
            return Ok((key.instruction(), timestamp, Some(session)));
        }
    }
    Err(std::io::Error::new(
        std::io::ErrorKind::PermissionDenied,
        "VMess admission denied",
    ))
}

impl std::fmt::Debug for VmessTcpServerHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpServerHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

impl VmessTcpServerHandler {
    #[cfg(test)]
    pub fn new(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        proxy_selector: Arc<ClientProxySelector>,
        resolver: Arc<dyn Resolver>,
        resources: &Arc<crate::resources::ResourceScope>,
    ) -> std::io::Result<Self> {
        let clock = Arc::default();
        let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        Self::with_replay(
            cipher_name,
            user_id,
            udp_enabled,
            VmessRoutes {
                fixed_udp: FixedUdpIngress::new(proxy_selector.clone()),
                session_udp: SessionUdpIngress::new(proxy_selector.clone()),
                selector: proxy_selector,
            },
            resolver,
            &factory,
            Arc::new(super::Replay::new(clock.clone())),
        )
    }

    #[cfg(test)]
    pub(crate) fn with_replay(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        routes: VmessRoutes,
        resolver: Arc<dyn Resolver>,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        replay: Arc<super::Replay>,
    ) -> std::io::Result<Self> {
        let authentication =
            VmessAuthentication::for_runtime(Some(user_id), false, factory.resources())?;
        Self::for_runtime(
            cipher_name,
            authentication,
            udp_enabled,
            routes,
            resolver,
            factory,
            replay,
        )
    }

    pub(crate) fn for_runtime(
        cipher_name: &str,
        authentication: VmessAuthentication,
        udp_enabled: bool,
        routes: VmessRoutes,
        resolver: Arc<dyn Resolver>,
        factory: &crate::tcp::chain_builder::ClientTransportFactory<'_>,
        replay: Arc<super::Replay>,
    ) -> std::io::Result<Self> {
        let VmessRoutes {
            selector: proxy_selector,
            fixed_udp,
            session_udp,
        } = routes;
        Ok(Self {
            resources: factory.resources().clone(),
            legacy_xudp_resolver: crate::xudp::legacy_resolver(
                udp_enabled,
                &proxy_selector,
                factory,
            ),
            replay,
            data_cipher: DataCipher::try_from(cipher_name)?,
            authentication,
            udp_enabled,
            proxy_selector,
            fixed_udp,
            session_udp,
            resolver,
        })
    }
}

#[async_trait]
impl TcpServerHandler for VmessTcpServerHandler {
    async fn setup_server_stream(
        &self,
        mut server_stream: Box<dyn AsyncStream>,
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut stream_reader = StreamReader::new_with_buffer_size(8192);

        let mut cert_hash = [0u8; 16];
        stream_reader
            .read_slice_into(&mut server_stream, &mut cert_hash)
            .await?;

        let (instruction_key, session) = self.authentication.identify(cert_hash, &self.replay)?;
        authenticated_setup(
            session,
            self.server_request(server_stream, stream_reader, cert_hash, instruction_key),
        )
        .await
    }
}

async fn open_request_header(
    mut server_stream: Box<dyn AsyncStream>,
    stream_reader: &mut StreamReader,
    cert_hash: [u8; 16],
    instruction_key: [u8; 16],
) -> std::io::Result<AeadHeaderReader> {
    let mut encrypted_payload_length = [0u8; 18];
    stream_reader
        .read_slice_into(&mut server_stream, &mut encrypted_payload_length)
        .await?;

    let mut nonce = [0u8; 8];
    stream_reader
        .read_slice_into(&mut server_stream, &mut nonce)
        .await?;

    let header_length_aead_key = super::sha2::kdf(
        &instruction_key,
        &[b"VMess Header AEAD Key_Length", &cert_hash, &nonce],
    );

    let header_length_nonce = super::sha2::kdf(
        &instruction_key,
        &[b"VMess Header AEAD Nonce_Length", &cert_hash, &nonce],
    );

    // TODO: don't unwrap
    let unbound_key = UnboundKey::new(&AES_128_GCM, &header_length_aead_key[0..16]).unwrap();

    let mut opening_key = OpeningKey::new(
        unbound_key,
        SingleUseNonce::new(&header_length_nonce[0..12]),
    );

    if opening_key
        .open_in_place(Aad::from(&cert_hash), &mut encrypted_payload_length)
        .is_err()
    {
        return Err(std::io::Error::other(
            "failed to open encrypted header length",
        ));
    }

    let payload_length = u16::from_be_bytes(encrypted_payload_length[0..2].try_into().unwrap());

    let header_aead_key = super::sha2::kdf(
        &instruction_key,
        &[b"VMess Header AEAD Key", &cert_hash, &nonce],
    );

    let header_nonce = super::sha2::kdf(
        &instruction_key,
        &[b"VMess Header AEAD Nonce", &cert_hash, &nonce],
    );

    let mut encrypted_header = allocate_vec(payload_length as usize + TAG_LEN);

    stream_reader
        .read_slice_into(&mut server_stream, &mut encrypted_header)
        .await?;

    // TODO: don't unwrap
    let unbound_key = UnboundKey::new(&AES_128_GCM, &header_aead_key[0..16]).unwrap();

    let mut opening_key = OpeningKey::new(unbound_key, SingleUseNonce::new(&header_nonce[0..12]));

    if opening_key
        .open_in_place(Aad::from(&cert_hash), &mut encrypted_header)
        .is_err()
    {
        return Err(std::io::Error::other("failed to open encrypted header"));
    }

    encrypted_header.truncate(payload_length as usize);
    Ok(AeadHeaderReader {
        server_stream,
        decrypted_header: encrypted_header,
        cursor: 0,
    })
}

impl VmessTcpServerHandler {
    async fn server_request(
        &self,
        server_stream: Box<dyn AsyncStream>,
        mut stream_reader: StreamReader,
        cert_hash: [u8; 16],
        instruction_key: [u8; 16],
    ) -> std::io::Result<TcpServerSetupResult> {
        let mut header_reader = open_request_header(
            server_stream,
            &mut stream_reader,
            cert_hash,
            instruction_key,
        )
        .await?;

        let mut fnv_hasher = Fnv1aHasher::new();

        // Read fixed 38-byte header first
        let mut fixed_header = [0u8; 38];
        header_reader.read_slice_into(&mut fixed_header)?;
        fnv_hasher.write(&fixed_header);

        if fixed_header[0] != 1 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Invalid version {}", fixed_header[0]),
            ));
        }

        let command = fixed_header[37];

        log::info!("VMess command: {}", command);

        // For MUX/XUDP command (0x03), there is NO destination in the VMess header
        // Destinations come in XUDP frames themselves
        let remote_location = if command == COMMAND_MUX {
            // Use a placeholder address for XUDP - actual destinations come from XUDP frames
            log::info!(
                "VMess MUX/XUDP: No destination in VMess header (destinations come in XUDP frames)"
            );
            NetLocation::new(Address::Ipv4(Ipv4Addr::new(0, 0, 0, 0)), 0)
        } else {
            // For TCP/UDP commands, read port (2 bytes) and address
            let mut port_and_addr_type = [0u8; 3];
            header_reader.read_slice_into(&mut port_and_addr_type)?;
            fnv_hasher.write(&port_and_addr_type);

            let port = u16::from_be_bytes(port_and_addr_type[0..2].try_into().unwrap());

            match port_and_addr_type[2] {
                1 => {
                    // 4 byte ipv4 address
                    let mut address_bytes = [0u8; 4];
                    header_reader.read_slice_into(&mut address_bytes)?;
                    fnv_hasher.write(&address_bytes);

                    let v4addr = Ipv4Addr::new(
                        address_bytes[0],
                        address_bytes[1],
                        address_bytes[2],
                        address_bytes[3],
                    );
                    NetLocation::new(Address::Ipv4(v4addr), port)
                }
                2 => {
                    // domain name
                    let mut domain_name_len = [0u8; 1];
                    header_reader.read_slice_into(&mut domain_name_len)?;
                    fnv_hasher.write(&domain_name_len);

                    let mut domain_name_bytes = allocate_vec(domain_name_len[0] as usize);
                    header_reader.read_slice_into(&mut domain_name_bytes)?;
                    fnv_hasher.write(&domain_name_bytes);

                    let address_str = match std::str::from_utf8(&domain_name_bytes) {
                        Ok(s) => s,
                        Err(e) => {
                            return Err(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("Failed to decode address: {e}"),
                            ));
                        }
                    };

                    // Although this is supposed to be a hostname, some clients will pass
                    // ipv4 and ipv6 addresses as well, so parse it rather than directly
                    // using Address:Hostname enum.
                    NetLocation::new(crate::address::parse_address(address_str)?, port)
                }
                3 => {
                    // 16 byte ipv6 address
                    let mut address_bytes = [0u8; 16];
                    header_reader.read_slice_into(&mut address_bytes)?;
                    fnv_hasher.write(&address_bytes);

                    let v6addr = Ipv6Addr::new(
                        u16::from_be_bytes(address_bytes[0..2].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[2..4].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[4..6].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[6..8].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[8..10].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[10..12].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[12..14].try_into().unwrap()),
                        u16::from_be_bytes(address_bytes[14..16].try_into().unwrap()),
                    );

                    NetLocation::new(Address::Ipv6(v6addr), port)
                }
                invalid_type => {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Invalid address type: {invalid_type}"),
                    ));
                }
            }
        };

        let margin_len: u8 = fixed_header[35] >> 4;
        log::debug!("VMess margin_len: {}, command: {}", margin_len, command);
        if margin_len > 0 {
            let mut margin_bytes = allocate_vec(margin_len as usize).into_boxed_slice();
            header_reader.read_slice_into(&mut margin_bytes)?;
            fnv_hasher.write(&margin_bytes);
        }

        let mut check_bytes = [0u8; 4];
        header_reader.read_slice_into(&mut check_bytes)?;

        let expected_check_value = u32::from_be_bytes(check_bytes[0..4].try_into().unwrap());
        let actual_check_value = fnv_hasher.finish();
        if expected_check_value != actual_check_value {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Bad VMess header checksum",
            ));
        }

        let server_stream = header_reader.into_stream();

        let data_encryption_iv: &[u8] = &fixed_header[1..17];
        let data_encryption_key: &[u8] = &fixed_header[17..33];
        let response_authentication_v = fixed_header[33];
        let option = fixed_header[34];

        if option & 0x01 != 0x01 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Standard format data stream was not requested",
            ));
        }

        if option & 0x10 == 0x10 {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Auth length option is not supported",
            ));
        }

        let enable_chunk_masking = option & 0x04 == 0x04;
        let enable_global_padding = option & 0x08 == 0x08;

        if enable_global_padding && !enable_chunk_masking {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Global padding cannot be enabled without chunk masking",
            ));
        }

        // the developer docs have incorrect values for the data type,
        // see headers.pb.go in v2ray-core for the correct values.
        let requested_data_cipher = match fixed_header[35] & 0b1111 {
            1 => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "Unsupported aes-128-cfb data cipher requested",
                ));
            }
            3 => DataCipher::Aes128Gcm,
            4 => DataCipher::ChaCha20Poly1305,
            5 => DataCipher::None,
            unknown_cipher_type => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Unknown requested cipher: {unknown_cipher_type}"),
                ));
            }
        };

        if self.data_cipher != DataCipher::Any && requested_data_cipher != self.data_cipher {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!(
                    "Server only allows {:?} but client requested {:?}",
                    self.data_cipher, requested_data_cipher
                ),
            ));
        }

        let response_header: [u8; 4] = [
            response_authentication_v,
            0, // option
            0, // command
            0, // command length
        ];

        // AEAD mode only - use SHA256 for response header keys
        let mut truncated_iv = [0u8; 16];
        let mut truncated_key = [0u8; 16];
        truncated_iv.copy_from_slice(&super::sha2::compute_sha256(data_encryption_iv)[0..16]);
        truncated_key.copy_from_slice(&super::sha2::compute_sha256(data_encryption_key)[0..16]);
        let response_header_iv = truncated_iv;
        let response_header_key = truncated_key;

        let unbound_keys = match requested_data_cipher {
            // TODO: stop unwrapping
            DataCipher::Aes128Gcm => {
                // key is 16 bytes
                Some((
                    UnboundKey::new(&AES_128_GCM, data_encryption_key).unwrap(),
                    UnboundKey::new(&AES_128_GCM, &response_header_key).unwrap(),
                ))
            }
            DataCipher::ChaCha20Poly1305 => {
                // key is 32 bytes
                Some((
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(data_encryption_key))
                        .unwrap(),
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(&response_header_key))
                        .unwrap(),
                ))
            }
            DataCipher::None => None,
            DataCipher::Any => unreachable!(),
        };

        let data_keys = if let Some((unbound_opening_key, unbound_sealing_key)) = unbound_keys {
            let opening_key = OpeningKey::new(
                unbound_opening_key,
                VmessNonceSequence::new(data_encryption_iv),
            );
            let sealing_key = SealingKey::new(
                unbound_sealing_key,
                VmessNonceSequence::new(&response_header_iv),
            );
            Some((opening_key, sealing_key))
        } else {
            None
        };

        let (read_length_shake_reader, write_length_shake_reader) = if enable_chunk_masking {
            let mut request_hasher = Shake128::default();
            request_hasher.update(data_encryption_iv);
            let request_reader = request_hasher.finalize_xof();

            let mut response_hasher = Shake128::default();
            response_hasher.update(&response_header_iv);
            let response_reader = response_hasher.finalize_xof();

            (Some(request_reader), Some(response_reader))
        } else {
            (None, None)
        };

        // store the response header as prefix bytes to read when we are streaming.
        // writing the response header immediately without reading causes Surge to fail with
        // "Got short header" error.
        // AEAD mode only
        let response_header_length_aead_key =
            super::sha2::kdf(&response_header_key, &[b"AEAD Resp Header Len Key"]);
        let response_header_length_nonce =
            super::sha2::kdf(&response_header_iv, &[b"AEAD Resp Header Len IV"]);

        let mut encrypted_response_header = [0u8; 2 + TAG_LEN + 4 + TAG_LEN];

        // we know the size of response_header already.
        encrypted_response_header[1] = 4;

        // TODO: don't unwrap
        let unbound_key =
            UnboundKey::new(&AES_128_GCM, &response_header_length_aead_key[0..16]).unwrap();
        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_length_nonce[0..12]),
        );
        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::empty(), &mut encrypted_response_header[0..2])
            .unwrap();
        encrypted_response_header[2..2 + TAG_LEN].copy_from_slice(tag.as_ref());

        let response_header_aead_key =
            super::sha2::kdf(&response_header_key, &[b"AEAD Resp Header Key"]);
        let response_header_nonce =
            super::sha2::kdf(&response_header_iv, &[b"AEAD Resp Header IV"]);
        let unbound_key = UnboundKey::new(&AES_128_GCM, &response_header_aead_key[0..16]).unwrap();
        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&response_header_nonce[0..12]),
        );

        encrypted_response_header[2 + TAG_LEN..2 + TAG_LEN + 4].copy_from_slice(&response_header);

        let tag = sealing_key
            .seal_in_place_separate_tag(
                Aad::empty(),
                &mut encrypted_response_header[2 + TAG_LEN..2 + TAG_LEN + 4],
            )
            .unwrap();
        encrypted_response_header[2 + TAG_LEN + 4..].copy_from_slice(tag.as_ref());

        let prefix_bytes = BytesMut::from(&encrypted_response_header[..]);

        match command {
            COMMAND_TCP => {
                // Check for h2mux magic destination
                if let Address::Hostname(host) = remote_location.address()
                    && host == MUX_DESTINATION_HOST
                    && remote_location.port() == MUX_DESTINATION_PORT
                {
                    // Create VMess stream with response header for h2mux
                    let mut vmess_stream = VmessStream::new(
                        server_stream,
                        false,
                        data_keys,
                        read_length_shake_reader,
                        write_length_shake_reader,
                        enable_global_padding,
                        Some(prefix_bytes),
                        None,
                    );

                    let unparsed_data = stream_reader.unparsed_data();
                    if !unparsed_data.is_empty() {
                        vmess_stream.feed_initial_read_data(unparsed_data)?;
                    }

                    let proxy_selector = self.proxy_selector.clone();
                    let resolver = self.resolver.clone();
                    let udp_enabled = self.udp_enabled;
                    let resources = self.resources.clone();

                    return Ok(TcpServerSetupResult::Session(Box::pin(async move {
                        if let Err(e) = handle_h2mux_session(
                            Box::new(vmess_stream),
                            None, // initial data already fed to vmess_stream
                            udp_enabled,
                            proxy_selector,
                            resolver,
                            &resources,
                        )
                        .await
                        {
                            log::debug!("VMess h2mux session ended: {}", e);
                        }
                    })));
                }

                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    false, // is_udp = false
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                let server_stream = Box::new(vmess_stream);

                Ok(TcpServerSetupResult::TcpForward {
                    remote_location,
                    stream: server_stream,
                    // Wait until there is data to send the response header.
                    need_initial_flush: false,
                    connection_success_response: None,
                    connection_failure_response: None,
                    initial_remote_data: None,
                    ingress: (self.proxy_selector.clone()).into(),
                })
            }
            COMMAND_UDP => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "UDP not enabled",
                    ));
                }

                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    true, // is_udp = true
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                let server_stream = Box::new(vmess_stream);

                Ok(TcpServerSetupResult::FixedUdp {
                    remote_location,
                    stream: server_stream,
                    need_initial_flush: false,
                    ingress: self.fixed_udp.clone(),
                })
            }
            COMMAND_MUX => {
                if !self.udp_enabled {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "MUX/XUDP requires UDP to be enabled",
                    ));
                }

                // For XUDP mode, use is_udp=false since XUDP wraps the stream
                let mut vmess_stream = VmessStream::new(
                    server_stream,
                    false, // XUDP handles UDP multiplexing, VmessStream sees it as TCP-like
                    data_keys,
                    read_length_shake_reader,
                    write_length_shake_reader,
                    enable_global_padding,
                    Some(prefix_bytes),
                    None,
                );

                let unparsed_data = stream_reader.unparsed_data();
                if !unparsed_data.is_empty() {
                    vmess_stream.feed_initial_read_data(unparsed_data)?;
                }

                // Wrap VmessStream with XudpMessageStream for session multiplexing
                let xudp_stream = XudpMessageStream::new(Box::new(vmess_stream))
                    .with_legacy_resolution(self.legacy_xudp_resolver.clone());

                // No unparsed data to feed since VmessStream already consumed it
                // (XUDP framing starts after VMess header)

                Ok(TcpServerSetupResult::SessionBasedUdp {
                    stream: Box::new(xudp_stream),
                    need_initial_flush: false,
                    ingress: self.session_udp.clone(),
                })
            }
            unknown_protocol_type => Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                format!("Unknown requested protocol: {unknown_protocol_type}"),
            )),
        }
    }
}

struct AeadHeaderReader {
    server_stream: Box<dyn AsyncStream>,
    decrypted_header: Vec<u8>,
    cursor: usize,
}

impl AeadHeaderReader {
    fn read_slice_into(&mut self, data: &mut [u8]) -> std::io::Result<()> {
        let len = data.len();
        let chunk = self
            .decrypted_header
            .get(self.cursor..)
            .and_then(|remaining| remaining.get(..len))
            .ok_or_else(|| {
                std::io::Error::new(std::io::ErrorKind::UnexpectedEof, "truncated VMess header")
            })?;
        data.copy_from_slice(chunk);
        self.cursor += len;
        Ok(())
    }

    fn into_stream(self) -> Box<dyn AsyncStream> {
        self.server_stream
    }
}

pub struct VmessTcpClientHandler {
    clock: Arc<crate::clock::RuntimeClock>,
    data_cipher: DataCipher,
    instruction_key: [u8; 16],
    aead_encrypting_key: CipherEncryptingKey,
    udp_enabled: bool,
}

impl std::fmt::Debug for VmessTcpClientHandler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("VmessTcpClientHandler")
            .field("data_cipher", &self.data_cipher)
            .field("udp_enabled", &self.udp_enabled)
            .finish_non_exhaustive()
    }
}

impl VmessTcpClientHandler {
    #[cfg(test)]
    pub fn new(cipher_name: &str, user_id: &str, udp_enabled: bool) -> std::io::Result<Self> {
        Self::with_clock(
            cipher_name,
            user_id,
            udp_enabled,
            Arc::new(crate::clock::RuntimeClock::default()),
        )
    }

    pub(crate) fn with_clock(
        cipher_name: &str,
        user_id: &str,
        udp_enabled: bool,
        clock: Arc<crate::clock::RuntimeClock>,
    ) -> std::io::Result<Self> {
        let mut user_id_bytes = parse_uuid(user_id)?;
        user_id_bytes.extend(b"c48619fe-8f02-49e0-b9e9-edf763e17e21");
        let instruction_key: [u8; 16] = compute_md5(&user_id_bytes);

        let derived_key = super::sha2::kdf(&instruction_key, &[b"AES Auth ID Encryption"]);
        let unbound_key = UnboundCipherKey::new(&AES_128, &derived_key[0..16]).unwrap();
        let aead_encrypting_key = CipherEncryptingKey::ecb(unbound_key).unwrap();

        Ok(Self {
            clock,
            data_cipher: DataCipher::try_from(cipher_name)?,
            aead_encrypting_key,
            instruction_key,
            udp_enabled,
        })
    }
}

#[async_trait]
impl TcpClientHandler for VmessTcpClientHandler {
    async fn setup_client_tcp_stream(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: ResolvedLocation,
    ) -> std::io::Result<TcpClientSetupResult> {
        // AEAD allows 120 second delta from the current time.
        // See authid.go in v2ray-core.
        let time_secs = random_auth_id_timestamp(&self.clock)?;

        let mut aead_bytes = [0u8; 16];
        let time_bytes = time_secs.to_be_bytes();
        aead_bytes[0..8].copy_from_slice(&time_bytes);

        rand::rng().fill_bytes(&mut aead_bytes[8..12]);

        let checksum_value = super::crc32::crc32c(&aead_bytes[0..12]);
        let checksum = checksum_value.to_be_bytes();
        aead_bytes[12..16].copy_from_slice(&checksum);

        self.aead_encrypting_key
            .less_safe_encrypt(&mut aead_bytes, EncryptionContext::None)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AEAD auth ID encryption failed",
                )
            })?;

        let cert_hash = aead_bytes;

        // max length of encrypted header:
        // 41 (instructions up to addr type) + 256 (max domain name length 255 + 1 length byte) +
        // 15 (max margin length, 4 bits) + 4 (fnv1a hash) = 316 + TAG_LEN
        let mut header_bytes = [0u8; 316 + TAG_LEN];

        header_bytes[0] = 1;

        // this fills:
        // - data encryption iv (16 bytes)
        // - data encryption key (16 bytes)
        // - response authentication v (1 byte)
        rand::rng().fill_bytes(&mut header_bytes[1..34]);

        let data_encryption_iv: &[u8] = &header_bytes[1..17];
        let data_encryption_key: &[u8] = &header_bytes[17..33];
        let response_authentication_v = header_bytes[33];

        // construct everything where we need data_encryption_iv and data_encryption_key now,
        // because instructions_to_addr_type will be encrypted once it's filled.
        // AEAD mode only - use SHA256 for response header keys
        let mut truncated_iv = [0u8; 16];
        let mut truncated_key = [0u8; 16];
        truncated_iv.copy_from_slice(&super::sha2::compute_sha256(data_encryption_iv)[0..16]);
        truncated_key.copy_from_slice(&super::sha2::compute_sha256(data_encryption_key)[0..16]);
        let response_header_iv = truncated_iv;
        let response_header_key = truncated_key;

        let (read_length_shake_reader, write_length_shake_reader) = {
            let mut request_hasher = Shake128::default();
            request_hasher.update(data_encryption_iv);
            let request_reader = request_hasher.finalize_xof();

            let mut response_hasher = Shake128::default();
            response_hasher.update(&response_header_iv);
            let response_reader = response_hasher.finalize_xof();

            (Some(response_reader), Some(request_reader))
        };

        let (encryption_method, unbound_keys) = match self.data_cipher {
            DataCipher::Aes128Gcm => {
                // key is 16 bytes
                (
                    3u8,
                    Some((
                        UnboundKey::new(&AES_128_GCM, &response_header_key).unwrap(),
                        UnboundKey::new(&AES_128_GCM, data_encryption_key).unwrap(),
                    )),
                )
            }
            DataCipher::ChaCha20Poly1305 | DataCipher::Any => {
                // default to chacha.
                // key is 32 bytes
                (
                    4u8,
                    Some((
                        UnboundKey::new(
                            &CHACHA20_POLY1305,
                            &create_chacha_key(&response_header_key),
                        )
                        .unwrap(),
                        UnboundKey::new(
                            &CHACHA20_POLY1305,
                            &create_chacha_key(data_encryption_key),
                        )
                        .unwrap(),
                    )),
                )
            }
            DataCipher::None => (5u8, None),
        };

        let data_keys = if let Some((unbound_opening_key, unbound_sealing_key)) = unbound_keys {
            let opening_key = OpeningKey::new(
                unbound_opening_key,
                VmessNonceSequence::new(&response_header_iv),
            );
            let sealing_key = SealingKey::new(
                unbound_sealing_key,
                VmessNonceSequence::new(data_encryption_iv),
            );
            Some((opening_key, sealing_key))
        } else {
            None
        };

        // continue filling out other parts of instructions_to_addr_type.

        // set options, standard format data stream and metadata obfuscation
        header_bytes[34] = 0x01 | 0x04;

        // only 4 bits, generate this now before our first await.
        let margin_len: u8 = rand::random::<u8>() & 0xf;
        header_bytes[35] = (margin_len << 4) | encryption_method;

        // specify tcp protocol
        header_bytes[37] = 1;

        let (remote_address, remote_port) = remote_location.into_location().unwrap_components();

        header_bytes[38] = (remote_port >> 8) as u8;
        header_bytes[39] = (remote_port & 0xff) as u8;

        let mut cursor = match remote_address {
            Address::Ipv4(v4addr) => {
                header_bytes[40] = 1;
                header_bytes[41..45].copy_from_slice(&v4addr.octets());
                45
            }
            Address::Ipv6(v6addr) => {
                header_bytes[40] = 3;
                header_bytes[41..57].copy_from_slice(&v6addr.octets());
                57
            }
            Address::Hostname(hostname) => {
                if hostname.len() > 255 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Hostname is too long: {hostname}"),
                    ));
                }
                header_bytes[40] = 2;
                header_bytes[41] = hostname.len() as u8;
                header_bytes[42..42 + hostname.len()].copy_from_slice(hostname.as_bytes());
                42 + hostname.len()
            }
        };

        if margin_len > 0 {
            rand::rng().fill_bytes(&mut header_bytes[cursor..cursor + margin_len as usize]);
            cursor += margin_len as usize;
        }

        let mut fnv_hasher = Fnv1aHasher::new();
        fnv_hasher.write(&header_bytes[0..cursor]);
        let check_bytes = fnv_hasher.finish().to_be_bytes();
        header_bytes[cursor..cursor + 4].copy_from_slice(&check_bytes);
        cursor += 4;

        // AEAD mode only
        let mut encrypted_payload_length = [0u8; 18];
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);

        let header_length_aead_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key_Length", &cert_hash, &nonce],
        );

        let header_length_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce_Length", &cert_hash, &nonce],
        );

        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_length_aead_key[0..16]).unwrap();

        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&header_length_nonce[0..12]),
        );

        encrypted_payload_length[0] = (cursor >> 8) as u8;
        encrypted_payload_length[1] = (cursor & 0xff) as u8;

        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::from(&cert_hash), &mut encrypted_payload_length[0..2])
            .unwrap();

        encrypted_payload_length[2..].copy_from_slice(tag.as_ref());

        let header_aead_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key", &cert_hash, &nonce],
        );

        let header_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce", &cert_hash, &nonce],
        );

        // TODO: don't unwrap
        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_aead_key[0..16]).unwrap();
        let mut sealing_key =
            SealingKey::new(unbound_key, SingleUseNonce::new(&header_nonce[0..12]));
        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::from(&cert_hash), &mut header_bytes[0..cursor])
            .unwrap();

        header_bytes[cursor..cursor + TAG_LEN].copy_from_slice(tag.as_ref());
        cursor += TAG_LEN;

        // Build complete AEAD request in a single buffer to avoid multiple writes as some
        // servers expect to read the entire header in one shot
        let total_len = 16 + 18 + 8 + cursor;
        let mut complete_request = Vec::with_capacity(total_len);
        complete_request.extend_from_slice(&cert_hash);
        complete_request.extend_from_slice(&encrypted_payload_length);
        complete_request.extend_from_slice(&nonce);
        complete_request.extend_from_slice(&header_bytes[0..cursor]);

        write_all(&mut client_stream, &complete_request).await?;

        // Flush the entire request.
        client_stream.flush().await?;

        // Info for reading the server response, which arrives along with the initial data.
        // Always AEAD mode
        let read_header_info = ReadHeaderInfo {
            response_header_key,
            response_header_iv,
            response_authentication_v,
        };

        let client_stream = Box::new(VmessStream::new(
            client_stream,
            false,
            data_keys,
            read_length_shake_reader,
            write_length_shake_reader,
            false,
            None,
            Some(read_header_info),
        ));

        Ok(TcpClientSetupResult {
            client_stream,
            early_data: None,
        })
    }

    fn supports_udp_over_tcp(&self) -> bool {
        self.udp_enabled // VMess supports UDP-over-TCP tunneling when enabled
    }

    async fn setup_client_udp_bidirectional(
        &self,
        client_stream: Box<dyn AsyncStream>,
        target: ResolvedLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        // VMess single-target UDP mode: Send VMess header with COMMAND_UDP (2)
        // and destination address. Uses VmessStream with is_udp=true.
        self.setup_udp_stream_impl(client_stream, target.into_location())
            .await
    }
}

impl VmessTcpClientHandler {
    /// Setup UDP stream for VMess single-target bidirectional UDP mode.
    /// Sends VMess header with COMMAND_UDP (2) and the destination address.
    async fn setup_udp_stream_impl(
        &self,
        mut client_stream: Box<dyn AsyncStream>,
        remote_location: NetLocation,
    ) -> std::io::Result<Box<dyn AsyncMessageStream>> {
        // VMess single-target UDP mode: Send VMess header with COMMAND_UDP (2).
        // Same as TCP setup but with command=2 and is_udp=true for VmessStream.

        // AEAD allows 120 second delta from the current time.
        let time_secs = random_auth_id_timestamp(&self.clock)?;

        let mut aead_bytes = [0u8; 16];
        let time_bytes = time_secs.to_be_bytes();
        aead_bytes[0..8].copy_from_slice(&time_bytes);

        rand::rng().fill_bytes(&mut aead_bytes[8..12]);

        let checksum_value = super::crc32::crc32c(&aead_bytes[0..12]);
        let checksum = checksum_value.to_be_bytes();
        aead_bytes[12..16].copy_from_slice(&checksum);

        self.aead_encrypting_key
            .less_safe_encrypt(&mut aead_bytes, EncryptionContext::None)
            .map_err(|_| {
                std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    "AEAD auth ID encryption failed",
                )
            })?;

        let cert_hash = aead_bytes;

        // max length of encrypted header (same as TCP):
        // 41 (instructions up to addr type) + 256 (max domain name length) +
        // 15 (max margin length) + 4 (fnv1a hash) = 316 + TAG_LEN
        let mut header_bytes = [0u8; 316 + TAG_LEN];

        header_bytes[0] = 1; // version

        // Fill encryption keys and response auth:
        // - data encryption iv (16 bytes)
        // - data encryption key (16 bytes)
        // - response authentication v (1 byte)
        rand::rng().fill_bytes(&mut header_bytes[1..34]);

        let data_encryption_iv: &[u8] = &header_bytes[1..17];
        let data_encryption_key: &[u8] = &header_bytes[17..33];
        let response_authentication_v = header_bytes[33];

        // AEAD mode only - use SHA256 for response header keys
        let mut truncated_iv = [0u8; 16];
        let mut truncated_key = [0u8; 16];
        truncated_iv.copy_from_slice(&super::sha2::compute_sha256(data_encryption_iv)[0..16]);
        truncated_key.copy_from_slice(&super::sha2::compute_sha256(data_encryption_key)[0..16]);
        let response_header_iv = truncated_iv;
        let response_header_key = truncated_key;

        let (read_length_shake_reader, write_length_shake_reader) = {
            let mut request_hasher = Shake128::default();
            request_hasher.update(data_encryption_iv);
            let request_reader = request_hasher.finalize_xof();

            let mut response_hasher = Shake128::default();
            response_hasher.update(&response_header_iv);
            let response_reader = response_hasher.finalize_xof();

            (Some(response_reader), Some(request_reader))
        };

        let (encryption_method, unbound_keys) = match self.data_cipher {
            DataCipher::Aes128Gcm => (
                3u8,
                Some((
                    UnboundKey::new(&AES_128_GCM, &response_header_key).unwrap(),
                    UnboundKey::new(&AES_128_GCM, data_encryption_key).unwrap(),
                )),
            ),
            DataCipher::ChaCha20Poly1305 | DataCipher::Any => (
                4u8,
                Some((
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(&response_header_key))
                        .unwrap(),
                    UnboundKey::new(&CHACHA20_POLY1305, &create_chacha_key(data_encryption_key))
                        .unwrap(),
                )),
            ),
            DataCipher::None => (5u8, None),
        };

        let data_keys = if let Some((unbound_opening_key, unbound_sealing_key)) = unbound_keys {
            let opening_key = OpeningKey::new(
                unbound_opening_key,
                VmessNonceSequence::new(&response_header_iv),
            );
            let sealing_key = SealingKey::new(
                unbound_sealing_key,
                VmessNonceSequence::new(data_encryption_iv),
            );
            Some((opening_key, sealing_key))
        } else {
            None
        };

        // Set options: standard format data stream and metadata obfuscation
        header_bytes[34] = 0x01 | 0x04;

        // Margin length (4 bits) + encryption method
        let margin_len: u8 = rand::random::<u8>() & 0xf;
        header_bytes[35] = (margin_len << 4) | encryption_method;

        // Reserved byte
        header_bytes[36] = 0;

        // Command = UDP (2) instead of TCP (1)
        header_bytes[37] = COMMAND_UDP;

        let (remote_address, remote_port) = remote_location.unwrap_components();

        header_bytes[38] = (remote_port >> 8) as u8;
        header_bytes[39] = (remote_port & 0xff) as u8;

        let mut cursor = match remote_address {
            Address::Ipv4(v4addr) => {
                header_bytes[40] = 1;
                header_bytes[41..45].copy_from_slice(&v4addr.octets());
                45
            }
            Address::Ipv6(v6addr) => {
                header_bytes[40] = 3;
                header_bytes[41..57].copy_from_slice(&v6addr.octets());
                57
            }
            Address::Hostname(hostname) => {
                if hostname.len() > 255 {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("Hostname is too long: {hostname}"),
                    ));
                }
                header_bytes[40] = 2;
                header_bytes[41] = hostname.len() as u8;
                header_bytes[42..42 + hostname.len()].copy_from_slice(hostname.as_bytes());
                42 + hostname.len()
            }
        };

        if margin_len > 0 {
            rand::rng().fill_bytes(&mut header_bytes[cursor..cursor + margin_len as usize]);
            cursor += margin_len as usize;
        }

        let mut fnv_hasher = Fnv1aHasher::new();
        fnv_hasher.write(&header_bytes[0..cursor]);
        let check_bytes = fnv_hasher.finish().to_be_bytes();
        header_bytes[cursor..cursor + 4].copy_from_slice(&check_bytes);
        cursor += 4;

        // AEAD encryption of header
        let mut encrypted_payload_length = [0u8; 18];
        let mut nonce = [0u8; 8];
        rand::rng().fill_bytes(&mut nonce);

        let header_length_aead_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key_Length", &cert_hash, &nonce],
        );

        let header_length_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce_Length", &cert_hash, &nonce],
        );

        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_length_aead_key[0..16]).unwrap();

        let mut sealing_key = SealingKey::new(
            unbound_key,
            SingleUseNonce::new(&header_length_nonce[0..12]),
        );

        encrypted_payload_length[0] = (cursor >> 8) as u8;
        encrypted_payload_length[1] = (cursor & 0xff) as u8;

        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::from(&cert_hash), &mut encrypted_payload_length[0..2])
            .unwrap();

        encrypted_payload_length[2..].copy_from_slice(tag.as_ref());

        let header_aead_key = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Key", &cert_hash, &nonce],
        );

        let header_nonce = super::sha2::kdf(
            &self.instruction_key,
            &[b"VMess Header AEAD Nonce", &cert_hash, &nonce],
        );

        let unbound_key = UnboundKey::new(&AES_128_GCM, &header_aead_key[0..16]).unwrap();
        let mut sealing_key =
            SealingKey::new(unbound_key, SingleUseNonce::new(&header_nonce[0..12]));
        let tag = sealing_key
            .seal_in_place_separate_tag(Aad::from(&cert_hash), &mut header_bytes[0..cursor])
            .unwrap();

        header_bytes[cursor..cursor + TAG_LEN].copy_from_slice(tag.as_ref());
        cursor += TAG_LEN;

        // Build complete AEAD request in a single buffer
        let total_len = 16 + 18 + 8 + cursor;
        let mut complete_request = Vec::with_capacity(total_len);
        complete_request.extend_from_slice(&cert_hash);
        complete_request.extend_from_slice(&encrypted_payload_length);
        complete_request.extend_from_slice(&nonce);
        complete_request.extend_from_slice(&header_bytes[0..cursor]);

        write_all(&mut client_stream, &complete_request).await?;
        client_stream.flush().await?;

        // Info for reading the server response
        let read_header_info = ReadHeaderInfo {
            response_header_key,
            response_header_iv,
            response_authentication_v,
        };

        // Create VmessStream with is_udp=true for bidirectional UDP
        let vmess_stream = VmessStream::new(
            client_stream,
            true, // is_udp = true for bidirectional UDP mode
            data_keys,
            read_length_shake_reader,
            write_length_shake_reader,
            false,
            None,
            Some(read_header_info),
        );

        Ok(Box::new(vmess_stream))
    }
}

#[cfg(test)]
mod header_tests {
    use super::*;
    use crate::async_stream::{AsyncShutdownMessageExt, test_streams::FlushGatedStream};
    use crate::prepend_stream::PrependStream;
    use crate::resolver::NativeResolver;
    use crate::routing::ingress::{
        UdpSetup,
        fixed::{
            DeadlineProfile, EarlyAction, FixedError, FixedInbound, FixedRequest, FixedSetup,
            FixedUdpIngress, FixedUdpSetup,
        },
        session::SessionUdpIngress,
    };
    use crate::socket_util::EgressSockets;
    use crate::tcp::chain_builder::ClientTransportFactory;
    use crate::thread_util::WorkerCount;
    use crate::vless::VlessMessageStream;
    use parking_lot::Mutex;
    use std::future::poll_fn;
    use std::net::SocketAddr;
    use std::pin::Pin;
    use std::time::Duration;
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadBuf};

    struct TestFixedUdpSetup {
        destination: NetLocation,
        source: SocketAddr,
        resolver: Arc<dyn Resolver>,
        outbound: Mutex<Option<DuplexStream>>,
    }

    #[async_trait]
    impl FixedUdpSetup for TestFixedUdpSetup {
        async fn setup(
            &self,
            _: &mut dyn FixedInbound,
            resolver: &Arc<dyn Resolver>,
            request: FixedRequest,
        ) -> Result<FixedSetup, FixedError> {
            assert!(Arc::ptr_eq(resolver, &self.resolver));
            assert_eq!(request.destination, self.destination);
            assert_eq!(request.source, Some(self.source));
            assert_eq!(request.early_action, EarlyAction::None);
            assert_eq!(request.deadlines, DeadlineProfile::WholeSetup);
            let outbound = self.outbound.lock().take().expect("one fixed UDP setup");
            Ok(FixedSetup {
                outbound: UdpSetup {
                    stream: Box::new(VlessMessageStream::new(outbound)),
                    reply_identity: request.destination,
                    disposition: blazecore_application::datagram_setup::Disposition::Forwarding,
                },
                reply: Default::default(),
                initial_flush_done: false,
            })
        }
    }

    async fn exercise_command_two(udp_enabled: bool) {
        let uuid = crate::uuid_util::generate_uuid();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let clock = Arc::default();
        let factory = ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            &clock,
            &EgressSockets::Standalone,
        );
        let resolver: Arc<dyn Resolver> = Arc::new(NativeResolver::new());
        let source = "198.51.100.7:24000".parse().unwrap();
        let destination = NetLocation::from_str("192.0.2.10:5353", None).unwrap();
        let (outbound, mut target) = tokio::io::duplex(256);
        let setup = Arc::new(TestFixedUdpSetup {
            destination: destination.clone(),
            source,
            resolver: resolver.clone(),
            outbound: Mutex::new(Some(outbound)),
        });
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let handler = VmessTcpServerHandler::with_replay(
            "aes-128-gcm",
            &uuid,
            udp_enabled,
            VmessRoutes {
                session_udp: SessionUdpIngress::new(selector.clone()),
                selector,
                fixed_udp: FixedUdpIngress::new(setup.clone()),
            },
            Arc::new(NativeResolver::new()),
            &factory,
            Arc::new(super::super::Replay::new(clock.clone())),
        )
        .unwrap();
        let client_handler = VmessTcpClientHandler::new("aes-128-gcm", &uuid, true).unwrap();
        let (transport, mut wire) = tokio::io::duplex(4096);
        let mut client = client_handler
            .setup_client_udp_bidirectional(Box::new(transport), ResolvedLocation::new(destination))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut *client).poll_write_message(cx, b"data"))
            .await
            .unwrap();
        poll_fn(|cx| Pin::new(&mut *client).poll_flush_message(cx))
            .await
            .unwrap();

        // Deliver the command and first datagram together in the server's initial read.
        let mut request = Vec::with_capacity(4096);
        wire.read_buf(&mut request).await.unwrap();
        let auth_id: [u8; 16] = request[..16].try_into().unwrap();
        // Keep the randomized AuthID away from the replay window's edge.
        let timestamp =
            i64::try_from(handler.authentication.static_timestamp(auth_id).unwrap()).unwrap();
        let now = i64::try_from(unix_time_secs(SystemTime::now()).unwrap()).unwrap();
        let _clock_sample = crate::clock::test_offset(&clock, (timestamp - now) * 1_000_000);
        let inbound = PrependStream::new(
            FlushGatedStream::new(wire).with_peer_addr(source),
            Some(request.into_boxed_slice()),
        );
        let driver = crate::tcp::tcp_server::process_stream(
            inbound,
            Arc::new(handler),
            resolver,
            &resources,
        );
        if !udp_enabled {
            let error = driver.await.unwrap_err();
            assert_eq!(error.kind(), std::io::ErrorKind::InvalidData);
            assert!(error.to_string().contains("UDP not enabled"), "{error}");
            assert!(setup.outbound.lock().is_some());
            return;
        }

        let exchange = async {
            let mut forwarded = [0; 6];
            target.read_exact(&mut forwarded).await.unwrap();
            assert_eq!(&forwarded, b"\x00\x04data");
            target.write_all(b"\x00\x05reply").await.unwrap();

            let mut bytes = [0; 32];
            let mut received = ReadBuf::new(&mut bytes);
            poll_fn(|cx| Pin::new(&mut *client).poll_read_message(cx, &mut received))
                .await
                .unwrap();
            assert_eq!(received.filled(), b"reply");

            client.shutdown_message().await.unwrap();
            let mut remaining = Vec::new();
            target.read_to_end(&mut remaining).await.unwrap();
            assert!(remaining.is_empty(), "first datagram was replayed twice");
        };
        let (result, ()) = tokio::join!(driver, exchange);
        result.unwrap();
        assert!(setup.outbound.lock().is_none());
    }

    #[tokio::test]
    async fn command_two_preserves_fixed_udp_wire_contract() {
        tokio::time::timeout(Duration::from_secs(5), async {
            exercise_command_two(true).await;
            exercise_command_two(false).await;
        })
        .await
        .expect("VMess command 2 did not complete");
    }

    #[tokio::test]
    async fn corrected_clock_drives_generation_and_preserves_replay_high_water() {
        const CHILD: &str = "BLAZECORE_VMESS_CLOCK_CHILD";
        if std::env::var_os(CHILD).is_none() {
            blazecore_test_support::isolated::run_isolated(
                "vmess::vmess_handler::header_tests::corrected_clock_drives_generation_and_preserves_replay_high_water",
                CHILD,
                "1",
            );
            return;
        }
        let uuid = crate::uuid_util::generate_uuid();
        let clock = Arc::new(crate::clock::RuntimeClock::default());
        let replay = Arc::new(super::super::Replay::new(clock.clone()));
        let client = VmessTcpClientHandler::with_clock("none", &uuid, true, clock.clone()).unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let factory = crate::tcp::chain_builder::ClientTransportFactory::new(
            &resources,
            crate::thread_util::WorkerCount::STANDALONE,
            &clock,
            &crate::socket_util::EgressSockets::Standalone,
        );
        let selector = Arc::new(ClientProxySelector::new(Vec::new()));
        let server = VmessTcpServerHandler::with_replay(
            "none",
            &uuid,
            true,
            VmessRoutes {
                selector: selector.clone(),
                fixed_udp: FixedUdpIngress::new(selector.clone()),
                session_udp: SessionUdpIngress::new(selector),
            },
            Arc::new(crate::resolver::NativeResolver::new()),
            &factory,
            replay.clone(),
        )
        .unwrap();
        let raw = unix_time_secs(SystemTime::now()).unwrap();
        let _first = crate::clock::test_offset(&clock, 600_000_000);
        tokio::time::timeout(std::time::Duration::from_secs(2), async {
            for udp in [false, true] {
                let (transport, mut wire) = tokio::io::duplex(4096);
                let target =
                    ResolvedLocation::new(NetLocation::from_str("127.0.0.1:443", None).unwrap());
                let before = unix_time_secs(SystemTime::now()).unwrap();
                if udp {
                    client
                        .setup_client_udp_bidirectional(Box::new(transport), target)
                        .await
                        .unwrap();
                } else {
                    client
                        .setup_client_tcp_stream(Box::new(transport), target)
                        .await
                        .unwrap();
                }
                let mut auth_id = [0; 16];
                wire.read_exact(&mut auth_id).await.unwrap();
                let after = unix_time_secs(SystemTime::now()).unwrap();
                let generated = server.authentication.static_timestamp(auth_id).unwrap();
                let earliest = before + 600 - AUTH_ID_TIME_WINDOW_SECS;
                let latest = after + 600 + AUTH_ID_TIME_WINDOW_SECS;
                assert!(
                    (earliest..=latest).contains(&generated),
                    "UDP {udp}: timestamp {generated}, expected {earliest}..={latest}"
                );
            }
        })
        .await
        .expect("VMess setup did not produce an AuthID");
        let identity = rand::random();
        let auth_id = rand::random();
        replay.admit(identity, auth_id, raw + 600).unwrap();
        assert!(replay.admit(identity, auth_id, raw + 600).is_err());
        let independent = Arc::new(crate::clock::RuntimeClock::default());
        let independent_replay = super::super::Replay::new(independent.clone());
        independent_replay
            .admit(identity, auth_id, independent.unix_seconds().unwrap())
            .unwrap();
        let _forward = crate::clock::test_offset(&clock, 1_200_000_000);
        assert!(replay.admit(identity, rand::random(), 0).is_err());
        let _backward = crate::clock::test_offset(&clock, 600_000_000);
        let error = replay
            .admit(identity, rand::random(), raw + 600)
            .unwrap_err();
        assert!(error.to_string().contains("clock rollback"));
        let _recovered = crate::clock::test_offset(&clock, 1_200_000_000);
        let timestamp = clock.unix_seconds().unwrap();
        let auth_id = rand::random();
        replay.admit(identity, auth_id, timestamp).unwrap();
        assert!(replay.admit(identity, auth_id, timestamp).is_err());
    }

    #[test]
    fn configured_ciphers_share_one_fallible_parser() {
        for (name, cipher) in [
            ("", DataCipher::Any),
            ("any", DataCipher::Any),
            ("none", DataCipher::None),
            ("aes-128-gcm", DataCipher::Aes128Gcm),
            ("chacha20-poly1305", DataCipher::ChaCha20Poly1305),
            ("chacha20-ietf-poly1305", DataCipher::ChaCha20Poly1305),
        ] {
            assert_eq!(DataCipher::try_from(name).unwrap(), cipher);
        }
        let uuid = crate::uuid_util::generate_uuid();
        for name in ["auto", "AES-128-GCM", "unsupported"] {
            let expected = format!("unsupported VMess cipher: {name}");
            let server = VmessTcpServerHandler::new(
                name,
                &uuid,
                false,
                Arc::new(ClientProxySelector::new(vec![])),
                Arc::new(crate::resolver::NativeResolver::new()),
                &crate::resources::test_support::new_scope(Default::default()),
            );
            let client = VmessTcpClientHandler::new(name, &uuid, false);
            for error in [
                DataCipher::try_from(name).unwrap_err(),
                server.unwrap_err(),
                client.unwrap_err(),
            ] {
                assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput);
                assert_eq!(error.to_string(), expected);
            }
        }
    }

    #[tokio::test]
    async fn replay_protection_survives_handler_recreation() {
        use crate::config::ResolvedServerProxyConfig;
        use crate::socket_util::EgressSockets;
        use crate::tcp::chain_builder::ClientTransportFactory;
        use crate::tcp::tcp_server_handler_factory::{
            ServerSecurity, create_tcp_server_handler_for_workers,
        };
        use crate::thread_util::WorkerCount;

        let uuid = crate::uuid_util::generate_uuid();
        let client = VmessTcpClientHandler::new("none", &uuid, false).unwrap();
        let resources = crate::resources::test_support::new_scope(Default::default());
        let security = ServerSecurity::new(Arc::default());
        let factory = ClientTransportFactory::new(
            &resources,
            WorkerCount::STANDALONE,
            security.clock(),
            &EgressSockets::Standalone,
        );
        let selector = Arc::new(ClientProxySelector::new(vec![]));
        let resolver: Arc<dyn Resolver> = Arc::new(crate::resolver::NativeResolver::new());
        let make_auth_id = |valid_checksum: bool, timestamp: u64| {
            let mut id = [0; 16];
            id[..8].copy_from_slice(&timestamp.to_be_bytes());
            let checksum = super::super::crc32::crc32c(&id[..12]) ^ u32::from(!valid_checksum);
            id[12..].copy_from_slice(&checksum.to_be_bytes());
            client
                .aead_encrypting_key
                .less_safe_encrypt(&mut id, EncryptionContext::None)
                .unwrap();
            id
        };
        let now = unix_time_secs(SystemTime::now()).unwrap();
        for (id, expected) in [
            (make_auth_id(false, now), std::io::ErrorKind::InvalidData),
            (
                make_auth_id(true, now.saturating_sub(121)),
                std::io::ErrorKind::InvalidData,
            ),
            (
                make_auth_id(true, now),
                std::io::ErrorKind::ConnectionAborted,
            ),
            (
                make_auth_id(true, now),
                std::io::ErrorKind::PermissionDenied,
            ),
        ] {
            let handler = create_tcp_server_handler_for_workers(
                ResolvedServerProxyConfig::Vmess {
                    cipher: "none".into(),
                    user_id: Some(uuid.clone()),
                    managed_users: false,
                    udp_enabled: false,
                },
                &selector,
                &resolver,
                None,
                &factory,
                &security,
            )
            .unwrap();
            let (server, mut peer) = tokio::io::duplex(64);
            peer.write_all(&id).await.unwrap();
            drop(peer);
            let error = match handler.setup_server_stream(Box::new(server)).await {
                Err(error) => error,
                Ok(_) => panic!("header unexpectedly accepted"),
            };
            assert_eq!(error.kind(), expected, "{error}");
        }
    }

    #[tokio::test]
    async fn decrypted_header_reads_are_bounded_and_non_consuming_on_error() {
        for len in [0, 1, 16, 37, 38] {
            let (stream, _) = tokio::io::duplex(1);
            let mut reader = AeadHeaderReader {
                server_stream: Box::new(stream),
                decrypted_header: vec![7; len],
                cursor: 0,
            };
            assert_eq!(reader.read_slice_into(&mut [0; 38]).is_ok(), len == 38);
            if len < 38 {
                assert_eq!(reader.cursor, 0);
                reader.read_slice_into(&mut vec![0; len]).unwrap();
            }
            reader.read_slice_into(&mut []).unwrap();
            assert_eq!(
                reader.read_slice_into(&mut [0]).unwrap_err().kind(),
                std::io::ErrorKind::UnexpectedEof
            );
        }
    }

    #[test]
    fn clock_before_epoch_is_an_error() {
        assert!(
            unix_time_secs(SystemTime::UNIX_EPOCH - std::time::Duration::from_secs(1)).is_err()
        );
        assert_eq!(unix_time_secs(SystemTime::UNIX_EPOCH).unwrap(), 0);
    }
}
