use alloc::vec;
use alloc::vec::Vec;
use core::fmt;

use super::{ClientConfig, Resumption};
use crate::enums::CipherSuite;
use crate::msgs::base::PayloadU16;
use crate::msgs::codec::Codec;
use crate::msgs::enums::{ExtensionType, HpkeAead, HpkeKdf};
use crate::msgs::handshake::{
    ClientExtensions, EncryptedClientHello, EncryptedClientHelloOuter, HpkeSymmetricCipherSuite,
    KeyShareEntry,
};
use crate::versions::{ALL_VERSIONS, EnabledVersions};
use crate::{Error, NamedGroup, ProtocolVersion};

mod quic;
#[cfg(feature = "xray-randomized")]
mod randomized;
#[path = "xray_hello_profiles.rs"]
mod xray_hello_profiles;

const GREASE: u16 = 0x0a0a;
const GREASE_SECOND: u16 = 0x1a1a;

struct Profile {
    name: &'static str,
    ciphers: &'static [u16],
    key_shares: &'static [u16],
    alpn: &'static [&'static [u8]],
    ech_payload_len: usize,
    shuffle: bool,
    extensions: &'static [(u16, &'static [u8])],
}

/// TLS ClientHello format from a named Xray preset.
#[derive(Clone, Copy)]
pub struct ClientHelloProfile(Choice);

#[derive(Clone, Copy)]
enum Choice {
    Preset(&'static Profile),
    #[cfg(feature = "xray-randomized")]
    Randomized(randomized::Kind),
}

#[derive(Clone)]
pub(crate) struct WireProfile(Wire, Option<quic::ExtensionOrder>);

#[derive(Clone)]
enum Wire {
    Preset(&'static Profile),
    #[cfg(feature = "xray-randomized")]
    Randomized(crate::sync::Arc<randomized::Generated>),
}

impl fmt::Debug for WireProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl fmt::Debug for ClientHelloProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

impl PartialEq for ClientHelloProfile {
    fn eq(&self, other: &Self) -> bool {
        self.name() == other.name()
    }
}

impl Eq for ClientHelloProfile {}

impl ClientHelloProfile {
    /// Xray's Chrome TLS ClientHello profile for QUIC v1.
    pub fn chrome_quic() -> Self {
        Self(Choice::Preset(&quic::CHROME))
    }

    /// Resolve a profile or alias from the Xray catalog.
    pub fn for_name(name: &str) -> Option<Self> {
        let name = name.to_ascii_lowercase();
        #[cfg(feature = "xray-randomized")]
        if let Some(kind) = randomized::Kind::for_name(&name) {
            return Some(Self(Choice::Randomized(kind)));
        }
        xray_hello_profiles::lookup(&name).map(|profile| Self(Choice::Preset(profile)))
    }

    /// Canonical name pinned to the reference profile.
    pub fn name(self) -> &'static str {
        match self.0 {
            Choice::Preset(profile) => profile.name,
            #[cfg(feature = "xray-randomized")]
            Choice::Randomized(kind) => kind.name,
        }
    }

    pub(super) fn matches_transport(self, quic: bool) -> bool {
        (self.name() == quic::CHROME.name) == quic
    }

    /// Enable this profile for its intended transport. Negotiation still requires
    /// the selected TLS version, cipher, signature and group to be implemented
    /// by the configured provider.
    pub fn apply(self, config: &mut ClientConfig) {
        config.client_hello_profile = Some(self);
        if requires_psk(self.name()) {
            config.resumption.tls12_resumption = super::Tls12Resumption::Disabled;
        } else {
            config.resumption = Resumption::disabled();
        }
        config.enable_early_data = false;
        match self.0 {
            Choice::Preset(profile) => WireProfile(Wire::Preset(profile), None).apply(config),
            #[cfg(feature = "xray-randomized")]
            Choice::Randomized(_) => {}
        }
    }

    /// Whether the profile can offer a TLS 1.3 X25519 key usable by REALITY.
    pub fn supports_reality(self) -> bool {
        if !self.matches_transport(false) {
            return false;
        }
        match self.0 {
            Choice::Preset(profile) => {
                !requires_psk(profile.name)
                    && profile.name != "unsafe"
                    && matches!(
                        WireProfile(Wire::Preset(profile), None).primary_group(),
                        Some(NamedGroup::X25519 | NamedGroup::X25519MLKEM768)
                    )
            }
            #[cfg(feature = "xray-randomized")]
            Choice::Randomized(_) => true,
        }
    }

    pub(super) fn resolve(self, config: &ClientConfig) -> Result<WireProfile, Error> {
        match self.0 {
            Choice::Preset(profile) => {
                let order = self
                    .matches_transport(true)
                    .then(|| quic::extension_order(config.provider.secure_random))
                    .transpose()?;
                Ok(WireProfile(Wire::Preset(profile), order))
            }
            #[cfg(feature = "xray-randomized")]
            Choice::Randomized(kind) => Ok(WireProfile(
                Wire::Randomized(crate::sync::Arc::new(
                    kind.generate(config.provider.secure_random)?,
                )),
                None,
            )),
        }
    }
}

fn requires_psk(name: &str) -> bool {
    matches!(
        name,
        "hellochrome_100_psk"
            | "hellochrome_112_psk_shuf"
            | "hellochrome_114_padding_psk_shuf"
            | "hellochrome_115_pq_psk"
    )
}

impl WireProfile {
    fn name(&self) -> &'static str {
        match &self.0 {
            Wire::Preset(profile) => profile.name,
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => profile.name,
        }
    }

    pub(super) fn generated(&self) -> bool {
        match self.0 {
            Wire::Preset(_) => false,
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(_) => true,
        }
    }

    pub(crate) fn uses_boring_padding(&self) -> bool {
        matches!(
            self.name(),
            "hellochrome_120" | "hellochrome_114_padding_psk_shuf"
        )
    }

    pub(crate) fn has_padding_marker(&self) -> bool {
        self.generated() && self.extension_body(21).is_some()
    }

    pub(super) fn requires_psk(&self) -> bool {
        requires_psk(self.name())
    }

    pub(super) fn apply(&self, config: &mut ClientConfig) {
        #[cfg(feature = "xray-legacy-cbc")]
        if self.name() == "hello360_7_5" {
            crate::crypto::aws_lc_rs::tls12::legacy_cbc::enable(&mut config.provider);
        }
        #[cfg(feature = "xray-legacy-kx")]
        self.configure_legacy_key_exchange(config);
        let versions: Vec<_> = ALL_VERSIONS
            .iter()
            .copied()
            .filter(|v| config.versions.contains(v.version) && self.permits_version(v.version))
            .collect();
        config.versions = EnabledVersions::new(&versions);
        if let Some(alpn) = self.default_alpn() {
            if config.alpn_protocols.is_empty() {
                config.alpn_protocols = alpn
                    .iter()
                    .map(|p| p.to_vec())
                    .collect();
            }
        } else {
            config.alpn_protocols.clear();
        }
        #[cfg(feature = "xray-cert-compression")]
        if let Some(algorithms) = self.extension_body(27) {
            config.cert_decompressors = crate::compress::xray_cert_decompressors()
                .iter()
                .copied()
                .filter(|decoder| contains_code(&algorithms[1..], decoder.algorithm().into()))
                .collect();
        }
    }

    fn default_alpn(&self) -> Option<&[&[u8]]> {
        #[cfg(feature = "xray-randomized")]
        const ALPN: &[&[u8]] = &[b"h2", b"http/1.1"];
        match &self.0 {
            Wire::Preset(profile) => Some(profile.alpn),
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => profile.with_alpn.then_some(ALPN),
        }
    }

    fn permits_version(&self, version: ProtocolVersion) -> bool {
        let Some(versions) = self.extension_body(43) else {
            return version == ProtocolVersion::TLSv1_2;
        };
        contains_code(&versions[1..], u16::from(version))
    }

    #[cfg(feature = "xray-legacy-kx")]
    fn configure_legacy_key_exchange(&self, config: &mut ClientConfig) {
        use crate::crypto::aws_lc_rs::kx_group::X25519_KYBER768_DRAFT00;
        use crate::sync::Arc;

        if self.primary_group() == Some(NamedGroup::X25519Kyber768Draft00)
            && !config.provider.fips()
            && config
                .find_kx_group(NamedGroup::X25519MLKEM768, ProtocolVersion::TLSv1_3)
                .is_some()
            && config
                .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
                .is_some()
        {
            Arc::make_mut(&mut config.provider)
                .kx_groups
                .push(X25519_KYBER768_DRAFT00);
        }
    }

    fn key_shares(&self) -> &[u16] {
        match &self.0 {
            Wire::Preset(profile) => profile.key_shares,
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => &profile.key_shares,
        }
    }

    pub(super) fn primary_group(&self) -> Option<NamedGroup> {
        self.key_shares()
            .iter()
            .copied()
            .find(|&g| g != GREASE)
            .map(NamedGroup::from)
    }

    pub(super) fn extra_groups(&self) -> Vec<NamedGroup> {
        if self.generated() || self.name() == quic::CHROME.name {
            return self
                .key_shares()
                .iter()
                .skip(1)
                .copied()
                .map(NamedGroup::from)
                .collect();
        }
        if self.primary_group() == Some(NamedGroup::X25519Kyber768Draft00) {
            return vec![NamedGroup::X25519];
        }
        let p256 = NamedGroup::secp256r1;
        (self
            .key_shares()
            .contains(&u16::from(p256))
            && self.primary_group() != Some(p256))
        .then_some(p256)
        .into_iter()
        .collect()
    }

    pub(super) fn permits_group(&self, group: NamedGroup) -> bool {
        self.extension_body(10)
            .is_some_and(|groups| contains_code(&groups[2..], u16::from(group)))
    }

    pub(super) fn configure_hello(
        &self,
        extensions: &mut ClientExtensions<'_>,
        suites: &mut Vec<CipherSuite>,
        reality: bool,
    ) {
        extensions.wire_profile = Some(self.clone());
        // Preserve the REALITY cipher allowlist for negotiable TLS 1.3 suites.
        let enabled = core::mem::take(suites);
        let ciphers = match &self.0 {
            Wire::Preset(profile) => profile.ciphers,
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => &profile.ciphers,
        };
        *suites = ciphers
            .iter()
            .copied()
            .filter(|&id| {
                !reality || !matches!(id, 0x1301..=0x1305) || enabled.contains(&id.into())
            })
            .map(|id| grease_code(id, extensions.order_seed).into())
            .collect();

        if self.key_shares().first() == Some(&GREASE) {
            if let Some(shares) = &mut extensions.key_shares {
                let group = grease_code(GREASE, extensions.order_seed);
                shares.insert(0, KeyShareEntry::new(group.into(), &[0]));
            }
        }
    }

    pub(crate) fn extension_order(&self, extensions: &ClientExtensions<'_>) -> Vec<ExtensionType> {
        let ids = self.1.map_or_else(
            || self.preset_extension_order(extensions),
            |order| order.to_vec(),
        );
        let mut sent: Vec<_> = ids
            .into_iter()
            .filter(|&kind| has_native_value(kind, extensions, self.1.is_some()))
            .map(ExtensionType::from)
            .collect();
        if extensions.cookie.is_some() {
            sent.push(ExtensionType::Cookie);
        }
        if self.requires_psk() && extensions.preshared_key_offer.is_some() {
            sent.push(ExtensionType::PreSharedKey);
        }
        sent
    }

    fn preset_extension_order(&self, extensions: &ClientExtensions<'_>) -> Vec<u16> {
        match &self.0 {
            Wire::Preset(profile) => {
                let mut ids: Vec<_> = profile.extensions.iter().map(|(id, _)| *id).collect();
                if profile.shuffle {
                    shuffle_extensions(&mut ids, extensions.order_seed);
                }
                ids
            }
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => profile.extensions.iter().map(|(id, _)| *id).collect(),
        }
    }

    pub(crate) fn encode_extension(
        &self,
        kind: ExtensionType,
        extensions: &ClientExtensions<'_>,
        bytes: &mut Vec<u8>,
    ) {
        let id = u16::from(kind);
        if id == quic::APPLICATION_SETTINGS && self.1.is_some() {
            quic::encode_application_settings(extensions, bytes);
            return;
        }
        if matches!(id, 0 | 16 | 27 | 41 | 44 | 51 | 57 | 65037) {
            extensions.encode_native_extension(kind, bytes);
            return;
        }
        let data = self
            .extension_body(id)
            .unwrap_or_default();
        grease_code(id, extensions.order_seed).encode(bytes);
        (data.len() as u16).encode(bytes);
        append_static_body(id, data, extensions.order_seed, bytes);
    }

    fn extension_body(&self, kind: u16) -> Option<&[u8]> {
        match &self.0 {
            Wire::Preset(profile) => profile
                .extensions
                .iter()
                .find_map(|&(id, data)| (id == kind).then_some(data)),
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(profile) => profile
                .extensions
                .iter()
                .find_map(|(id, data)| (*id == kind).then_some(data.as_slice())),
        }
    }

    pub(super) fn grease_ech(
        &self,
        config: &ClientConfig,
    ) -> Result<Option<EncryptedClientHello>, Error> {
        let ech_payload_len = match &self.0 {
            Wire::Preset(profile) => profile.ech_payload_len,
            #[cfg(feature = "xray-randomized")]
            Wire::Randomized(_) => 0,
        };
        if ech_payload_len == 0 {
            return Ok(None);
        }
        let mut seed = [0; 2];
        config
            .provider
            .secure_random
            .fill(&mut seed)?;
        let boring = self.name().starts_with("hellochrome") || self.name() == quic::CHROME.name;
        let payload_len = if boring {
            [144, 176, 208, 240][usize::from(seed[1] & 3)]
        } else {
            ech_payload_len
        };
        let mut payload = vec![0; payload_len];
        config
            .provider
            .secure_random
            .fill(&mut payload)?;
        let group = config
            .find_kx_group(NamedGroup::X25519, ProtocolVersion::TLSv1_3)
            .ok_or_else(|| Error::General("ClientHello profile requires X25519".into()))?;
        let enc = group.start()?;
        Ok(Some(EncryptedClientHello::Outer(
            EncryptedClientHelloOuter {
                cipher_suite: HpkeSymmetricCipherSuite {
                    kdf_id: HpkeKdf::HKDF_SHA256,
                    aead_id: if boring || seed[1] & 1 == 0 {
                        HpkeAead::AES_128_GCM
                    } else {
                        HpkeAead::CHACHA20_POLY_1305
                    },
                },
                config_id: seed[0],
                enc: PayloadU16::new(enc.pub_key().to_vec()),
                payload: PayloadU16::new(payload),
            },
        )))
    }
}

fn shuffle_extensions(ids: &mut [u16], seed: u16) {
    let start = usize::from(ids.first() == Some(&GREASE));
    let end = ids.len() - usize::from(ids.last() == Some(&GREASE_SECOND));
    ids[start..end].sort_unstable_by_key(|kind| {
        crate::msgs::handshake::low_quality_integer_hash((u32::from(seed) << 16) | u32::from(*kind))
    });
}

fn has_native_value(kind: u16, extensions: &ClientExtensions<'_>, quic: bool) -> bool {
    match kind {
        0 => extensions.server_name.is_some(),
        16 => extensions.protocols.is_some(),
        quic::APPLICATION_SETTINGS if quic => extensions.protocols.is_some(),
        27 => extensions
            .certificate_compression_algorithms
            .is_some(),
        51 => extensions.key_shares.is_some(),
        57 => extensions.transport_parameters.is_some(),
        65037 => extensions
            .encrypted_client_hello
            .is_some(),
        _ => true,
    }
}

fn append_static_body(id: u16, data: &[u8], seed: u16, output: &mut Vec<u8>) {
    let prefix = match id {
        43 => 1,
        10 | 13 | 50 => 2,
        _ => {
            output.extend_from_slice(data);
            return;
        }
    };
    output.extend_from_slice(&data[..prefix]);
    for pair in data[prefix..].chunks_exact(2) {
        grease_code(u16::from_be_bytes([pair[0], pair[1]]), seed).encode(output);
    }
}

fn contains_code(bytes: &[u8], code: u16) -> bool {
    bytes
        .chunks_exact(2)
        .any(|pair| pair == code.to_be_bytes())
}

fn grease_code(code: u16, seed: u16) -> u16 {
    match code {
        GREASE | GREASE_SECOND => {
            0x0a0a + (seed.wrapping_add(u16::from(code == GREASE_SECOND)) & 15) * 0x1010
        }
        _ => code,
    }
}
