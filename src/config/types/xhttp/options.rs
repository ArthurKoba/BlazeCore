use std::io;

use http::{HeaderName, Method};
use serde::{Deserialize, Serialize};

use super::{XhttpMode, XhttpPlacement, XhttpRange, invalid};

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum UplinkPlacement {
    #[default]
    #[serde(alias = "")]
    Auto,
    Body,
    Header,
    Cookie,
}

impl UplinkPlacement {
    pub fn includes_body(self) -> bool {
        matches!(self, Self::Auto | Self::Body)
    }

    fn is_default(&self) -> bool {
        *self == Self::Auto
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct XhttpUplink {
    #[serde(
        default,
        alias = "uplinkHTTPMethod",
        skip_serializing_if = "Option::is_none"
    )]
    pub uplink_http_method: Option<String>,
    #[serde(
        default,
        alias = "uplinkDataPlacement",
        skip_serializing_if = "UplinkPlacement::is_default"
    )]
    pub uplink_data_placement: UplinkPlacement,
    #[serde(
        default,
        alias = "uplinkDataKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub uplink_data_key: Option<String>,
    #[serde(
        default,
        alias = "uplinkChunkSize",
        skip_serializing_if = "Option::is_none"
    )]
    pub uplink_chunk_size: Option<XhttpRange>,
}

impl XhttpUplink {
    pub fn method(&self) -> io::Result<Method> {
        Ok(self.configured_method()?.unwrap_or(Method::POST))
    }

    pub fn configured_method(&self) -> io::Result<Option<Method>> {
        match self
            .uplink_http_method
            .as_deref()
            .filter(|method| !method.is_empty())
        {
            Some(method) => Method::from_bytes(method.to_ascii_uppercase().as_bytes())
                .map(Some)
                .map_err(|_| invalid("invalid XHTTP uplink HTTP method")),
            None => Ok(None),
        }
    }

    pub fn key(&self) -> &str {
        self.uplink_data_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .unwrap_or(match self.uplink_data_placement {
                UplinkPlacement::Cookie => "x_data",
                _ => "X-Data",
            })
    }

    pub fn chunk_bounds(&self) -> io::Result<(u32, u32)> {
        let default = match self.uplink_data_placement {
            UplinkPlacement::Cookie => (2048, 3072),
            _ => (3000, 4000),
        };
        Ok(match &self.uplink_chunk_size {
            Some(range) => {
                let (min, max) = range.bounds(default, false)?;
                (min.max(64), max.max(64))
            }
            None => default,
        })
    }

    pub(super) fn validate(&self, mode: XhttpMode) -> io::Result<()> {
        let method = self.method()?;
        if (!self.uplink_data_placement.includes_body() || method == Method::GET)
            && mode != XhttpMode::PacketUp
        {
            return Err(invalid(
                "XHTTP GET, header and cookie uplinks require packet-up",
            ));
        }
        if !self.uplink_data_placement.includes_body() || self.uplink_data_key.is_some() {
            HeaderName::try_from(self.key())
                .map_err(|_| invalid("invalid XHTTP uplink data key"))?;
        }
        self.chunk_bounds()?;
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "camelCase")]
pub enum PaddingPlacement {
    #[default]
    #[serde(alias = "", alias = "query-in-header")]
    QueryInHeader,
    Query,
    Header,
    Cookie,
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "kebab-case")]
pub enum PaddingMethod {
    #[default]
    #[serde(alias = "")]
    RepeatX,
    Tokenish,
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct XhttpPadding {
    #[serde(
        default,
        alias = "xPaddingObfsMode",
        skip_serializing_if = "std::ops::Not::not"
    )]
    pub x_padding_obfs_mode: bool,
    #[serde(
        default,
        alias = "xPaddingKey",
        skip_serializing_if = "Option::is_none"
    )]
    pub x_padding_key: Option<String>,
    #[serde(
        default,
        alias = "xPaddingHeader",
        skip_serializing_if = "Option::is_none"
    )]
    pub x_padding_header: Option<String>,
    #[serde(
        default,
        alias = "xPaddingPlacement",
        skip_serializing_if = "PaddingPlacement::is_default"
    )]
    pub x_padding_placement: PaddingPlacement,
    #[serde(
        default,
        alias = "xPaddingMethod",
        skip_serializing_if = "PaddingMethod::is_default"
    )]
    pub x_padding_method: PaddingMethod,
}

impl PaddingPlacement {
    fn is_default(&self) -> bool {
        *self == Self::QueryInHeader
    }
}

impl PaddingMethod {
    fn is_default(&self) -> bool {
        *self == Self::RepeatX
    }
}

impl XhttpPadding {
    pub fn key(&self) -> &str {
        self.x_padding_key
            .as_deref()
            .filter(|key| !key.is_empty())
            .unwrap_or("x_padding")
    }

    pub fn header(&self) -> &str {
        self.x_padding_header
            .as_deref()
            .filter(|name| !name.is_empty())
            .unwrap_or("X-Padding")
    }

    pub(super) fn validate(&self) -> io::Result<()> {
        if self.key().chars().any(char::is_control) {
            return Err(invalid("invalid XHTTP padding key"));
        }
        if self.x_padding_placement == PaddingPlacement::Cookie {
            HeaderName::try_from(self.key())
                .map_err(|_| invalid("invalid XHTTP padding cookie"))?;
        }
        let header = HeaderName::try_from(self.header())
            .map_err(|_| invalid("invalid XHTTP padding header"))?;
        if (super::conflicts_with_framing(&header) && header != http::header::REFERER)
            || matches!(
                header,
                http::header::COOKIE | http::header::SET_COOKIE | http::header::CONTENT_TYPE
            )
        {
            return Err(invalid("XHTTP padding header conflicts with HTTP framing"));
        }
        Ok(())
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
pub struct XhttpSessionId {
    #[serde(
        default,
        alias = "sessionIDTable",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id_table: Option<String>,
    #[serde(
        default,
        alias = "sessionIDLength",
        skip_serializing_if = "Option::is_none"
    )]
    pub session_id_length: Option<XhttpRange>,
}

impl XhttpSessionId {
    fn alphabet(&self) -> &str {
        match self.session_id_table.as_deref().unwrap_or_default() {
            "ALPHABET" => "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "Alphabet" => "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "alphabet" => "abcdefghijklmnopqrstuvwxyz",
            "BASE36" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZ",
            "base36" => "0123456789abcdefghijklmnopqrstuvwxyz",
            "Base62" => "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz",
            "HEX" => "0123456789ABCDEF",
            "hex" => "0123456789abcdef",
            "number" => "0123456789",
            table => table,
        }
    }

    fn lengths(&self) -> io::Result<(u32, u32)> {
        self.session_id_length
            .as_ref()
            .map_or(Ok((0, 0)), |range| range.bounds((0, 0), false))
    }

    pub(super) fn validate(&self, placement: XhttpPlacement) -> io::Result<()> {
        let alphabet = self.alphabet();
        if alphabet.is_empty() {
            return Ok(());
        }
        if !alphabet
            .bytes()
            .all(|byte| session_byte_fits(placement, byte))
        {
            return Err(invalid(
                "XHTTP session ID table contains bytes that cannot be sent in its placement",
            ));
        }
        let (min, max) = self.lengths()?;
        if min == 0 || max > i32::MAX as u32 {
            return Err(invalid(
                "XHTTP session ID length must be a positive 32-bit integer",
            ));
        }
        super::validate_session_id_size(max as usize)?;
        let symbols = alphabet
            .bytes()
            .collect::<std::collections::HashSet<_>>()
            .len() as u64;
        let sufficient_room = if symbols < 2 {
            u64::from(max - min) + 1 >= 1 << 31
        } else {
            let mut room = 0u64;
            (min..=max).any(|len| {
                room = room.saturating_add(symbols.saturating_pow(len));
                room >= 1 << 31
            })
        };
        if !sufficient_room {
            return Err(invalid(
                "XHTTP session ID table and lengths expose too few unique IDs",
            ));
        }
        Ok(())
    }

    pub(crate) fn generate(&self) -> io::Result<String> {
        let alphabet = self.alphabet().as_bytes();
        if alphabet.is_empty() {
            return Ok(crate::uuid_util::generate_uuid());
        }
        let (min, max) = self.lengths()?;
        let length = rand::random_range(min..=max);
        super::validate_session_id_size(length as usize)?;
        let mut id = String::with_capacity(length as usize);
        id.extend((0..length).map(|_| char::from(alphabet[rand::random_range(0..alphabet.len())])));
        Ok(id)
    }
}

pub(crate) fn valid_session_byte(byte: u8) -> bool {
    byte.is_ascii_graphic()
}

fn session_byte_fits(placement: XhttpPlacement, byte: u8) -> bool {
    if !valid_session_byte(byte) {
        return false;
    }
    match placement {
        XhttpPlacement::Path => byte != b'/',
        XhttpPlacement::Cookie => !matches!(byte, b'"' | b',' | b';' | b'\\'),
        _ => true,
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpXmux {
    #[serde(default, alias = "maxConcurrency")]
    pub max_concurrency: XhttpRange,
    #[serde(default, alias = "maxConnections")]
    pub max_connections: XhttpRange,
    #[serde(default, alias = "cMaxReuseTimes")]
    pub c_max_reuse_times: XhttpRange,
    #[serde(default, alias = "hMaxRequestTimes")]
    pub h_max_request_times: XhttpRange,
    #[serde(default, alias = "hMaxReusableSecs")]
    pub h_max_reusable_secs: XhttpRange,
    #[serde(default, alias = "hKeepAlivePeriod")]
    pub h_keep_alive_period: i64,
}

impl XhttpXmux {
    pub(crate) fn is_zero(&self) -> bool {
        self.h_keep_alive_period == 0
            && [
                &self.max_connections,
                &self.max_concurrency,
                &self.c_max_reuse_times,
                &self.h_max_request_times,
                &self.h_max_reusable_secs,
            ]
            .into_iter()
            .all(|range| {
                range
                    .bounds((0, 0), false)
                    .is_ok_and(|bounds| bounds == (0, 0))
            })
    }
    pub(super) fn validate(&self) -> io::Result<()> {
        let connections = self.max_connections.bounds((0, 0), false)?.1;
        let concurrency = self.max_concurrency.bounds((0, 0), false)?.1;
        if connections != 0 && concurrency != 0 {
            return Err(invalid(
                "XHTTP XMUX max_connections and max_concurrency are mutually exclusive",
            ));
        }
        self.c_max_reuse_times.bounds((0, 0), false)?;
        self.h_max_request_times.bounds((0, 0), false)?;
        self.h_max_reusable_secs.bounds((0, 0), false)?;
        if self.h_keep_alive_period < -1 || self.h_keep_alive_period > i64::from(u32::MAX) {
            return Err(invalid("invalid XHTTP XMUX keepalive period"));
        }
        Ok(())
    }

    pub(crate) fn explicit_keep_alive(&self) -> Option<Option<std::time::Duration>> {
        match self.h_keep_alive_period {
            -1 => Some(None),
            0 => None,
            seconds => Some(Some(std::time::Duration::from_secs(seconds as u64))),
        }
    }

    pub(crate) fn keep_alive(
        config: Option<&Self>,
        default_secs: u64,
    ) -> Option<std::time::Duration> {
        config
            .and_then(Self::explicit_keep_alive)
            .unwrap_or_else(|| Some(std::time::Duration::from_secs(default_secs)))
    }
}

#[derive(Clone, Debug, Default, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct XhttpH2Params {
    #[serde(
        default,
        alias = "MaxConcurrentStreams",
        alias = "maxConcurrentStreams"
    )]
    pub max_concurrent_streams: u32,
    #[serde(
        default,
        alias = "MaxDecoderHeaderTableSize",
        alias = "maxDecoderHeaderTableSize"
    )]
    pub max_decoder_header_table_size: u32,
    #[serde(
        default,
        alias = "MaxEncoderHeaderTableSize",
        alias = "maxEncoderHeaderTableSize"
    )]
    pub max_encoder_header_table_size: u32,
    #[serde(default, alias = "MaxReadFrameSize", alias = "maxReadFrameSize")]
    pub max_read_frame_size: u32,
    #[serde(
        default,
        alias = "MaxReceiveBufferPerConnection",
        alias = "maxReceiveBufferPerConnection"
    )]
    pub max_receive_buffer_per_connection: u32,
    #[serde(
        default,
        alias = "MaxReceiveBufferPerStream",
        alias = "maxReceiveBufferPerStream"
    )]
    pub max_receive_buffer_per_stream: u32,
    #[serde(default, alias = "SendPingTimeout", alias = "sendPingTimeout")]
    pub send_ping_timeout: i64,
    #[serde(default, alias = "PingTimeout", alias = "pingTimeout")]
    pub ping_timeout: i64,
    #[serde(default, alias = "WriteByteTimeout", alias = "writeByteTimeout")]
    pub write_byte_timeout: i64,
    #[serde(
        default,
        alias = "PermitProhibitedCipherSuites",
        alias = "permitProhibitedCipherSuites"
    )]
    pub permit_prohibited_cipher_suites: bool,
    // These Go fields are transport-only and a function callback, respectively.
    #[serde(
        default,
        alias = "StrictMaxConcurrentRequests",
        alias = "strictMaxConcurrentRequests"
    )]
    pub strict_max_concurrent_requests: bool,
    #[serde(default, alias = "CountError", alias = "countError")]
    pub count_error: (),
}

impl XhttpH2Params {
    pub(super) fn validate(&self) -> io::Result<()> {
        const MAX_WINDOW: u32 = 4 * 1024 * 1024 - 1;
        if self.max_read_frame_size != 0 && !(16384..=16777215).contains(&self.max_read_frame_size)
        {
            return Err(invalid(
                "XHTTP H2 frame size must be between 16384 and 16777215",
            ));
        }
        if self.max_decoder_header_table_size > MAX_WINDOW
            || self.max_encoder_header_table_size > MAX_WINDOW
            || self.max_receive_buffer_per_stream > MAX_WINDOW
            || (self.max_receive_buffer_per_connection != 0
                && !(65535..=MAX_WINDOW).contains(&self.max_receive_buffer_per_connection))
        {
            return Err(invalid(
                "invalid XHTTP H2 header table or receive window size",
            ));
        }
        Ok(())
    }

    pub(crate) fn apply(
        &self,
        builder: &mut h2::server::Builder,
        requests: u32,
        windows: (u32, u32),
    ) {
        if self.max_concurrent_streams != 0 {
            builder.max_concurrent_streams(requests.min(self.max_concurrent_streams));
        }
        if self.max_decoder_header_table_size != 0 {
            builder.header_table_size(self.max_decoder_header_table_size);
        }
        builder.max_encoder_header_table_size(match self.max_encoder_header_table_size {
            0 => 4096,
            size => size,
        });
        if self.max_read_frame_size != 0 {
            builder.max_frame_size(self.max_read_frame_size);
        }
        if self.max_receive_buffer_per_stream != 0 {
            builder.initial_window_size(windows.0.min(self.max_receive_buffer_per_stream));
        }
        if self.max_receive_buffer_per_connection != 0 {
            builder.initial_connection_window_size(
                windows.1.min(self.max_receive_buffer_per_connection),
            );
        }
    }

    pub(crate) fn ping_schedule(&self) -> Option<(std::time::Duration, std::time::Duration)> {
        let idle = positive_nanos(self.send_ping_timeout)?;
        let timeout =
            positive_nanos(self.ping_timeout).unwrap_or(std::time::Duration::from_secs(15));
        Some((idle, timeout))
    }

    pub(crate) fn write_timeout(&self) -> Option<std::time::Duration> {
        positive_nanos(self.write_byte_timeout)
    }
}

fn positive_nanos(value: i64) -> Option<std::time::Duration> {
    (value > 0).then(|| std::time::Duration::from_nanos(value as u64))
}
