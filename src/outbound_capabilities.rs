use std::num::{NonZeroU8, NonZeroU16, NonZeroU32};

use serde::{Serialize, Serializer};

pub use blazecore_domain::anti_dpi::StrategyKind;
use blazecore_domain::anti_dpi::{
    DnsLabelBoundary, DnsLabelIndex, DtlsRepeatBudget, HostnameSplitPoint, HttpHostPadding,
    InterWriteDelay, MAX_INTER_WRITE_DELAY_MS, MAX_SPLIT_BOUNDARIES, NamedSplitMarker,
    OneShotRepeatBudget, QuicReorderBudget, QuicRepeatBudget, RepeatCopies, RepeatDelay,
    RepeatPayloadLimit, TLS_EXTENSION_MARKER_PREFIX, TcpInspectionBudget, TcpInspectionLimit,
    TcpInspectionSettings, TlsRecordPlan,
};
use blazecore_domain::endpoint::{DirectIpFamily, Ipv4OptionPadding, TcpUserTimeout};

use crate::anti_dpi_probe::{DISCORD_DISCOVERY_TRANSPORT, DISCORD_GATEWAY_TRANSPORT, Transport};
use crate::config::{
    DIRECT_IP_OPTIONS_AVAILABLE, DIRECT_TCP_OPTIONS_AVAILABLE, MAX_SEGMENT_SIZE_MAX_BYTES,
    MAX_SEGMENT_SIZE_MIN_BYTES, RECEIVE_WINDOW_CLAMP_MAX_BYTES, RECEIVE_WINDOW_CLAMP_MIN_BYTES,
    UDP_REPEAT_HOP_LIMIT_AVAILABLE,
};
use crate::control::probes::BODY_SAMPLE_LIMIT;

pub(crate) const OUTBOUND_PROBE_C_ABI_SCHEMA_VERSION: u32 = 1;
const OUTBOUND_PROBE_C_ABI_AVAILABLE: bool = cfg!(any(
    target_os = "android",
    target_os = "ios",
    feature = "ffi"
));

/// Build capabilities serialized using schema version 1.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OutboundCapabilities {
    pub schema_version: u32,
    pub target: &'static str,
    pub anti_dpi: AntiDpiCapabilities,
    pub direct: DirectCapabilities,
    pub manual_probe: ManualProbeCapabilities,
}

/// Supported strategy kinds, protocol maps and profile settings.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct AntiDpiCapabilities {
    #[serde(serialize_with = "serialize_strategies")]
    pub tcp: &'static [StrategyKind],
    #[serde(serialize_with = "serialize_strategies")]
    pub udp: &'static [StrategyKind],
    pub protocol_maps: ProtocolMapCapabilities,
    pub quic_repeat: QuicRepeatCapabilities,
    pub quic_reorder: QuicReorderCapabilities,
    pub dtls_repeat: DtlsRepeatCapabilities,
    pub one_shot_repeat: OneShotRepeatCapabilities,
    pub repeat_hop_limit: DirectHopLimit,
    pub tcp_inspection: TcpInspectionCapabilities,
    pub tcp_write: TcpWriteCapabilities,
    pub http_host_case: HttpHostCaseCapabilities,
    pub tls_record_split: TlsRecordSplitCapabilities,
    pub split_markers: SplitMarkerCapabilities,
}

/// Available branches and explicit actions in named Direct protocol maps.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ProtocolMapCapabilities {
    pub tcp: &'static [&'static str],
    pub udp: &'static [&'static str],
    pub actions: &'static [&'static str],
}

/// Settings for QUIC repeats in `quic_initial_repeat` and `udp_initial_repeat`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct QuicRepeatCapabilities {
    pub max_initial_datagrams: NumericSetting<u8>,
    pub repeat_window_ms: NumericSetting<u16>,
    pub repeat_copies: NumericSetting<u8>,
    pub repeat_delay_ms: NumericSetting<u8, Option<u8>>,
    pub max_repeat_payload_bytes: NumericSetting<u32, Option<u32>>,
}

/// Time and datagram limits for an outbound QUIC Initial flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct QuicReorderCapabilities {
    pub hold_ms: NumericSetting<u8>,
    pub max_initial_datagrams: NumericSetting<u8>,
    pub initial_order: bool,
    pub inter_send_delay_ms: NumericSetting<u8, Option<u8>>,
}

/// Limits on repeat eligibility for a fragmented DTLS ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DtlsRepeatCapabilities {
    pub max_initial_datagrams: NumericSetting<u8>,
    pub default_flight_window_ms: u16,
    pub repeat_after_cookie: bool,
}

/// Pacing and limits for one-shot UDP repeat profiles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct OneShotRepeatCapabilities {
    pub repeat_delay_ms: NumericSetting<u8, Option<u8>>,
    pub repeat_window_ms: NumericSetting<u16, Option<u16>>,
    pub max_repeat_payload_bytes: NumericSetting<u32, Option<u32>>,
}

/// Inclusive bounds and default for a numeric setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct NumericSetting<T, D = T> {
    pub min: T,
    pub max: T,
    pub default: D,
}

/// Limits for manual TCP write splitting and pacing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TcpWriteCapabilities {
    pub max_boundaries: usize,
    pub inter_write_delay_ms: NumericSetting<u16>,
}

/// Bounds for padding the first supported HTTP request head.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HttpHostCaseCapabilities {
    pub move_host_space_to_user_agent: BooleanSetting,
    pub host_padding_bytes: NumericSetting<u16, Option<u16>>,
    pub host_trailing_dot: BooleanSetting,
    pub host_trailing_tab: BooleanSetting,
}

/// Limits for manual TLS record splitting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TlsRecordSplitCapabilities {
    pub max_boundaries: usize,
    pub client_hello_chunk_bytes: NumericSetting<u16, Option<u16>>,
}

/// Fixed and parameterized marker syntax shared by the split strategies.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct SplitMarkerCapabilities {
    #[serde(serialize_with = "serialize_split_markers")]
    pub names: &'static [NamedSplitMarker],
    pub max_offset_magnitude: u16,
    pub tls_extension_id: TlsExtensionIdCapability,
    pub dns_label: DnsLabelCapability,
}

/// Prefix and inclusive decimal ID bounds of the TLS extension marker.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TlsExtensionIdCapability {
    pub prefix: &'static str,
    pub min: u16,
    pub max: u16,
}

/// Prefixes and inclusive one-based bounds for right-to-left DNS label indices.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DnsLabelCapability {
    pub prefixes: [&'static str; 3],
    pub min: u8,
    pub max: u8,
}

fn serialize_split_markers<S: Serializer>(
    markers: &[NamedSplitMarker],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct Marker {
        name: &'static str,
        tls_record_split: bool,
    }

    serializer.collect_seq(markers.iter().map(|marker| Marker {
        name: marker.name,
        tls_record_split: !marker.point.is_http_only(),
    }))
}

/// TCP prefix inspection settings on named Direct outbounds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TcpInspectionCapabilities {
    pub tcp_inspection_timeout_ms: NumericSetting<u16>,
    pub tcp_inspection_max_bytes: NumericSetting<u32>,
    pub tcp_reject_before_dial: BooleanSetting,
}

/// Default for a boolean setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct BooleanSetting {
    pub default: bool,
}

impl TcpInspectionCapabilities {
    fn new() -> Self {
        Self {
            tcp_inspection_timeout_ms: NumericSetting {
                min: TcpInspectionBudget::MIN_MS,
                max: TcpInspectionBudget::MAX_MS,
                default: TcpInspectionBudget::default().as_millis(),
            },
            tcp_inspection_max_bytes: NumericSetting {
                min: TcpInspectionLimit::MIN_BYTES,
                max: TcpInspectionLimit::MAX_BYTES,
                default: TcpInspectionLimit::default().as_bytes(),
            },
            tcp_reject_before_dial: BooleanSetting {
                default: TcpInspectionSettings::DEFAULT_REJECT_BEFORE_DIAL,
            },
        }
    }
}

impl QuicRepeatCapabilities {
    fn new() -> Self {
        let defaults = QuicRepeatBudget::default();
        Self {
            max_initial_datagrams: NumericSetting {
                min: QuicRepeatBudget::MIN_INITIAL_DATAGRAMS,
                max: QuicRepeatBudget::MAX_INITIAL_DATAGRAMS,
                default: defaults.max_initial_datagrams(),
            },
            repeat_window_ms: repeat_window_capability(defaults.repeat_window_ms()),
            repeat_copies: NumericSetting {
                min: RepeatCopies::MIN,
                max: RepeatCopies::MAX,
                default: RepeatCopies::default().get(),
            },
            repeat_delay_ms: repeat_delay_capability(),
            max_repeat_payload_bytes: repeat_payload_capability(
                defaults.max_repeat_payload_bytes(),
            ),
        }
    }
}

impl OneShotRepeatCapabilities {
    fn new() -> Self {
        let defaults = OneShotRepeatBudget::default();
        Self {
            repeat_delay_ms: repeat_delay_capability(),
            repeat_window_ms: repeat_window_capability(defaults.repeat_window_ms()),
            max_repeat_payload_bytes: repeat_payload_capability(
                defaults.max_repeat_payload_bytes(),
            ),
        }
    }
}

fn repeat_window_capability<D>(default: D) -> NumericSetting<u16, D> {
    NumericSetting {
        min: QuicRepeatBudget::MIN_REPEAT_WINDOW_MS,
        max: QuicRepeatBudget::MAX_REPEAT_WINDOW_MS,
        default,
    }
}

fn repeat_payload_capability(
    default: Option<RepeatPayloadLimit>,
) -> NumericSetting<u32, Option<u32>> {
    NumericSetting {
        min: RepeatPayloadLimit::MIN_BYTES,
        max: RepeatPayloadLimit::MAX_BYTES,
        default: default.map(RepeatPayloadLimit::as_bytes),
    }
}

fn repeat_delay_capability() -> NumericSetting<u8, Option<u8>> {
    NumericSetting {
        min: RepeatDelay::MIN_MS,
        max: RepeatDelay::MAX_MS,
        default: None,
    }
}

fn serialize_strategies<S: Serializer>(
    strategies: &[StrategyKind],
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.collect_seq(strategies.iter().map(|kind| kind.as_str()))
}

/// Available outbound socket settings for named Direct routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DirectCapabilities {
    pub max_segment_size: DirectTcpOption,
    pub receive_window_clamp: DirectTcpOption,
    pub udp_dont_fragment: DirectUdpOption,
    pub udp_allow_ipv4_fragmentation: DirectUdpOption,
    pub udp_ipv4_option_padding_bytes: Ipv4OptionPaddingCapability,
    pub udp_hop_limit: DirectUdpHopLimit,
    pub udp_hop_limit_datagrams: NumericSetting<u16, Option<u16>>,
    pub tcp_hop_limit: DirectHopLimit,
    pub tcp_user_timeout_ms: TcpUserTimeoutCapability,
    pub tcp_notsent_lowat_bytes: TcpNotsentLowatCapability,
    pub ip_family: DirectIpFamilyCapability,
}

/// Supported Direct TCP thresholds for unsent bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TcpNotsentLowatCapability {
    pub available: bool,
    #[serde(flatten)]
    pub range: NumericSetting<u32, Option<u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

/// Supported Direct TCP user timeout values in milliseconds.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct TcpUserTimeoutCapability {
    pub available: bool,
    #[serde(flatten)]
    pub range: NumericSetting<u32, Option<u32>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

/// Supported lengths of the IPv4 NOP area on a named Direct UDP socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct Ipv4OptionPaddingCapability {
    pub available: bool,
    #[serde(flatten)]
    pub range: NumericSetting<u8, Option<u8>>,
    pub step: u8,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

/// The supported build and inclusive bounds for one TCP socket setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DirectTcpOption {
    pub available: bool,
    pub min_bytes: u16,
    pub max_bytes: u16,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

/// The supported build and default for one boolean UDP socket setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DirectUdpOption {
    pub available: bool,
    pub default: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

impl DirectUdpOption {
    fn ip_fragmentation() -> Self {
        Self {
            available: DIRECT_IP_OPTIONS_AVAILABLE,
            default: false,
            reason: (!DIRECT_IP_OPTIONS_AVAILABLE)
                .then_some(DirectUnavailableReason::RequiresLinuxOrWindowsBuild),
        }
    }
}

/// Supported unicast hop counts, with an absent override by default.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DirectHopLimit {
    pub available: bool,
    #[serde(flatten)]
    pub range: NumericSetting<u8, Option<u8>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub reason: Option<DirectUnavailableReason>,
}

/// UDP hop limit capability.
pub type DirectUdpHopLimit = DirectHopLimit;

impl DirectHopLimit {
    fn new(available: bool, unavailable_reason: DirectUnavailableReason) -> Self {
        Self {
            available,
            range: NumericSetting {
                min: NonZeroU8::MIN.get(),
                max: NonZeroU8::MAX.get(),
                default: None,
            },
            reason: (!available).then_some(unavailable_reason),
        }
    }
}

/// Address-family restrictions available to a named Direct route.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct DirectIpFamilyCapability {
    pub values: [&'static str; 2],
    pub default: Option<&'static str>,
}

/// The build requirement for an unavailable Direct socket setting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DirectUnavailableReason {
    RequiresLinuxBuild,
    RequiresLinuxOrWindowsBuild,
}

impl DirectTcpOption {
    fn new(min_bytes: u16, max_bytes: u16) -> Self {
        Self {
            available: DIRECT_TCP_OPTIONS_AVAILABLE,
            min_bytes,
            max_bytes,
            reason: (!DIRECT_TCP_OPTIONS_AVAILABLE)
                .then_some(DirectUnavailableReason::RequiresLinuxBuild),
        }
    }
}

/// Available one-shot probe transports and invocation modes, in stable order.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct ManualProbeCapabilities {
    pub transports: &'static [ManualProbeTransport],
    pub modes: &'static [ManualProbeMode],
    /// Request schema supported by the C ABI, if included in this build.
    pub c_abi_schema_version: Option<u32>,
    /// Manual probe modes exported by the native C ABI in this build.
    pub c_abi_modes: &'static [ManualProbeMode],
    pub http_get_body_prefix: HttpGetBodyPrefixCapabilities,
    pub http_get_range: HttpGetRangeCapabilities,
}

/// Inclusive byte bounds for a manual HTTP GET response-body expectation.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HttpGetBodyPrefixCapabilities {
    pub min_bytes: usize,
    pub max_bytes: usize,
}

/// Inclusive byte-count bounds for a manual HTTP GET range.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub struct HttpGetRangeCapabilities {
    pub min_bytes: usize,
    pub max_bytes: usize,
}

/// Select one explicit route or compare two explicit routes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ManualProbeMode {
    Compare,
    Single,
}

impl ManualProbeMode {
    const ALL: &'static [Self] = &[Self::Compare, Self::Single];
}

/// A protocol supported by the manual comparison tool.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ManualProbeTransport {
    Https,
    Http2,
    Http3,
    DiscordDiscovery,
    DiscordGateway,
}

impl ManualProbeTransport {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Https => Transport::Https.as_str(),
            Self::Http2 => Transport::Http2.as_str(),
            Self::Http3 => Transport::Http3.as_str(),
            Self::DiscordDiscovery => DISCORD_DISCOVERY_TRANSPORT,
            Self::DiscordGateway => DISCORD_GATEWAY_TRANSPORT,
        }
    }
}

impl Serialize for ManualProbeTransport {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

/// Return the capabilities of this build without reading configuration or starting a runtime.
pub fn snapshot() -> OutboundCapabilities {
    let direct_hop_limit = DirectHopLimit::new(
        DIRECT_IP_OPTIONS_AVAILABLE,
        DirectUnavailableReason::RequiresLinuxOrWindowsBuild,
    );
    OutboundCapabilities {
        schema_version: 1,
        target: env!("BLAZECORE_TARGET"),
        anti_dpi: AntiDpiCapabilities {
            tcp: StrategyKind::TCP,
            udp: StrategyKind::UDP,
            protocol_maps: ProtocolMapCapabilities {
                tcp: &["tls", "http"],
                udp: &["quic", "discord", "stun", "wireguard", "dtls"],
                actions: &["pass", "reject"],
            },
            quic_repeat: QuicRepeatCapabilities::new(),
            quic_reorder: QuicReorderCapabilities {
                hold_ms: NumericSetting {
                    min: QuicReorderBudget::MIN_HOLD_MS,
                    max: QuicReorderBudget::MAX_HOLD_MS,
                    default: QuicReorderBudget::DEFAULT_HOLD_MS,
                },
                max_initial_datagrams: NumericSetting {
                    min: QuicReorderBudget::MIN_INITIAL_DATAGRAMS,
                    max: QuicReorderBudget::MAX_INITIAL_DATAGRAMS,
                    default: QuicReorderBudget::DEFAULT_INITIAL_DATAGRAMS,
                },
                initial_order: true,
                inter_send_delay_ms: NumericSetting {
                    min: QuicReorderBudget::MIN_INTER_SEND_DELAY_MS,
                    max: QuicReorderBudget::MAX_INTER_SEND_DELAY_MS,
                    default: None,
                },
            },
            dtls_repeat: DtlsRepeatCapabilities {
                max_initial_datagrams: NumericSetting {
                    min: DtlsRepeatBudget::MIN_INITIAL_DATAGRAMS,
                    max: DtlsRepeatBudget::MAX_INITIAL_DATAGRAMS,
                    default: DtlsRepeatBudget::DEFAULT_INITIAL_DATAGRAMS,
                },
                default_flight_window_ms: DtlsRepeatBudget::DEFAULT_FLIGHT_WINDOW_MS,
                repeat_after_cookie: true,
            },
            one_shot_repeat: OneShotRepeatCapabilities::new(),
            repeat_hop_limit: DirectHopLimit::new(
                UDP_REPEAT_HOP_LIMIT_AVAILABLE,
                DirectUnavailableReason::RequiresLinuxOrWindowsBuild,
            ),
            tcp_inspection: TcpInspectionCapabilities::new(),
            tcp_write: TcpWriteCapabilities {
                max_boundaries: MAX_SPLIT_BOUNDARIES,
                inter_write_delay_ms: NumericSetting {
                    min: u16::MIN,
                    max: MAX_INTER_WRITE_DELAY_MS,
                    default: u16::from(InterWriteDelay::default().at_boundary(0)),
                },
            },
            http_host_case: HttpHostCaseCapabilities {
                move_host_space_to_user_agent: BooleanSetting { default: false },
                host_padding_bytes: NumericSetting {
                    min: HttpHostPadding::MIN_BYTES,
                    max: HttpHostPadding::MAX_BYTES,
                    default: None,
                },
                host_trailing_dot: BooleanSetting { default: false },
                host_trailing_tab: BooleanSetting { default: false },
            },
            tls_record_split: TlsRecordSplitCapabilities {
                max_boundaries: MAX_SPLIT_BOUNDARIES,
                client_hello_chunk_bytes: NumericSetting {
                    min: NonZeroU16::MIN.get(),
                    max: TlsRecordPlan::MAX_CLIENT_HELLO_CHUNK_BYTES,
                    default: None,
                },
            },
            split_markers: SplitMarkerCapabilities {
                names: HostnameSplitPoint::NAMED,
                max_offset_magnitude: NonZeroU16::MAX.get(),
                tls_extension_id: TlsExtensionIdCapability {
                    prefix: TLS_EXTENSION_MARKER_PREFIX,
                    min: u16::MIN,
                    max: u16::MAX,
                },
                dns_label: DnsLabelCapability {
                    prefixes: DnsLabelBoundary::PREFIXES,
                    min: DnsLabelIndex::MIN,
                    max: DnsLabelIndex::MAX,
                },
            },
        },
        direct: DirectCapabilities {
            max_segment_size: DirectTcpOption::new(
                MAX_SEGMENT_SIZE_MIN_BYTES,
                MAX_SEGMENT_SIZE_MAX_BYTES,
            ),
            receive_window_clamp: DirectTcpOption::new(
                RECEIVE_WINDOW_CLAMP_MIN_BYTES,
                RECEIVE_WINDOW_CLAMP_MAX_BYTES,
            ),
            udp_dont_fragment: DirectUdpOption::ip_fragmentation(),
            udp_allow_ipv4_fragmentation: DirectUdpOption::ip_fragmentation(),
            udp_ipv4_option_padding_bytes: Ipv4OptionPaddingCapability {
                available: DIRECT_IP_OPTIONS_AVAILABLE,
                range: NumericSetting {
                    min: Ipv4OptionPadding::MIN_BYTES,
                    max: Ipv4OptionPadding::MAX_BYTES,
                    default: None,
                },
                step: Ipv4OptionPadding::STEP_BYTES,
                reason: (!DIRECT_IP_OPTIONS_AVAILABLE)
                    .then_some(DirectUnavailableReason::RequiresLinuxOrWindowsBuild),
            },
            udp_hop_limit: direct_hop_limit,
            udp_hop_limit_datagrams: NumericSetting {
                min: NonZeroU16::MIN.get(),
                max: NonZeroU16::MAX.get(),
                default: None,
            },
            tcp_hop_limit: direct_hop_limit,
            tcp_user_timeout_ms: TcpUserTimeoutCapability {
                available: DIRECT_TCP_OPTIONS_AVAILABLE,
                range: NumericSetting {
                    min: TcpUserTimeout::MIN_MS,
                    max: TcpUserTimeout::MAX_MS,
                    default: None,
                },
                reason: (!DIRECT_TCP_OPTIONS_AVAILABLE)
                    .then_some(DirectUnavailableReason::RequiresLinuxBuild),
            },
            tcp_notsent_lowat_bytes: TcpNotsentLowatCapability {
                available: DIRECT_TCP_OPTIONS_AVAILABLE,
                range: NumericSetting {
                    min: NonZeroU32::MIN.get(),
                    max: NonZeroU32::MAX.get(),
                    default: None,
                },
                reason: (!DIRECT_TCP_OPTIONS_AVAILABLE)
                    .then_some(DirectUnavailableReason::RequiresLinuxBuild),
            },
            ip_family: DirectIpFamilyCapability {
                values: DirectIpFamily::VALUES.map(DirectIpFamily::as_str),
                default: None,
            },
        },
        manual_probe: ManualProbeCapabilities {
            transports: &[
                ManualProbeTransport::Https,
                ManualProbeTransport::Http2,
                ManualProbeTransport::Http3,
                ManualProbeTransport::DiscordDiscovery,
                ManualProbeTransport::DiscordGateway,
            ],
            modes: ManualProbeMode::ALL,
            c_abi_schema_version: OUTBOUND_PROBE_C_ABI_AVAILABLE
                .then_some(OUTBOUND_PROBE_C_ABI_SCHEMA_VERSION),
            c_abi_modes: if OUTBOUND_PROBE_C_ABI_AVAILABLE {
                ManualProbeMode::ALL
            } else {
                &[]
            },
            http_get_body_prefix: HttpGetBodyPrefixCapabilities {
                min_bytes: 1,
                max_bytes: BODY_SAMPLE_LIMIT,
            },
            http_get_range: HttpGetRangeCapabilities {
                min_bytes: 1,
                max_bytes: BODY_SAMPLE_LIMIT,
            },
        },
    }
}
