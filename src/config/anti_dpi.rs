use std::{
    collections::BTreeMap,
    io,
    num::{NonZeroU8, NonZeroU16},
};

use blazecore_domain::anti_dpi::{
    AbsoluteWritePlan, ClientHelloChunkPlan, DatagramStrategy, DnsLabelBoundary, DnsLabelIndex,
    DtlsRepeatBudget, HostnameMarker, HostnameSplitPoint, HostnameWritePlan, HttpHostCase,
    HttpHostOptions, HttpHostPadding, InterWriteDelay, MAX_INTER_WRITE_DELAY_MS,
    OneShotRepeatBudget, ProfileStrategies, ProtocolBranch, QuicReorderBudget, QuicRepeatBudget,
    QuicUdpProfile, RepeatCopies, RepeatDelay, RepeatPayloadLimit, Strategy, StreamStrategy,
    TLS_EXTENSION_MARKER_PREFIX, TcpPreparation, TcpProfileDecision, TcpProtocol, TcpWritePlan,
    TlsRecordBoundaries, TlsRecordPlan, TlsRecordVersion, UdpProfiles, UdpProtocolProfiles,
    UnmatchedProtocol, WriteBoundaries,
};
use serde::{Deserialize, Serialize};

use super::ResolvedClientChain;
use crate::option_util::NoneOrSome;
use crate::rules::{Network, Predicate, Protocol, Traffic};

pub(crate) const UDP_REPEAT_HOP_LIMIT_AVAILABLE: bool = cfg!(any(target_os = "linux", windows));

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "strategy", rename_all = "snake_case", deny_unknown_fields)]
pub enum AntiDpiProfileConfig {
    TlsRecordSplit(TlsRecordSplitConfig),
    TlsClientHelloCoalesce {},
    TlsClientHelloRecordVersion(TlsClientHelloRecordVersionConfig),
    QuicInitialRepeat(QuicRepeatConfig),
    QuicInitialReorder(QuicReorderConfig),
    DiscordDiscoveryRepeat(OneShotRepeatConfig),
    DtlsClientHelloRepeat(DtlsRepeatConfig),
    StunBindingRepeat(OneShotRepeatConfig),
    UdpInitialRepeat(QuicRepeatConfig),
    WireguardInitiationRepeat(OneShotRepeatConfig),
    TcpWriteSplit(TcpWriteSplitConfig),
    TcpHostnameSplit(TcpHostnameSplitConfig),
    TcpClientHelloChunk(TcpClientHelloChunkConfig),
    HttpHostCase(HttpHostCaseConfig),
    TcpPipeline {
        prepare: TcpPreparationConfig,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_write_split: Option<TcpWriteSplitConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_hostname_split: Option<TcpHostnameSplitConfig>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        tcp_client_hello_chunk: Option<TcpClientHelloChunkConfig>,
    },
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuicReorderConfig {
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    hold_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_initial_datagrams: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    initial_order: Option<Vec<u8>>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_send_delay_ms: Option<u8>,
}

impl QuicReorderConfig {
    fn budget(&self) -> io::Result<QuicReorderBudget> {
        let hold_ms = self.hold_ms.unwrap_or(QuicReorderBudget::DEFAULT_HOLD_MS);
        let mut budget = QuicReorderBudget::new(hold_ms).ok_or_else(|| {
            super::composition::invalid(format!(
                "hold_ms must be {}..={}",
                QuicReorderBudget::MIN_HOLD_MS,
                QuicReorderBudget::MAX_HOLD_MS,
            ))
        })?;
        if let Some(max_initial_datagrams) = self.max_initial_datagrams {
            budget = budget
                .with_max_initial_datagrams(max_initial_datagrams)
                .ok_or_else(|| {
                    super::composition::invalid(format!(
                        "max_initial_datagrams must be {}..={}",
                        QuicReorderBudget::MIN_INITIAL_DATAGRAMS,
                        QuicReorderBudget::MAX_INITIAL_DATAGRAMS,
                    ))
                })?;
        }
        if let Some(order) = &self.initial_order {
            budget = budget.with_initial_order(order).ok_or_else(|| {
                super::composition::invalid(
                    "initial_order must be a permutation of 1..=max_initial_datagrams",
                )
            })?;
        }
        if let Some(delay_ms) = self.inter_send_delay_ms {
            budget = budget.with_inter_send_delay_ms(delay_ms).ok_or_else(|| {
                super::composition::invalid(format!(
                    "inter_send_delay_ms must be {}..={}",
                    QuicReorderBudget::MIN_INTER_SEND_DELAY_MS,
                    QuicReorderBudget::MAX_INTER_SEND_DELAY_MS,
                ))
            })?;
        }
        Ok(budget)
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct QuicRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    max_initial_datagrams: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_window_ms: Option<u16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl QuicRepeatConfig {
    fn budget(&self) -> io::Result<QuicRepeatBudget> {
        let defaults = QuicRepeatBudget::default();
        let copies = repeat_copies(self.repeat_copies)?;
        let mut budget = QuicRepeatBudget::new(
            self.max_initial_datagrams.unwrap_or(defaults.max_initial_datagrams()),
            self.repeat_window_ms.unwrap_or(defaults.repeat_window_ms()),
        ).map(|budget| budget.with_copies(copies)).ok_or_else(|| super::composition::invalid(format!(
            "QUIC repeat requires max_initial_datagrams from 1 to {} and repeat_window_ms from 1 to {}",
            QuicRepeatBudget::MAX_INITIAL_DATAGRAMS,
            QuicRepeatBudget::MAX_REPEAT_WINDOW_MS,
        )))?;
        if let Some(delay) = repeat_delay(self.repeat_delay_ms)? {
            budget = budget.with_repeat_delay(delay);
        }
        if let Some(hop_limit) = repeat_hop_limit(self.repeat_hop_limit)? {
            budget = budget.with_repeat_hop_limit(hop_limit);
        }
        Ok(match repeat_payload_limit(self.max_repeat_payload_bytes)? {
            Some(limit) => budget.with_max_repeat_payload_bytes(limit),
            None => budget,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct OneShotRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_window_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl OneShotRepeatConfig {
    fn budget(&self) -> io::Result<OneShotRepeatBudget> {
        let mut budget = OneShotRepeatBudget::new(repeat_copies(self.repeat_copies)?);
        if let Some(delay) = repeat_delay(self.repeat_delay_ms)? {
            budget = budget.with_repeat_delay(delay);
        }
        if let Some(hop_limit) = repeat_hop_limit(self.repeat_hop_limit)? {
            budget = budget.with_repeat_hop_limit(hop_limit);
        }
        if let Some(ms) = self.repeat_window_ms {
            budget = budget.with_repeat_window_ms(ms).ok_or_else(|| {
                super::composition::invalid(format!(
                    "repeat_window_ms must be 1..={}",
                    QuicRepeatBudget::MAX_REPEAT_WINDOW_MS
                ))
            })?;
        }
        Ok(match repeat_payload_limit(self.max_repeat_payload_bytes)? {
            Some(limit) => budget.with_max_repeat_payload_bytes(limit),
            None => budget,
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct DtlsRepeatConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    repeat_copies: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_delay_ms: Option<u8>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_window_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_repeat_payload_bytes: Option<u32>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    max_initial_datagrams: Option<u8>,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    repeat_after_cookie: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    repeat_hop_limit: Option<NonZeroU8>,
}

impl DtlsRepeatConfig {
    fn budget(&self) -> io::Result<DtlsRepeatBudget> {
        let repeat = OneShotRepeatConfig {
            repeat_copies: self.repeat_copies,
            repeat_delay_ms: self.repeat_delay_ms,
            repeat_window_ms: self.repeat_window_ms,
            max_repeat_payload_bytes: self.max_repeat_payload_bytes,
            repeat_hop_limit: self.repeat_hop_limit,
        }
        .budget()?;
        let limit = self
            .max_initial_datagrams
            .unwrap_or(DtlsRepeatBudget::DEFAULT_INITIAL_DATAGRAMS);
        DtlsRepeatBudget::new(repeat, limit)
            .map(|budget| budget.with_repeat_after_cookie(self.repeat_after_cookie))
            .ok_or_else(|| {
                super::composition::invalid(format!(
                    "max_initial_datagrams must be {}..={}",
                    DtlsRepeatBudget::MIN_INITIAL_DATAGRAMS,
                    DtlsRepeatBudget::MAX_INITIAL_DATAGRAMS,
                ))
            })
    }
}

fn repeat_hop_limit(limit: Option<NonZeroU8>) -> io::Result<Option<NonZeroU8>> {
    if limit.is_some() && !UDP_REPEAT_HOP_LIMIT_AVAILABLE {
        return Err(super::composition::invalid(
            "repeat_hop_limit requires a Linux or Windows build",
        ));
    }
    Ok(limit)
}

fn repeat_payload_limit(bytes: Option<u32>) -> io::Result<Option<RepeatPayloadLimit>> {
    bytes
        .map(|bytes| {
            RepeatPayloadLimit::from_bytes(bytes).ok_or_else(|| {
                super::composition::invalid(format!(
                    "max_repeat_payload_bytes must be 1..={}",
                    RepeatPayloadLimit::MAX_BYTES
                ))
            })
        })
        .transpose()
}

fn repeat_copies(copies: Option<u8>) -> io::Result<RepeatCopies> {
    copies.map_or(Ok(RepeatCopies::default()), |copies| {
        RepeatCopies::new(copies)
            .ok_or_else(|| super::composition::invalid("repeat_copies must be 1 or 2"))
    })
}

fn repeat_delay(ms: Option<u8>) -> io::Result<Option<RepeatDelay>> {
    ms.map(|ms| {
        RepeatDelay::from_millis(ms).ok_or_else(|| {
            super::composition::invalid(format!(
                "repeat_delay_ms must be 1..={}",
                RepeatDelay::MAX_MS
            ))
        })
    })
    .transpose()
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsRecordSplitConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_split_offsets: Option<Vec<NonZeroU16>>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sni_split: Option<HostnameMarkersConfig>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    client_hello_chunk_bytes: Option<NonZeroU16>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    record_version: Option<TlsRecordVersionConfig>,
}

impl TlsRecordSplitConfig {
    fn plan(&self) -> io::Result<TlsRecordPlan> {
        let plan = if let Some(chunk_bytes) = self.client_hello_chunk_bytes {
            if self.record_split_offsets.is_some() || self.sni_split.is_some() {
                return Err(super::composition::invalid(
                    "tls_record_split.client_hello_chunk_bytes cannot be combined with record_split_offsets or sni_split",
                ));
            }
            TlsRecordPlan::for_client_hello_chunks(chunk_bytes).ok_or_else(|| {
                super::composition::invalid(
                    "tls_record_split.client_hello_chunk_bytes must be between 1 and 16383",
                )
            })?
        } else {
            self.offset_plan()?
        };
        Ok(plan.with_record_version(self.record_version.map(Into::into)))
    }

    fn offset_plan(&self) -> io::Result<TlsRecordPlan> {
        let absolute = self
            .record_split_offsets
            .as_deref()
            .map(parse_record_offsets)
            .transpose()?;
        let markers = if let Some(config) = &self.sni_split {
            let points = config.as_slice();
            if points.is_empty() {
                return Err(super::composition::invalid(
                    "tls_record_split requires a nonempty sni_split list",
                ));
            }
            let markers = parse_hostname_markers(points, "tls_record_split.sni_split")?;
            if markers.iter().any(|marker| marker.is_http_only()) {
                return Err(super::composition::invalid(
                    "tls_record_split.sni_split does not accept HTTP points",
                ));
            }
            markers
        } else {
            Vec::new()
        };
        TlsRecordPlan::new(absolute, &markers).ok_or_else(|| {
            super::composition::invalid(
                "tls_record_split accepts at most 8 boundaries including sni_split and requires unique sni_split points",
            )
        })
    }
}

fn parse_record_offsets(offsets: &[NonZeroU16]) -> io::Result<TlsRecordBoundaries> {
    TlsRecordBoundaries::new(offsets).ok_or_else(|| {
        super::composition::invalid(
            "tls_record_split requires 1 to 8 strictly increasing record_split_offsets below 16384",
        )
    })
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TlsClientHelloRecordVersionConfig {
    record_version: TlsRecordVersionConfig,
}

#[derive(Debug, Clone, Copy, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum TlsRecordVersionConfig {
    Tls10,
    Tls12,
}

impl From<TlsRecordVersionConfig> for TlsRecordVersion {
    fn from(version: TlsRecordVersionConfig) -> Self {
        match version {
            TlsRecordVersionConfig::Tls10 => Self::Tls10,
            TlsRecordVersionConfig::Tls12 => Self::Tls12,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum HostnameMarkersConfig {
    Scalar(String),
    List(Vec<String>),
}

impl HostnameMarkersConfig {
    fn as_slice(&self) -> &[String] {
        match self {
            Self::Scalar(point) => std::slice::from_ref(point),
            Self::List(points) => points,
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpHostnameSplitConfig {
    points: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    write_offsets: Vec<NonZeroU16>,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpHostnameSplitConfig {
    fn plan(&self) -> io::Result<HostnameWritePlan> {
        let points = parse_hostname_markers(&self.points, "tcp_hostname_split")?;
        let plan = HostnameWritePlan::new(&points, &self.write_offsets).ok_or_else(|| {
            super::composition::invalid(
                "tcp_hostname_split requires at least one point, unique points, strictly increasing write_offsets, and at most 8 total boundaries",
            )
        })?;
        let delay = parse_write_delays(
            "tcp_hostname_split",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(plan.with_inter_write_delay(delay))
    }
}

fn parse_hostname_markers(points: &[String], field: &str) -> io::Result<Vec<HostnameMarker>> {
    points
        .iter()
        .map(|value| {
            parse_hostname_marker(value).ok_or_else(|| {
                super::composition::invalid(format!("{field} has an invalid point: {value:?}"))
            })
        })
        .collect()
}

fn parse_hostname_marker(value: &str) -> Option<HostnameMarker> {
    let (base, suffix) = value
        .find(['+', '-'])
        .map_or((value, ""), |index| value.split_at(index));
    let point = if let Some(marker) = HostnameSplitPoint::NAMED
        .iter()
        .find(|marker| marker.name == base)
    {
        marker.point
    } else {
        parse_parameterized_split_point(base)?
    };
    let Some((&sign, digits)) = suffix.as_bytes().split_first() else {
        return Some(point.into());
    };
    if !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let magnitude = i32::from(suffix[1..].parse::<NonZeroU16>().ok()?.get());
    let delta = if sign == b'-' { -magnitude } else { magnitude };
    Some(HostnameMarker::new(point, delta))
}

fn parse_parameterized_split_point(base: &str) -> Option<HostnameSplitPoint> {
    if let Some(id) = base.strip_prefix(TLS_EXTENSION_MARKER_PREFIX) {
        if !id.bytes().all(|byte| byte.is_ascii_digit()) {
            return None;
        }
        return Some(HostnameSplitPoint::TlsExtensionStart(id.parse().ok()?));
    }
    let (boundary, index) = [
        DnsLabelBoundary::Start,
        DnsLabelBoundary::Middle,
        DnsLabelBoundary::End,
    ]
    .into_iter()
    .zip(DnsLabelBoundary::PREFIXES)
    .find_map(|(boundary, prefix)| base.strip_prefix(prefix).map(|index| (boundary, index)))?;
    if !index.bytes().all(|byte| byte.is_ascii_digit()) {
        return None;
    }
    Some(HostnameSplitPoint::DnsLabel(
        boundary,
        DnsLabelIndex::new(index.parse().ok()?)?,
    ))
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpWriteSplitConfig {
    first_write_bytes: NonZeroU16,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    additional_write_boundaries: Vec<NonZeroU16>,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpWriteSplitConfig {
    fn plan(&self) -> io::Result<AbsoluteWritePlan> {
        let boundaries =
            WriteBoundaries::new(self.first_write_bytes, &self.additional_write_boundaries)
                .ok_or_else(|| {
                    super::composition::invalid(
                        "tcp_write_split requires at most 8 strictly increasing write boundaries",
                    )
                })?;
        let delay = parse_write_delays(
            "tcp_write_split",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(AbsoluteWritePlan::with_delays(boundaries, delay))
    }
}

fn is_absent_or_zero(value: &Option<u16>) -> bool {
    value.unwrap_or_default() == 0
}

fn deserialize_present<'de, D, T>(deserializer: D) -> Result<Option<T>, D::Error>
where
    D: serde::Deserializer<'de>,
    T: Deserialize<'de>,
{
    T::deserialize(deserializer).map(Some)
}

fn parse_write_delays(
    strategy: &str,
    uniform: Option<u16>,
    sequence: Option<&[u16]>,
) -> io::Result<InterWriteDelay> {
    use super::composition::invalid;

    match (uniform, sequence) {
        (Some(_), Some(_)) => Err(invalid(format!(
            "{strategy} cannot combine inter_write_delay_ms and inter_write_delays_ms"
        ))),
        (None, Some(sequence)) => InterWriteDelay::from_sequence(sequence).ok_or_else(|| invalid(format!(
            "{strategy}.inter_write_delays_ms requires 1 to 8 values in 0..={MAX_INTER_WRITE_DELAY_MS}"
        ))),
        (uniform, None) => InterWriteDelay::from_millis(uniform.unwrap_or_default()).ok_or_else(|| invalid(format!(
            "{strategy}.inter_write_delay_ms must be 0..={MAX_INTER_WRITE_DELAY_MS}"
        ))),
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct TcpClientHelloChunkConfig {
    chunk_bytes: NonZeroU16,
    #[serde(
        default,
        skip_serializing_if = "is_absent_or_zero",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delay_ms: Option<u16>,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    inter_write_delays_ms: Option<Vec<u16>>,
}

impl TcpClientHelloChunkConfig {
    fn plan(&self) -> io::Result<ClientHelloChunkPlan> {
        let delay = parse_write_delays(
            "tcp_client_hello_chunk",
            self.inter_write_delay_ms,
            self.inter_write_delays_ms.as_deref(),
        )?;
        Ok(ClientHelloChunkPlan::new(self.chunk_bytes, delay))
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct HttpHostCaseConfig {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    host_spelling: Option<String>,
    #[serde(default)]
    mix_domain_case: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    trim_host_ows: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    move_host_space_to_user_agent: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_trailing_dot: bool,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    host_trailing_tab: bool,
    #[serde(
        default,
        skip_serializing_if = "Option::is_none",
        deserialize_with = "deserialize_present"
    )]
    host_padding_bytes: Option<u16>,
}

impl HttpHostCaseConfig {
    fn settings(&self) -> io::Result<HttpHostCase> {
        if self.trim_host_ows && self.move_host_space_to_user_agent {
            return Err(super::composition::invalid(
                "move_host_space_to_user_agent conflicts with trim_host_ows",
            ));
        }
        let host_padding = self
            .host_padding_bytes
            .map(|bytes| {
                HttpHostPadding::new(bytes).ok_or_else(|| {
                    super::composition::invalid(format!(
                        "host_padding_bytes must be between {} and {}",
                        HttpHostPadding::MIN_BYTES,
                        HttpHostPadding::MAX_BYTES,
                    ))
                })
            })
            .transpose()?;
        HttpHostCase::with_host_options(
            self.host_spelling.as_deref(),
            HttpHostOptions {
                mix_domain_case: self.mix_domain_case,
                trim_host_ows: self.trim_host_ows,
                move_host_space_to_user_agent: self.move_host_space_to_user_agent,
                host_trailing_dot: self.host_trailing_dot,
                host_trailing_tab: self.host_trailing_tab,
                host_padding,
            },
        )
        .ok_or_else(|| {
            super::composition::invalid(
                "http_host_case requires valid host_spelling (a case variant of Host), mix_domain_case, trim_host_ows, move_host_space_to_user_agent, host_trailing_dot, host_trailing_tab, or host_padding_bytes",
            )
        })
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "strategy", rename_all = "snake_case", deny_unknown_fields)]
pub enum TcpPreparationConfig {
    TlsRecordSplit(TlsRecordSplitConfig),
    TlsClientHelloCoalesce {},
    TlsClientHelloRecordVersion(TlsClientHelloRecordVersionConfig),
    HttpHostCase(HttpHostCaseConfig),
}

impl TcpPreparationConfig {
    fn settings(&self) -> io::Result<TcpPreparation> {
        match self {
            Self::TlsRecordSplit(config) => config.plan().map(TcpPreparation::TlsRecordSplit),
            Self::TlsClientHelloCoalesce {} => Ok(TcpPreparation::TlsClientHelloCoalesce),
            Self::TlsClientHelloRecordVersion(config) => Ok(
                TcpPreparation::TlsClientHelloRecordVersion(config.record_version.into()),
            ),
            Self::HttpHostCase(config) => config.settings().map(TcpPreparation::HttpHostCase),
        }
    }
}

impl AntiDpiProfileConfig {
    pub(super) fn to_strategy(&self) -> io::Result<Strategy> {
        match self {
            Self::TlsRecordSplit(config) => Ok(Strategy::Stream(StreamStrategy::TlsRecordSplit(
                config.plan()?,
            ))),
            Self::TlsClientHelloCoalesce {} => {
                Ok(Strategy::Stream(StreamStrategy::TlsClientHelloCoalesce))
            }
            Self::TlsClientHelloRecordVersion(config) => Ok(Strategy::Stream(
                StreamStrategy::TlsClientHelloRecordVersion(config.record_version.into()),
            )),
            Self::QuicInitialRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::QuicInitialRepeat(config.budget()?),
            )),
            Self::QuicInitialReorder(config) => Ok(Strategy::Datagram(
                DatagramStrategy::QuicInitialReorder(config.budget()?),
            )),
            Self::DiscordDiscoveryRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::DiscordDiscoveryRepeat(config.budget()?),
            )),
            Self::DtlsClientHelloRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::DtlsClientHelloRepeat(config.budget()?),
            )),
            Self::StunBindingRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::StunBindingRepeat(config.budget()?),
            )),
            Self::UdpInitialRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::UdpInitialRepeat(config.budget()?),
            )),
            Self::WireguardInitiationRepeat(config) => Ok(Strategy::Datagram(
                DatagramStrategy::WireguardInitiationRepeat(config.budget()?),
            )),
            Self::TcpWriteSplit(config) => Ok(Strategy::Stream(StreamStrategy::TcpWriteSplit(
                config.plan()?,
            ))),
            Self::TcpHostnameSplit(config) => Ok(Strategy::Stream(
                StreamStrategy::TcpHostnameSplit(config.plan()?),
            )),
            Self::TcpClientHelloChunk(config) => Ok(Strategy::Stream(
                StreamStrategy::TcpClientHelloChunk(config.plan()?),
            )),
            Self::HttpHostCase(config) => config.settings().map(Strategy::HttpHostCase),
            Self::TcpPipeline {
                prepare,
                tcp_write_split,
                tcp_hostname_split,
                tcp_client_hello_chunk,
            } => {
                let prepare = prepare.settings()?;
                let write = match (tcp_write_split, tcp_hostname_split, tcp_client_hello_chunk) {
                    (Some(config), None, None) => TcpWritePlan::Absolute(config.plan()?),
                    (None, Some(config), None) => TcpWritePlan::Hostname(config.plan()?),
                    (None, None, Some(config)) => TcpWritePlan::ClientHelloChunk(config.plan()?),
                    _ => {
                        return Err(super::composition::invalid(
                            "tcp_pipeline requires exactly one write step: tcp_write_split, tcp_hostname_split, or tcp_client_hello_chunk",
                        ));
                    }
                };
                Ok(Strategy::TcpPipeline { prepare, write })
            }
        }
    }
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
pub(crate) enum ProfileBinding {
    Named(String),
    ByTransport(TransportProfileNames),
    ByTcpProtocol(ProtocolTransportProfileNames),
    ByUdpProtocol(UdpProtocolBindingNames),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TransportProfileNames {
    tcp: String,
    udp: String,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProtocolTransportProfileNames {
    tcp: TcpProtocolProfileNames,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    udp: Option<String>,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct TcpProtocolProfileNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tls: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    http: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "UnmatchedProtocolConfig::is_pass")]
    unmatched: UnmatchedProtocolConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct UdpProtocolBindingNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    tcp: Option<TcpProfileNames>,
    udp: UdpProtocolProfileNames,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum TcpProfileNames {
    Fixed(String),
    ByProtocol(TcpProtocolProfileNames),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct UdpProtocolProfileNames {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    quic: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    discord: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stun: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wireguard: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    dtls: Option<ProtocolBranchConfig>,
    #[serde(default, skip_serializing_if = "UnmatchedProtocolConfig::is_pass")]
    unmatched: UnmatchedProtocolConfig,
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum ProtocolBranchConfig {
    Named(String),
    Action(ProtocolActionConfig),
}

#[derive(Debug, Clone, Deserialize, Serialize)]
#[serde(tag = "action", rename_all = "snake_case", deny_unknown_fields)]
enum ProtocolActionConfig {
    Pass {},
    Reject {},
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
enum UnmatchedProtocolConfig {
    #[default]
    Pass,
    Reject,
}

impl UnmatchedProtocolConfig {
    fn is_pass(&self) -> bool {
        *self == Self::Pass
    }
}

impl From<UnmatchedProtocolConfig> for UnmatchedProtocol {
    fn from(config: UnmatchedProtocolConfig) -> Self {
        match config {
            UnmatchedProtocolConfig::Pass => Self::Pass,
            UnmatchedProtocolConfig::Reject => Self::Reject,
        }
    }
}

#[derive(Debug, Clone, Serialize)]
#[serde(transparent)]
pub struct AntiDpiProfileRef {
    binding: ProfileBinding,
    #[serde(skip)]
    strategies: Option<ProfileStrategies>,
}

impl AntiDpiProfileRef {
    pub(super) fn named(name: String) -> Self {
        Self::new(ProfileBinding::Named(name))
    }

    pub(super) fn new(binding: ProfileBinding) -> Self {
        Self {
            binding,
            strategies: None,
        }
    }

    pub(super) fn bind(
        &mut self,
        profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    ) -> io::Result<()> {
        let strategies = match &self.binding {
            ProfileBinding::Named(name) => {
                ProfileStrategies::single(resolve_profile(profiles, name)?)
            }
            ProfileBinding::ByTransport(names) => bind_transport_profiles(profiles, names)?,
            ProfileBinding::ByTcpProtocol(names) => {
                let udp = names
                    .udp
                    .as_deref()
                    .map(|name| resolve_udp_profile(profiles, name))
                    .transpose()?;
                bind_tcp_protocol_profiles(profiles, &names.tcp, udp)?
            }
            ProfileBinding::ByUdpProtocol(names) => bind_udp_protocol_profiles(profiles, names)?,
        };
        self.strategies = Some(strategies);
        Ok(())
    }

    pub(super) fn validate_chains(
        &self,
        chains: &NoneOrSome<ResolvedClientChain>,
    ) -> io::Result<()> {
        use super::composition::{clients, direct_only, invalid};

        if !chains.iter().all(|chain| direct_only(&chain.hops)) {
            return Err(invalid(
                "anti_dpi requires one Direct hop in every route alternative",
            ));
        }
        let strategies = self.strategies()?;
        let chain_clients = || {
            chains
                .iter()
                .flat_map(|chain| chain.hops.iter())
                .flat_map(clients)
        };
        if !strategies.supports_tcp()
            && let Some(option) = chain_clients().find_map(|client| {
                client
                    .protocol
                    .max_segment_size()
                    .map(|_| "max_segment_size")
                    .or_else(|| {
                        client
                            .protocol
                            .receive_window_clamp()
                            .map(|_| "receive_window_clamp")
                    })
                    .or_else(|| client.protocol.tcp_hop_limit().map(|_| "tcp_hop_limit"))
                    .or_else(|| {
                        client
                            .protocol
                            .tcp_user_timeout_ms()
                            .map(|_| "tcp_user_timeout_ms")
                    })
                    .or_else(|| {
                        client
                            .protocol
                            .tcp_notsent_lowat_bytes()
                            .map(|_| "tcp_notsent_lowat_bytes")
                    })
            })
        {
            return Err(invalid(format!(
                "{option} requires a TCP-capable anti_dpi binding"
            )));
        }
        if strategies.udp().is_none()
            && let Some(option) = chain_clients().find_map(|client| {
                client
                    .protocol
                    .udp_dont_fragment()
                    .then_some("udp_dont_fragment")
                    .or_else(|| client.protocol.udp_hop_limit().map(|_| "udp_hop_limit"))
                    .or_else(|| {
                        client
                            .protocol
                            .udp_ipv4_option_padding_bytes()
                            .map(|_| "udp_ipv4_option_padding_bytes")
                    })
                    .or(client
                        .protocol
                        .udp_allow_ipv4_fragmentation()
                        .then_some("udp_allow_ipv4_fragmentation"))
            })
        {
            return Err(invalid(format!(
                "{option} requires a UDP-capable anti_dpi binding"
            )));
        }
        let plans = strategies.tcp_protocols().map_or_else(
            || [strategies.fixed(), None],
            |profiles| [profiles.tls, profiles.http],
        );
        let write_strategy = plans
            .into_iter()
            .flatten()
            .copied()
            .find_map(write_strategy_kind);
        if let Some(strategy) = write_strategy
            && chain_clients().any(|client| {
                client
                    .tcp_settings
                    .as_ref()
                    .is_some_and(|tcp| !tcp.no_delay)
            })
        {
            return Err(invalid(format!(
                "{strategy} requires TCP_NODELAY on every route alternative"
            )));
        }
        Ok(())
    }

    pub(crate) fn strategies(&self) -> io::Result<&ProfileStrategies> {
        self.strategies
            .as_ref()
            .ok_or_else(|| super::composition::invalid("unbound anti_dpi profile"))
    }

    pub(super) fn set_tcp_inspection_timeout(&mut self, milliseconds: u16) -> io::Result<()> {
        use super::composition::invalid;
        use blazecore_domain::anti_dpi::TcpInspectionBudget;

        let budget = TcpInspectionBudget::from_millis(milliseconds).ok_or_else(|| {
            invalid(format!(
                "tcp_inspection_timeout_ms must be 1..={}",
                TcpInspectionBudget::MAX_MS
            ))
        })?;
        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_inspection_budget(budget) {
            return Err(invalid(
                "tcp_inspection_timeout_ms requires an inspectable TCP anti_dpi binding",
            ));
        }
        Ok(())
    }

    pub(super) fn set_tcp_inspection_max_bytes(&mut self, max_bytes: u32) -> io::Result<()> {
        use super::composition::invalid;
        use blazecore_domain::anti_dpi::TcpInspectionLimit;

        let limit = TcpInspectionLimit::from_bytes(max_bytes).ok_or_else(|| {
            invalid(format!(
                "tcp_inspection_max_bytes must be 1..={}",
                TcpInspectionLimit::MAX_BYTES
            ))
        })?;
        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_inspection_limit(limit) {
            return Err(invalid(
                "tcp_inspection_max_bytes requires an inspectable TCP anti_dpi binding",
            ));
        }
        Ok(())
    }

    pub(super) fn set_tcp_reject_before_dial(&mut self) -> io::Result<()> {
        use super::composition::invalid;

        let strategies = self
            .strategies
            .as_mut()
            .ok_or_else(|| invalid("unbound anti_dpi profile"))?;
        if !strategies.set_tcp_reject_before_dial() {
            return Err(invalid(TCP_REJECT_BEFORE_DIAL_REQUIRES));
        }
        Ok(())
    }

    pub(super) fn validate_transport(&self, predicate: &Predicate) -> io::Result<()> {
        use super::composition::invalid;

        let strategies = self.strategies()?;
        if !strategies.supports_tcp() {
            if !predicate.may_match_network(Network::Udp)
                && predicate.may_match_network(Network::Tcp)
            {
                return Err(invalid(
                    "anti_dpi UDP profile is incompatible with a TCP-only rule",
                ));
            }
        } else if strategies.udp().is_none()
            && !predicate.may_match_network(Network::Tcp)
            && predicate.may_match_network(Network::Udp)
        {
            return Err(invalid(
                "anti_dpi TCP profile is incompatible with a UDP-only rule",
            ));
        }
        if let Some(message) = strict_protocol_error(strategies, predicate) {
            return Err(invalid(message));
        }
        Ok(())
    }
}

pub(super) const TCP_REJECT_BEFORE_DIAL_REQUIRES: &str =
    "tcp_reject_before_dial requires a TCP anti_dpi protocol map that can reject";

fn strict_protocol_error(
    strategies: &ProfileStrategies,
    predicate: &Predicate,
) -> Option<&'static str> {
    let strict_tcp = strategies.can_reject_tcp();
    let udp = strategies.udp();
    let strict_udp = match udp {
        Some(UdpProfiles::ByProtocol(map)) if map.can_reject() => Some(map),
        _ => None,
    };
    if !strict_tcp && strict_udp.is_none() {
        return None;
    }

    let tcp = tcp_protocol_match(strategies, predicate);
    if tcp == ProtocolMatch::Accepted {
        return None;
    }
    if let Some(map) = strict_udp {
        match udp_protocol_match(map, predicate) {
            ProtocolMatch::Accepted => return None,
            ProtocolMatch::Rejected => {
                return Some(
                    "anti_dpi strict UDP protocol map rejects every possible match for this rule",
                );
            }
            ProtocolMatch::Unreachable => {}
        }
    } else if udp.is_some() && predicate.may_match_network(Network::Udp) {
        return None;
    }
    (strict_tcp && tcp == ProtocolMatch::Rejected)
        .then_some("anti_dpi strict TCP protocol map rejects every possible match for this rule")
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProtocolMatch {
    Unreachable,
    Rejected,
    Accepted,
}

fn tcp_protocol_match(strategies: &ProfileStrategies, predicate: &Predicate) -> ProtocolMatch {
    if !strategies.supports_tcp() {
        return ProtocolMatch::Unreachable;
    }
    // Both routing and TCP profile selection use the same StreamProbe classification.
    let classes = [
        (Some(Protocol::Tls), Some(TcpProtocol::Tls)),
        (Some(Protocol::Http), Some(TcpProtocol::Http)),
        (None, None),
    ];
    let mut result = ProtocolMatch::Unreachable;
    for (protocol, profile_protocol) in classes {
        if !predicate.may_match_traffic(Traffic {
            network: Network::Tcp,
            protocol,
        }) {
            continue;
        }
        if !matches!(
            strategies.for_tcp(profile_protocol),
            TcpProfileDecision::Reject(_)
        ) {
            return ProtocolMatch::Accepted;
        }
        result = ProtocolMatch::Rejected;
    }
    result
}

fn udp_protocol_match(map: UdpProtocolProfiles, predicate: &Predicate) -> ProtocolMatch {
    // Classification during routing can time out before the selected profile
    // observes its first datagram, so an unclassified route can still be viable.
    if predicate.may_match_traffic(Traffic::UDP) {
        return ProtocolMatch::Accepted;
    }
    let admit_unmatched = map.unmatched() == UnmatchedProtocol::Pass;
    let admitted = |branch: Option<ProtocolBranch<DatagramStrategy>>| {
        branch.map_or(admit_unmatched, |branch| {
            !matches!(branch, ProtocolBranch::Reject)
        })
    };
    let classes = [
        (Protocol::Quic, admitted(map.quic_branch())),
        (Protocol::Discord, admitted(map.discord_branch())),
        (Protocol::Stun, admitted(map.stun_branch())),
        (Protocol::Dtls, admitted(map.dtls_branch())),
        (Protocol::Wireguard, admitted(map.wireguard_branch())),
    ];
    let mut result = ProtocolMatch::Unreachable;
    for (protocol, admitted) in classes {
        if !predicate.may_match_traffic(Traffic {
            network: Network::Udp,
            protocol: Some(protocol),
        }) {
            continue;
        }
        if admitted {
            return ProtocolMatch::Accepted;
        }
        result = ProtocolMatch::Rejected;
    }
    result
}

pub(super) fn write_strategy_kind(strategy: Strategy) -> Option<&'static str> {
    match strategy {
        Strategy::Stream(StreamStrategy::TcpHostnameSplit(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Hostname(_),
            ..
        } => Some("tcp_hostname_split"),
        Strategy::Stream(StreamStrategy::TcpWriteSplit(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::Absolute(_),
            ..
        } => Some("tcp_write_split"),
        Strategy::Stream(StreamStrategy::TcpClientHelloChunk(_))
        | Strategy::TcpPipeline {
            write: TcpWritePlan::ClientHelloChunk(_),
            ..
        } => Some("tcp_client_hello_chunk"),
        _ => None,
    }
}

pub(super) fn resolve_profile(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    name: &str,
) -> io::Result<Strategy> {
    let profile = profiles
        .get(name)
        .filter(|_| !name.trim().is_empty())
        .ok_or_else(|| {
            super::composition::invalid(format!("unknown anti_dpi profile: {name:?}"))
        })?;
    profile.to_strategy()
}

fn bind_transport_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &TransportProfileNames,
) -> io::Result<ProfileStrategies> {
    use super::composition::invalid;

    let tcp = resolve_profile(profiles, &names.tcp)?;
    if tcp.is_udp() {
        return Err(invalid("anti_dpi.tcp requires a TCP profile"));
    }
    let udp = resolve_udp_profile(profiles, &names.udp)?;
    ProfileStrategies::tcp_and_udp(tcp, udp)
        .ok_or_else(|| invalid("anti_dpi.tcp requires a TCP profile"))
}

fn resolve_udp_profile(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    name: &str,
) -> io::Result<DatagramStrategy> {
    resolve_profile(profiles, name)?
        .datagram()
        .ok_or_else(|| super::composition::invalid("anti_dpi.udp requires a UDP profile"))
}

fn resolve_protocol_branch<T>(
    branch: Option<&ProtocolBranchConfig>,
    resolve: impl FnOnce(&str) -> io::Result<T>,
) -> io::Result<Option<ProtocolBranch<T>>> {
    match branch {
        Some(ProtocolBranchConfig::Named(name)) => {
            resolve(name).map(ProtocolBranch::Profile).map(Some)
        }
        Some(ProtocolBranchConfig::Action(ProtocolActionConfig::Pass {})) => {
            Ok(Some(ProtocolBranch::Pass))
        }
        Some(ProtocolBranchConfig::Action(ProtocolActionConfig::Reject {})) => {
            Ok(Some(ProtocolBranch::Reject))
        }
        None => Ok(None),
    }
}

fn bind_tcp_protocol_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &TcpProtocolProfileNames,
    udp: Option<DatagramStrategy>,
) -> io::Result<ProfileStrategies> {
    use super::composition::invalid;

    if ![names.tls.as_ref(), names.http.as_ref()]
        .into_iter()
        .flatten()
        .any(|branch| matches!(branch, ProtocolBranchConfig::Named(_)))
    {
        return Err(invalid(
            "anti_dpi.tcp requires at least one of tls or http to name a profile",
        ));
    }
    let resolve = |name: &str| resolve_profile(profiles, name);
    let tls = resolve_protocol_branch(names.tls.as_ref(), resolve)?;
    let http = resolve_protocol_branch(names.http.as_ref(), resolve)?;
    ProfileStrategies::tcp_by_protocol_branches(tls, http, udp, names.unmatched.into())
        .ok_or_else(|| invalid("anti_dpi.tcp.tls and anti_dpi.tcp.http require TCP profiles"))
}

fn bind_udp_protocol_profiles(
    profiles: &BTreeMap<String, AntiDpiProfileConfig>,
    names: &UdpProtocolBindingNames,
) -> io::Result<ProfileStrategies> {
    use super::composition::invalid;

    let quic = resolve_protocol_branch(names.udp.quic.as_ref(), |name| {
        match resolve_profile(profiles, name)?.datagram() {
            Some(DatagramStrategy::QuicInitialRepeat(budget)) => Ok(QuicUdpProfile::Repeat(budget)),
            Some(DatagramStrategy::QuicInitialReorder(budget)) => {
                Ok(QuicUdpProfile::Reorder(budget))
            }
            _ => Err(invalid(
                "anti_dpi.udp.quic requires quic_initial_repeat or quic_initial_reorder",
            )),
        }
    })?;
    let discord =
        resolve_protocol_branch(names.udp.discord.as_ref(), |name| {
            match resolve_profile(profiles, name)?.datagram() {
                Some(DatagramStrategy::DiscordDiscoveryRepeat(budget)) => Ok(budget),
                _ => Err(invalid(
                    "anti_dpi.udp.discord requires discord_discovery_repeat",
                )),
            }
        })?;
    let stun = resolve_protocol_branch(names.udp.stun.as_ref(), |name| {
        match resolve_profile(profiles, name)?.datagram() {
            Some(DatagramStrategy::StunBindingRepeat(budget)) => Ok(budget),
            _ => Err(invalid("anti_dpi.udp.stun requires stun_binding_repeat")),
        }
    })?;
    let wireguard = resolve_protocol_branch(names.udp.wireguard.as_ref(), |name| {
        let strategy = resolve_profile(profiles, name)?;
        match strategy.datagram() {
            Some(DatagramStrategy::WireguardInitiationRepeat(budget)) => Ok(budget),
            _ => Err(invalid(
                "anti_dpi.udp.wireguard requires wireguard_initiation_repeat",
            )),
        }
    })?;
    let dtls = resolve_protocol_branch(names.udp.dtls.as_ref(), |name| {
        let strategy = resolve_profile(profiles, name)?;
        match strategy.datagram() {
            Some(DatagramStrategy::DtlsClientHelloRepeat(budget)) => Ok(budget),
            _ => Err(invalid(
                "anti_dpi.udp.dtls requires dtls_client_hello_repeat",
            )),
        }
    })?;
    let udp = UdpProtocolProfiles::with_quic_profile(
        quic,
        discord,
        stun,
        wireguard,
        dtls,
        names.udp.unmatched.into(),
    )
        .ok_or_else(|| {
            invalid(
                "anti_dpi.udp requires at least one of quic, discord, stun, wireguard, or dtls to name a profile",
            )
        })?;
    let tcp = match &names.tcp {
        None => None,
        Some(TcpProfileNames::Fixed(name)) => {
            Some(ProfileStrategies::single(resolve_profile(profiles, name)?))
        }
        Some(TcpProfileNames::ByProtocol(names)) => {
            Some(bind_tcp_protocol_profiles(profiles, names, None)?)
        }
    };
    ProfileStrategies::udp_by_protocol(tcp, udp)
        .ok_or_else(|| invalid("anti_dpi.tcp requires a TCP profile"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use blazecore_domain::anti_dpi::StrategyKind;

    #[test]
    fn udp_repeat_hop_limit_is_typed_and_requires_linux_or_windows() {
        for strategy in [
            "quic_initial_repeat",
            "udp_initial_repeat",
            "discord_discovery_repeat",
            "dtls_client_hello_repeat",
            "stun_binding_repeat",
            "wireguard_initiation_repeat",
        ] {
            let config: AntiDpiProfileConfig =
                serde_json::from_value(json!({"strategy": strategy})).unwrap();
            assert_eq!(
                config
                    .to_strategy()
                    .unwrap()
                    .datagram()
                    .unwrap()
                    .repeat_hop_limit(),
                None
            );
            for hop_limit in [NonZeroU8::MIN, NonZeroU8::MAX] {
                let input = json!({"strategy": strategy, "repeat_hop_limit": hop_limit});
                let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&config).unwrap(), input);
                let result = config.to_strategy();
                if UDP_REPEAT_HOP_LIMIT_AVAILABLE {
                    assert_eq!(
                        result.unwrap().datagram().unwrap().repeat_hop_limit(),
                        Some(hop_limit),
                    );
                } else {
                    assert_eq!(
                        result.unwrap_err().to_string(),
                        "repeat_hop_limit requires a Linux or Windows build",
                    );
                }
            }
        }
    }

    #[test]
    fn udp_repeat_hop_limit_rejects_invalid_values_and_reorder() {
        for value in [Value::Null, json!(0), json!(-1), json!(256), json!("37")] {
            let config = json!({"strategy": "stun_binding_repeat", "repeat_hop_limit": value});
            assert!(serde_json::from_value::<AntiDpiProfileConfig>(config).is_err());
        }
        let config = json!({"strategy": "quic_initial_reorder", "repeat_hop_limit": 37});
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(config).is_err());
    }

    #[test]
    fn quic_initial_reorder_hold_is_optional_and_bounded() {
        for (input, expected) in [(None, 20), (Some(1), 1), (Some(100), 100)] {
            let mut profile = json!({"strategy": "quic_initial_reorder"});
            if let Some(ms) = input {
                profile["hold_ms"] = json!(ms);
            }
            let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), profile);
            let strategy = config.to_strategy().unwrap().datagram().unwrap();
            assert!(
                matches!(strategy, DatagramStrategy::QuicInitialReorder(budget)
                if budget.hold_ms() == expected)
            );
            assert_eq!(strategy.quic_repeat_budget(), None);
        }
        for ms in [0, 101] {
            let config: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "quic_initial_reorder", "hold_ms": ms,
            }))
            .unwrap();
            assert!(config.to_strategy().is_err());
        }
        for (field, invalid) in [("hold_ms", Value::Null), ("repeat_copies", json!(1))] {
            let mut profile = json!({"strategy": "quic_initial_reorder"});
            profile[field] = invalid;
            assert!(serde_json::from_value::<AntiDpiProfileConfig>(profile).is_err());
        }
    }

    #[test]
    fn quic_initial_reorder_datagram_limit_is_optional_and_bounded() {
        for (input, expected) in [(None, 2), (Some(2), 2), (Some(3), 3), (Some(4), 4)] {
            let mut profile = json!({"strategy": "quic_initial_reorder"});
            if let Some(limit) = input {
                profile["max_initial_datagrams"] = json!(limit);
            }
            let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), profile);
            assert!(matches!(
                config.to_strategy().unwrap().datagram(),
                Some(DatagramStrategy::QuicInitialReorder(budget))
                    if budget.max_initial_datagrams() == expected
            ));
        }
        for limit in [1, 5] {
            let config: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "quic_initial_reorder", "max_initial_datagrams": limit,
            }))
            .unwrap();
            assert!(config.to_strategy().is_err());
        }
    }
    use serde_json::{Value, json};

    #[test]
    fn quic_initial_reorder_requires_an_exact_permutation_and_bounded_spacing() {
        let profile = json!({
            "strategy": "quic_initial_reorder",
            "max_initial_datagrams": 4,
            "initial_order": [3, 1, 4, 2],
            "inter_send_delay_ms": 50,
        });
        let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), profile);
        let Some(DatagramStrategy::QuicInitialReorder(budget)) =
            config.to_strategy().unwrap().datagram()
        else {
            panic!("expected QUIC reorder");
        };
        assert_eq!(budget.initial_order(), Some(&[3, 1, 4, 2][..]));
        assert_eq!(budget.inter_send_delay_ms(), Some(50));
        assert!(budget.with_max_initial_datagrams(3).is_none());
        for (field, invalid) in [
            ("initial_order", json!([1, 2, 3])),
            ("initial_order", json!([1, 2, 2, 4])),
            ("initial_order", json!([0, 1, 2, 3])),
            ("initial_order", json!([1, 2, 3, 5])),
            ("inter_send_delay_ms", json!(0)),
            ("inter_send_delay_ms", json!(51)),
        ] {
            let mut profile = profile.clone();
            profile[field] = invalid;
            let config: AntiDpiProfileConfig = serde_json::from_value(profile).unwrap();
            assert!(config.to_strategy().is_err(), "{field}");
        }
        for field in ["initial_order", "inter_send_delay_ms"] {
            let mut profile = profile.clone();
            profile[field] = Value::Null;
            assert!(serde_json::from_value::<AntiDpiProfileConfig>(profile).is_err());
        }
    }

    #[test]
    fn dtls_client_hello_repeat_datagram_limit_is_optional_and_bounded() {
        for (limit, expected, window) in
            [(None, 1, None), (Some(1), 1, None), (Some(4), 4, Some(300))]
        {
            let mut profile = json!({"strategy": "dtls_client_hello_repeat"});
            if let Some(limit) = limit {
                profile["max_initial_datagrams"] = json!(limit);
            }
            let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), profile);
            let Some(DatagramStrategy::DtlsClientHelloRepeat(budget)) =
                config.to_strategy().unwrap().datagram()
            else {
                panic!("expected a DTLS profile");
            };
            assert_eq!(budget.max_initial_datagrams(), expected);
            assert_eq!(budget.effective_window_ms(), window);
        }
        for limit in [0, 5] {
            let config: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "dtls_client_hello_repeat", "max_initial_datagrams": limit,
            }))
            .unwrap();
            assert!(config.to_strategy().is_err());
        }
    }

    #[test]
    fn dtls_repeat_after_cookie_uses_the_same_configured_window() {
        for (window, expected) in [(None, 300), (Some(75), 75)] {
            let mut profile =
                json!({"strategy": "dtls_client_hello_repeat", "repeat_after_cookie": true});
            if let Some(window) = window {
                profile["repeat_window_ms"] = json!(window);
            }
            let config: AntiDpiProfileConfig = serde_json::from_value(profile.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), profile);
            let Some(DatagramStrategy::DtlsClientHelloRepeat(budget)) =
                config.to_strategy().unwrap().datagram()
            else {
                panic!("expected a DTLS profile");
            };
            assert!(budget.repeat_after_cookie());
            assert!(budget.tracks_flight());
            assert_eq!(budget.max_initial_datagrams(), 1);
            assert_eq!(budget.effective_window_ms(), Some(expected));
        }
    }

    #[test]
    fn one_shot_repeat_window_and_payload_budget_are_optional_and_bounded() {
        for strategy in [
            "discord_discovery_repeat",
            "dtls_client_hello_repeat",
            "stun_binding_repeat",
            "wireguard_initiation_repeat",
        ] {
            for value in [
                json!({"strategy": strategy}),
                json!({"strategy": strategy, "repeat_window_ms": 1, "max_repeat_payload_bytes": 1}),
                json!({"strategy": strategy, "repeat_window_ms": 300, "max_repeat_payload_bytes": 32768}),
            ] {
                let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
                let budget = config
                    .to_strategy()
                    .unwrap()
                    .datagram()
                    .unwrap()
                    .one_shot_budget()
                    .unwrap();
                assert_eq!(json!(budget.repeat_window_ms()), value["repeat_window_ms"]);
                assert_eq!(
                    json!(
                        budget
                            .max_repeat_payload_bytes()
                            .map(RepeatPayloadLimit::as_bytes)
                    ),
                    value["max_repeat_payload_bytes"],
                );
            }
            for (field, invalid_values) in [
                ("repeat_window_ms", [0, 301]),
                ("max_repeat_payload_bytes", [0, 32769]),
            ] {
                let mut value = json!({"strategy": strategy});
                value[field] = Value::Null;
                assert!(serde_json::from_value::<AntiDpiProfileConfig>(value.clone()).is_err());
                for invalid in invalid_values {
                    value[field] = json!(invalid);
                    let config: AntiDpiProfileConfig =
                        serde_json::from_value(value.clone()).unwrap();
                    assert!(config.to_strategy().is_err());
                }
            }
        }
    }

    #[test]
    fn udp_repeat_delay_is_optional_and_bounded_for_all_repeat_profiles() {
        for strategy in [
            "quic_initial_repeat",
            "udp_initial_repeat",
            "discord_discovery_repeat",
            "dtls_client_hello_repeat",
            "stun_binding_repeat",
            "wireguard_initiation_repeat",
        ] {
            for value in [
                json!({"strategy": strategy}),
                json!({"strategy": strategy, "repeat_delay_ms": 1}),
                json!({"strategy": strategy, "repeat_delay_ms": 100}),
            ] {
                let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
                let delay = config
                    .to_strategy()
                    .unwrap()
                    .datagram()
                    .unwrap()
                    .repeat_delay();
                assert_eq!(
                    json!(delay.map(RepeatDelay::as_millis)),
                    value["repeat_delay_ms"]
                );
            }
            for ms in [0, 101] {
                let config: AntiDpiProfileConfig =
                    serde_json::from_value(json!({"strategy": strategy, "repeat_delay_ms": ms}))
                        .unwrap();
                assert!(config.to_strategy().is_err());
            }
            assert!(
                serde_json::from_value::<AntiDpiProfileConfig>(
                    json!({"strategy": strategy, "repeat_delay_ms": null}),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn http_host_space_move_is_a_boolean_and_conflicts_with_trimming() {
        let prepare = json!({"strategy": "http_host_case", "move_host_space_to_user_agent": true});
        for value in [
            prepare.clone(),
            json!({
                "strategy": "tcp_pipeline",
                "prepare": prepare,
                "tcp_write_split": {"first_write_bytes": 4}
            }),
        ] {
            let config: AntiDpiProfileConfig = serde_json::from_value(value).unwrap();
            assert!(
                config
                    .to_strategy()
                    .unwrap()
                    .http_host_case()
                    .unwrap()
                    .move_host_space_to_user_agent()
            );
        }
        let conflict: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "http_host_case",
            "move_host_space_to_user_agent": true,
            "trim_host_ows": true,
        }))
        .unwrap();
        assert_eq!(
            conflict.to_strategy().unwrap_err().to_string(),
            "move_host_space_to_user_agent conflicts with trim_host_ows",
        );
        for invalid in [Value::Null, json!(1), json!("true")] {
            assert!(
                serde_json::from_value::<AntiDpiProfileConfig>(
                    json!({"strategy": "http_host_case", "move_host_space_to_user_agent": invalid}),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn http_host_trailing_dot_is_an_optional_boolean_in_both_profile_forms() {
        let prepare = json!({"strategy": "http_host_case", "host_trailing_dot": true});
        for value in [
            prepare.clone(),
            json!({
                "strategy": "tcp_pipeline",
                "prepare": prepare,
                "tcp_write_split": {"first_write_bytes": 4}
            }),
        ] {
            let config: AntiDpiProfileConfig = serde_json::from_value(value).unwrap();
            assert!(
                config
                    .to_strategy()
                    .unwrap()
                    .http_host_case()
                    .unwrap()
                    .host_trailing_dot()
            );
        }
        let disabled: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "http_host_case", "host_spelling": "HOST", "host_trailing_dot": false
        }))
        .unwrap();
        assert!(
            !disabled
                .to_strategy()
                .unwrap()
                .http_host_case()
                .unwrap()
                .host_trailing_dot()
        );
        for invalid in [Value::Null, json!(1), json!("true")] {
            assert!(
                serde_json::from_value::<AntiDpiProfileConfig>(
                    json!({"strategy": "http_host_case", "host_trailing_dot": invalid}),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn http_host_trailing_tab_is_an_optional_boolean_in_both_profile_forms() {
        let prepare = json!({"strategy": "http_host_case", "host_trailing_tab": true});
        for value in [
            prepare.clone(),
            json!({
                "strategy": "tcp_pipeline",
                "prepare": prepare,
                "tcp_write_split": {"first_write_bytes": 4}
            }),
        ] {
            let config: AntiDpiProfileConfig = serde_json::from_value(value).unwrap();
            assert!(
                config
                    .to_strategy()
                    .unwrap()
                    .http_host_case()
                    .unwrap()
                    .host_trailing_tab()
            );
        }
        let disabled: AntiDpiProfileConfig = serde_json::from_value(
            json!({"strategy": "http_host_case", "host_spelling": "HOST", "host_trailing_tab": false}),
        )
        .unwrap();
        assert!(
            !disabled
                .to_strategy()
                .unwrap()
                .http_host_case()
                .unwrap()
                .host_trailing_tab()
        );
        for invalid in [Value::Null, json!(1), json!("true")] {
            assert!(
                serde_json::from_value::<AntiDpiProfileConfig>(
                    json!({"strategy": "http_host_case", "host_trailing_tab": invalid}),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn http_host_padding_is_bounded_and_available_in_pipeline_prepare() {
        for bytes in [1, 2048] {
            let prepare = json!({"strategy": "http_host_case", "host_padding_bytes": bytes});
            for value in [
                prepare.clone(),
                json!({
                    "strategy": "tcp_pipeline",
                    "prepare": prepare,
                    "tcp_write_split": {"first_write_bytes": 4}
                }),
            ] {
                let config: AntiDpiProfileConfig = serde_json::from_value(value).unwrap();
                let settings = config.to_strategy().unwrap().http_host_case().unwrap();
                assert_eq!(settings.host_padding().unwrap().bytes(), bytes);
            }
        }
        for bytes in [0, 2049] {
            let config: AntiDpiProfileConfig = serde_json::from_value(
                json!({"strategy": "http_host_case", "host_padding_bytes": bytes}),
            )
            .unwrap();
            assert!(config.to_strategy().is_err());
        }
        assert!(
            serde_json::from_value::<AntiDpiProfileConfig>(
                json!({"strategy": "http_host_case", "host_padding_bytes": null}),
            )
            .is_err()
        );
    }

    #[test]
    fn advertised_outbound_strategies_match_config_tags_and_transports() {
        for &kind in StrategyKind::TCP.iter().chain(StrategyKind::UDP) {
            let mut input = match kind {
                StrategyKind::HttpHostCase => json!({"host_spelling": "HOST"}),
                StrategyKind::TcpClientHelloChunk => json!({"chunk_bytes": 64}),
                StrategyKind::TcpHostnameSplit => json!({"points": ["middle"]}),
                StrategyKind::TcpPipeline => json!({
                    "prepare": {"strategy": "tls_record_split"},
                    "tcp_write_split": {"first_write_bytes": 4},
                }),
                StrategyKind::TcpWriteSplit => json!({"first_write_bytes": 4}),
                StrategyKind::TlsClientHelloRecordVersion => json!({"record_version": "tls10"}),
                StrategyKind::TlsClientHelloCoalesce
                | StrategyKind::TlsRecordSplit
                | StrategyKind::QuicInitialRepeat
                | StrategyKind::QuicInitialReorder
                | StrategyKind::DiscordDiscoveryRepeat
                | StrategyKind::DtlsClientHelloRepeat
                | StrategyKind::StunBindingRepeat
                | StrategyKind::UdpInitialRepeat
                | StrategyKind::WireguardInitiationRepeat => json!({}),
            };
            input["strategy"] = json!(kind.as_str());
            let config: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
            let strategy = config.to_strategy().unwrap();
            assert_eq!(strategy.kind(), kind);
            assert_eq!(strategy.is_udp(), StrategyKind::UDP.contains(&kind));
            assert_eq!(
                serde_json::to_value(config).unwrap()["strategy"],
                kind.as_str()
            );
        }
    }

    #[test]
    fn tls_client_hello_coalesce_rejects_unknown_fields_at_both_config_sites() {
        let config = json!({
            "strategy": "tls_client_hello_coalesce",
            "record_version": "tls12",
        });
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(config.clone()).is_err());
        assert!(serde_json::from_value::<TcpPreparationConfig>(config).is_err());
    }

    fn transport_profile_configs(rule: Value) -> Vec<Value> {
        vec![
            json!({"global_settings": {"anti_dpi_profiles": {
                "tcp": {"strategy": "tls_record_split"},
                "udp": {"strategy": "quic_initial_repeat"}
            }}}),
            json!({
                "address": "127.0.0.1:1080",
                "protocol": {"type": "socks"},
                "rules": [rule],
            }),
        ]
    }

    #[test]
    fn anti_dpi_rejects_proven_transport_contradictions() {
        let tcp_conflict = "anti_dpi TCP profile is incompatible with a UDP-only rule";
        let udp_conflict = "anti_dpi UDP profile is incompatible with a TCP-only rule";
        for (profile, conditions, expected) in [
            ("tcp", json!({"network": "udp"}), tcp_conflict),
            ("udp", json!({"network": "tcp"}), udp_conflict),
            (
                "udp",
                json!({"all": [{"not": {"network": "udp"}}, {"domain": ["test.example"]}]}),
                udp_conflict,
            ),
            (
                "tcp",
                json!({"any": [{"protocol": "quic"}, {"protocol": "discord"}]}),
                tcp_conflict,
            ),
        ] {
            let configs =
                transport_profile_configs(json!({"conditions": conditions, "anti_dpi": profile}));
            let error = crate::config::create_server_configs(
                serde_json::from_value(Value::Array(configs)).unwrap(),
            )
            .err()
            .expect("transport mismatch rejected during validation");
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), expected);
        }

        let mut configs = transport_profile_configs(
            json!({"conditions": {"protocol": "quic"}, "client_chain": "named"}),
        );
        configs.push(json!({"client_group": "named", "client_chain": "direct", "anti_dpi": "tcp"}));
        let error = crate::config::create_server_configs(
            serde_json::from_value(Value::Array(configs)).unwrap(),
        )
        .err()
        .expect("named transport mismatch rejected during validation");
        assert_eq!(error.to_string(), tcp_conflict);
    }

    #[test]
    fn anti_dpi_accepts_ambiguous_or_supported_rule_transports() {
        for (profile, conditions) in [
            (
                "tcp",
                json!({"all": [{"network": "tcp"}, {"protocol": "tls"}]}),
            ),
            (
                "udp",
                json!({"all": [{"network": "udp"}, {"protocol": "quic"}]}),
            ),
            ("tcp", json!({"not": {"protocol": "tls"}})),
            (
                "tcp",
                json!({"any": [{"network": "udp"}, {"domain": ["test.example"]}]}),
            ),
            ("udp", json!({"destination_port": [443]})),
            (
                "tcp",
                json!({"all": [{"network": "tcp"}, {"network": "udp"}]}),
            ),
        ] {
            let configs =
                transport_profile_configs(json!({"conditions": conditions, "anti_dpi": profile}));
            crate::config::create_server_configs(
                serde_json::from_value(Value::Array(configs)).unwrap(),
            )
            .unwrap();
        }

        let mut configs = transport_profile_configs(
            json!({"conditions": {"network": "udp"}, "client_chain": "named"}),
        );
        configs.push(json!({"client_group": "named", "client_chain": "direct", "anti_dpi": {"tcp": "tcp", "udp": "udp"}}));
        crate::config::create_server_configs(
            serde_json::from_value(Value::Array(configs)).unwrap(),
        )
        .unwrap();
    }

    #[test]
    fn quic_repeat_budgets_are_validated_and_defaulted() {
        for strategy in ["quic_initial_repeat", "udp_initial_repeat"] {
            for (input, budget) in [
                (json!({"strategy": strategy}), QuicRepeatBudget::default()),
                (
                    json!({"strategy": strategy, "max_initial_datagrams": 1}),
                    QuicRepeatBudget::new(1, 300).unwrap(),
                ),
                (
                    json!({"strategy": strategy, "repeat_window_ms": 1}),
                    QuicRepeatBudget::new(4, 1).unwrap(),
                ),
                (
                    json!({"strategy": strategy, "max_initial_datagrams": 3, "repeat_window_ms": 40}),
                    QuicRepeatBudget::new(3, 40).unwrap(),
                ),
            ] {
                let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&config).unwrap(), input);
                assert_eq!(
                    config
                        .to_strategy()
                        .unwrap()
                        .datagram()
                        .unwrap()
                        .quic_repeat_budget(),
                    Some(budget)
                );
            }
            for (field, invalid) in [
                ("max_initial_datagrams", 0),
                ("max_initial_datagrams", 5),
                ("repeat_window_ms", 0),
                ("repeat_window_ms", 301),
            ] {
                let mut input = json!({"strategy": strategy});
                input[field] = json!(invalid);
                let config: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
                assert!(config.to_strategy().is_err());
            }
        }
    }

    #[test]
    fn quic_repeat_payload_byte_limits_are_validated_and_defaulted() {
        for strategy in ["quic_initial_repeat", "udp_initial_repeat"] {
            for limit in [None, Some(1), Some(32_768)] {
                let mut input = json!({"strategy": strategy});
                if let Some(limit) = limit {
                    input["max_repeat_payload_bytes"] = json!(limit);
                }
                let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&config).unwrap(), input);
                assert_eq!(
                    config
                        .to_strategy()
                        .unwrap()
                        .datagram()
                        .unwrap()
                        .quic_repeat_budget()
                        .unwrap()
                        .max_repeat_payload_bytes()
                        .map(|limit| limit.as_bytes()),
                    limit
                );
            }
            for invalid in [0, 32_769] {
                let config: AntiDpiProfileConfig = serde_json::from_value(json!({
                    "strategy": strategy, "max_repeat_payload_bytes": invalid,
                }))
                .unwrap();
                let error = config.to_strategy().unwrap_err();
                assert!(
                    error
                        .to_string()
                        .contains("max_repeat_payload_bytes must be 1..=32768")
                );
            }
            for invalid in [Value::Null, json!("1"), json!(1.5)] {
                assert!(
                    serde_json::from_value::<AntiDpiProfileConfig>(json!({
                        "strategy": strategy, "max_repeat_payload_bytes": invalid,
                    }))
                    .is_err()
                );
            }
        }
        for strategy in [
            "discord_discovery_repeat",
            "stun_binding_repeat",
            "wireguard_initiation_repeat",
        ] {
            let error = serde_json::from_value::<AntiDpiProfileConfig>(json!({
                "strategy": strategy, "max_initial_datagrams": 1,
            }))
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("unknown field `max_initial_datagrams`")
            );
        }
    }

    #[test]
    fn udp_repeat_copies_are_validated_and_defaulted() {
        for strategy in [
            "quic_initial_repeat",
            "discord_discovery_repeat",
            "dtls_client_hello_repeat",
            "stun_binding_repeat",
            "udp_initial_repeat",
            "wireguard_initiation_repeat",
        ] {
            for copies in [None, Some(0), Some(1), Some(2), Some(3)] {
                let mut input = json!({"strategy": strategy});
                if let Some(copies) = copies {
                    input["repeat_copies"] = json!(copies);
                }
                let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&config).unwrap(), input);
                let compiled = config.to_strategy();
                match copies {
                    Some(0 | 3) => assert!(
                        compiled
                            .unwrap_err()
                            .to_string()
                            .contains("repeat_copies must be 1 or 2")
                    ),
                    copies => assert_eq!(
                        compiled.unwrap().datagram().unwrap().repeat_copies().get(),
                        copies.unwrap_or(1)
                    ),
                }
            }
        }
    }

    #[test]
    fn udp_discovery_profiles_reject_unknown_settings() {
        for strategy in [
            "discord_discovery_repeat",
            "dtls_client_hello_repeat",
            "stun_binding_repeat",
            "udp_initial_repeat",
            "wireguard_initiation_repeat",
        ] {
            let error = serde_json::from_value::<AntiDpiProfileConfig>(json!({
                "strategy": strategy,
                "copies": 8,
            }))
            .unwrap_err();
            assert!(error.to_string().contains("unknown field `copies`"));
        }
    }

    #[test]
    fn client_hello_boundary_points_require_tls_inspection_without_sni_fields() {
        let points = json!(["tls_client_hello_start", "tls_client_hello_end-1"]);
        let input = json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split", "sni_split": points.clone()},
            "tcp_hostname_split": {"points": points},
        });
        let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
        assert_eq!(serde_json::to_value(&config).unwrap(), input);
        let strategy = config.to_strategy().unwrap();
        assert!(strategy.needs_tls_split_markers());
        let record = strategy.tls_record_plan().unwrap();
        assert!(record.uses_client_hello_boundaries());
        assert!(!record.needs_sni_fields());
        assert!(record.tls_positions(None, 50).eq([0, 49]));
        let write = strategy.hostname_write_plan().unwrap();
        assert!(write.uses_client_hello_boundaries());
        assert!(!write.needs_sni_fields());
    }

    #[test]
    fn tls_record_client_hello_chunks_are_exclusive_and_bounded() {
        for bytes in [1, 16383] {
            let value = json!({
                "strategy": "tls_record_split",
                "client_hello_chunk_bytes": bytes,
                "record_version": "tls12",
            });
            let config: AntiDpiProfileConfig = serde_json::from_value(value.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), value);
            let plan = config.to_strategy().unwrap().tls_record_plan().unwrap();
            assert_eq!(plan.client_hello_chunk_bytes().unwrap().get(), bytes);
            assert_eq!(plan.record_version(), Some(TlsRecordVersion::Tls12));
            assert!(plan.resolve(&[]).is_none());
        }
        for (field, value) in [
            ("record_split_offsets", json!([4])),
            ("sni_split", json!("start")),
        ] {
            let mut chunk = json!({"strategy": "tls_record_split", "client_hello_chunk_bytes": 4});
            chunk[field] = value;
            let config: AntiDpiProfileConfig = serde_json::from_value(chunk).unwrap();
            assert!(
                config
                    .to_strategy()
                    .unwrap_err()
                    .to_string()
                    .contains("cannot be combined")
            );
        }
        let excessive: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "tls_record_split", "client_hello_chunk_bytes": 16384,
        }))
        .unwrap();
        assert!(excessive.to_strategy().is_err());
        for invalid in [json!(0), Value::Null] {
            assert!(
                serde_json::from_value::<AntiDpiProfileConfig>(json!({
                    "strategy": "tls_record_split", "client_hello_chunk_bytes": invalid,
                }))
                .is_err()
            );
        }
    }

    #[test]
    fn advertised_split_marker_names_match_config_and_tls_record_acceptance() {
        for marker in HostnameSplitPoint::NAMED {
            let parsed = parse_hostname_marker(marker.name).unwrap();
            assert_eq!(parsed, marker.point.into());
            assert_eq!(
                TlsRecordPlan::new(None, &[parsed]).is_some(),
                !marker.point.is_http_only()
            );
        }
    }

    #[test]
    fn extension_marker_requires_decimal_tls_extension_id() {
        for (text, id, delta) in [
            ("tls_extension_start:0", 0, 0),
            ("tls_extension_start:65535-1", 65535, -1),
            ("tls_extension_start:43+2", 43, 2),
        ] {
            assert_eq!(
                parse_hostname_marker(text),
                Some(HostnameMarker::new(
                    HostnameSplitPoint::TlsExtensionStart(id),
                    delta
                ))
            );
        }
        for text in [
            "tls_extension_start",
            "tls_extension_start:",
            "tls_extension_start:65536",
            "tls_extension_start:0x2b",
            "tls_extension_start: 43",
        ] {
            assert_eq!(parse_hostname_marker(text), None);
        }
    }

    #[test]
    fn dns_label_markers_require_a_bounded_decimal_index() {
        for (text, boundary, index, delta) in [
            ("dns_label_start:1", DnsLabelBoundary::Start, 1, 0),
            ("dns_label_middle:2-1", DnsLabelBoundary::Middle, 2, -1),
            ("dns_label_end:127+2", DnsLabelBoundary::End, 127, 2),
        ] {
            let marker = HostnameMarker::new(
                HostnameSplitPoint::DnsLabel(boundary, DnsLabelIndex::new(index).unwrap()),
                delta,
            );
            assert_eq!(parse_hostname_marker(text), Some(marker));
            let record: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "tls_record_split", "sni_split": [text],
            }))
            .unwrap();
            assert!(record.to_strategy().is_ok());
        }
        for text in [
            "dns_label_start",
            "dns_label_start:",
            "dns_label_start:0",
            "dns_label_middle:128",
            "dns_label_end:0x2",
            "dns_label_end: 1",
            "dns_label_end:1+",
        ] {
            assert_eq!(parse_hostname_marker(text), None);
        }
    }

    #[test]
    fn hostname_write_points_allow_http_anchors_without_widening_tls_sni() {
        for point in [
            "http_method_end-1",
            "http_request_target_start",
            "http_request_target_end-1",
            "http_host_header_start+8",
        ] {
            let write = json!({"strategy": "tcp_hostname_split", "points": [point]});
            let config: AntiDpiProfileConfig = serde_json::from_value(write.clone()).unwrap();
            assert_eq!(serde_json::to_value(&config).unwrap(), write);
            assert!(config.to_strategy().is_ok());

            let tls: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "tls_record_split", "sni_split": [point],
            }))
            .unwrap();
            assert_eq!(
                tls.to_strategy().unwrap_err().to_string(),
                "tls_record_split.sni_split does not accept HTTP points"
            );
            let marker = parse_hostname_marker(point).unwrap();
            assert!(TlsRecordPlan::new(None, &[marker]).is_none());
            assert!(marker.sni_offset(20..30, 12, 35).is_none());
        }
    }

    #[test]
    fn tls_sni_split_preserves_scalar_and_list_shapes() {
        for (markers, expected) in [
            ("middle", &[15][..]),
            ("start+1", &[11][..]),
            ("[start+1, middle-3, end-2]", &[11, 12, 18][..]),
        ] {
            let input: serde_yaml::Value = serde_yaml::from_str(&format!(
                "strategy: tls_record_split\nsni_split: {markers}\n"
            ))
            .unwrap();
            let profile: AntiDpiProfileConfig = serde_yaml::from_value(input.clone()).unwrap();
            assert_eq!(serde_yaml::to_value(&profile).unwrap(), input);
            let plan = profile.to_strategy().unwrap().tls_record_plan().unwrap();
            assert_eq!(
                plan.sni_positions(10..20, 5, 25).collect::<Vec<_>>(),
                expected
            );
        }
    }

    #[test]
    fn tls_sni_split_rejects_empty_duplicate_and_excess_markers() {
        for (markers, numeric) in [
            (json!([]), json!([4])),
            (json!(["start+1", "start+01"]), json!([4])),
            (json!(["start", "end"]), json!([1, 2, 3, 4, 5, 6, 7])),
            (json!(["start", "end+0"]), json!([4])),
        ] {
            let profile: AntiDpiProfileConfig = serde_json::from_value(json!({
                "strategy": "tls_record_split",
                "sni_split": markers,
                "record_split_offsets": numeric,
            }))
            .unwrap();
            assert!(profile.to_strategy().is_err());
        }
    }

    #[test]
    fn tls_sni_split_is_scoped_to_the_record_preparation_step() {
        let mut pipeline = json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split", "sni_split": ["start+1", "end"]},
            "tcp_write_split": {"first_write_bytes": 4},
        });
        let profile: AntiDpiProfileConfig = serde_json::from_value(pipeline.clone()).unwrap();
        assert!(profile.to_strategy().unwrap().needs_tls_split_markers());
        pipeline["tcp_write_split"]["sni_split"] = json!(["start+1", "end"]);
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(pipeline).is_err());
    }

    #[test]
    fn tcp_pipeline_round_trips_each_write_step() {
        for (field, settings) in [
            (
                "tcp_write_split",
                json!({"first_write_bytes": 4, "inter_write_delay_ms": 10}),
            ),
            (
                "tcp_hostname_split",
                json!({"points": ["middle-1"], "inter_write_delay_ms": 20}),
            ),
            (
                "tcp_client_hello_chunk",
                json!({"chunk_bytes": 23, "inter_write_delay_ms": 30}),
            ),
        ] {
            let input = json!({
                "strategy": "tcp_pipeline",
                "prepare": {"strategy": "tls_record_split"},
                field: settings,
            });
            let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(serde_json::to_value(&profile).unwrap(), input);
            let strategy = profile.to_strategy().unwrap();
            assert!(strategy.tls_record_plan().is_some());
            let Strategy::TcpPipeline { write, .. } = strategy else {
                panic!("expected TCP pipeline");
            };
            match write {
                TcpWritePlan::Absolute(plan) => {
                    assert_eq!(field, "tcp_write_split");
                    assert_eq!(plan.boundaries().offsets(), &[4]);
                    assert_eq!(plan.inter_write_delay().at_boundary(0), 10);
                }
                TcpWritePlan::Hostname(plan) => {
                    assert_eq!(field, "tcp_hostname_split");
                    assert_eq!(plan.inter_write_delay().at_boundary(0), 20);
                }
                TcpWritePlan::ClientHelloChunk(plan) => {
                    assert_eq!(field, "tcp_client_hello_chunk");
                    assert_eq!(plan.chunk_bytes().get(), 23);
                    assert_eq!(plan.inter_write_delay().at_boundary(0), 30);
                }
            }
        }
    }

    #[test]
    fn numeric_write_delay_is_optional_and_bounded() {
        for (delay, expected) in [
            (None, Some(0)),
            (Some(0), Some(0)),
            (Some(100), Some(100)),
            (Some(101), None),
        ] {
            let mut input = json!({"strategy": "tcp_write_split", "first_write_bytes": 4});
            if let Some(delay) = delay {
                input["inter_write_delay_ms"] = json!(delay);
            }
            let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
            let resolved = profile
                .to_strategy()
                .ok()
                .and_then(|strategy| match strategy {
                    Strategy::Stream(StreamStrategy::TcpWriteSplit(plan)) => {
                        Some(plan.inter_write_delay().at_boundary(0))
                    }
                    _ => None,
                });
            assert_eq!(resolved, expected);
        }
    }

    #[test]
    fn dynamic_write_delays_are_optional_and_bounded() {
        for (strategy, settings) in [
            ("tcp_hostname_split", json!({"points": ["middle"]})),
            ("tcp_client_hello_chunk", json!({"chunk_bytes": 23})),
        ] {
            let mut input = settings;
            input["strategy"] = json!(strategy);
            assert_dynamic_write_delay(input.clone(), 0);
            for delay in [0, 100] {
                input["inter_write_delay_ms"] = json!(delay);
                assert_dynamic_write_delay(input.clone(), delay);
            }
            input["inter_write_delay_ms"] = json!(101);
            let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
            let error = profile.to_strategy().unwrap_err();
            assert_eq!(
                error.to_string(),
                format!("{strategy}.inter_write_delay_ms must be 0..=100")
            );
        }
    }

    fn assert_dynamic_write_delay(input: serde_json::Value, delay: u8) {
        let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
        let resolved = profile.to_strategy().unwrap();
        let actual = match resolved {
            Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan)) => {
                plan.inter_write_delay().at_boundary(0)
            }
            Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan)) => {
                plan.inter_write_delay().at_boundary(0)
            }
            _ => panic!("expected a dynamic write plan"),
        };
        assert_eq!(actual, delay);
        assert_eq!(
            serde_json::to_value(profile)
                .unwrap()
                .get("inter_write_delay_ms"),
            (delay != 0).then(|| json!(delay)).as_ref(),
        );
    }

    #[test]
    fn write_delay_sequences_are_scoped_validated_and_round_trip() {
        for (strategy, mut settings) in [
            ("tcp_write_split", json!({"first_write_bytes": 4})),
            ("tcp_hostname_split", json!({"points": ["middle"]})),
            ("tcp_client_hello_chunk", json!({"chunk_bytes": 23})),
        ] {
            settings["inter_write_delays_ms"] = json!([10, 0, 100]);
            let pipeline = json!({
                "strategy": "tcp_pipeline",
                "prepare": {"strategy": "tls_record_split"},
                strategy: settings.clone(),
            });
            settings["strategy"] = json!(strategy);
            for input in [settings.clone(), pipeline] {
                let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&profile).unwrap(), input);
                let delays = match profile.to_strategy().unwrap() {
                    Strategy::Stream(StreamStrategy::TcpWriteSplit(plan))
                    | Strategy::TcpPipeline {
                        write: TcpWritePlan::Absolute(plan),
                        ..
                    } => plan.inter_write_delay(),
                    Strategy::Stream(StreamStrategy::TcpHostnameSplit(plan))
                    | Strategy::TcpPipeline {
                        write: TcpWritePlan::Hostname(plan),
                        ..
                    } => plan.inter_write_delay(),
                    Strategy::Stream(StreamStrategy::TcpClientHelloChunk(plan))
                    | Strategy::TcpPipeline {
                        write: TcpWritePlan::ClientHelloChunk(plan),
                        ..
                    } => plan.inter_write_delay(),
                    _ => panic!("expected a TCP write plan"),
                };
                assert_eq!(
                    [0, 1, 2, 3].map(|index| delays.at_boundary(index)),
                    [10, 0, 100, 0]
                );
            }
            settings["inter_write_delay_ms"] = json!(0);
            let profile: AntiDpiProfileConfig = serde_json::from_value(settings).unwrap();
            assert!(
                profile
                    .to_strategy()
                    .unwrap_err()
                    .to_string()
                    .contains("cannot combine")
            );
        }

        for delays in [json!([]), json!([101]), json!([0, 0, 0, 0, 0, 0, 0, 0, 0])] {
            let input = json!({"strategy": "tcp_write_split", "first_write_bytes": 4, "inter_write_delays_ms": delays});
            let profile: AntiDpiProfileConfig = serde_json::from_value(input).unwrap();
            assert!(profile.to_strategy().is_err());
        }
        let null = json!({"strategy": "tcp_write_split", "first_write_bytes": 4, "inter_write_delay_ms": null});
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(null).is_err());
    }

    #[test]
    fn unused_tcp_pipeline_rejects_missing_or_multiple_write_steps() {
        let missing = json!({
            "strategy": "tcp_pipeline",
            "prepare": {"strategy": "tls_record_split"},
        });
        let mut both = missing.clone();
        both["tcp_write_split"] = json!({"first_write_bytes": 4});
        both["tcp_hostname_split"] = json!({"points": ["start"]});
        let mut both_with_chunk = missing.clone();
        both_with_chunk["tcp_write_split"] = json!({"first_write_bytes": 4});
        both_with_chunk["tcp_client_hello_chunk"] = json!({"chunk_bytes": 23});
        for pipeline in [missing, both, both_with_chunk] {
            let error = serde_json::from_value::<crate::config::GlobalSettings>(json!({
                "anti_dpi_profiles": {"unused": pipeline},
            }))
            .unwrap_err();
            assert!(
                error
                    .to_string()
                    .contains("tcp_pipeline requires exactly one"),
                "{error}"
            );
        }
    }

    #[test]
    fn hostname_marker_parses_bare_and_signed_points() {
        use HostnameSplitPoint::{End, Middle, Start};
        for (value, point, delta) in [
            ("start", Start, 0),
            ("middle", Middle, 0),
            ("end", End, 0),
            ("start+1", Start, 1),
            ("start+01", Start, 1),
            ("middle-3", Middle, -3),
            ("end+8", End, 8),
            ("start-65535", Start, -65535),
            ("end+65535", End, 65535),
        ] {
            assert_eq!(
                parse_hostname_marker(value),
                Some(HostnameMarker::new(point, delta))
            );
        }
        for invalid in [
            "",
            "start+",
            "start-",
            "start+0",
            "start-00",
            "start+65536",
            "start-65536",
            "start++1",
            "start+-1",
            "start--1",
            "Start+1",
            "start1",
            "start +1",
            "start+ 1",
            "start+1 ",
            "start+١",
            "sni+1",
        ] {
            assert_eq!(parse_hostname_marker(invalid), None, "{invalid:?}");
        }
    }

    #[test]
    fn hostname_write_split_requires_unique_points_and_increasing_offsets() {
        let valid: AntiDpiProfileConfig = serde_json::from_value(json!({
            "strategy": "tcp_hostname_split",
            "points": ["start", "start+1", "start-1", "end+65535"],
            "write_offsets": [1, 2, 3, 65535],
        }))
        .unwrap();
        assert!(valid.to_strategy().unwrap().hostname_write_plan().is_some());

        for (points, offsets) in [
            (json!([]), json!([])),
            (json!(["start", "start"]), json!([])),
            (json!(["start+1", "start+01"]), json!([])),
            (json!(["end"]), json!([0])),
            (json!(["end"]), json!([1, 1])),
            (json!(["end"]), json!([2, 1])),
            (json!(["start", "middle", "end"]), json!([1, 2, 3, 4, 5, 6])),
        ] {
            let profile = serde_json::from_value::<AntiDpiProfileConfig>(json!({
                "strategy": "tcp_hostname_split",
                "points": points,
                "write_offsets": offsets,
            }));
            assert!(!profile.is_ok_and(|profile| profile.to_strategy().is_ok()));
        }
    }

    #[test]
    fn tls_client_hello_record_version_requires_supported_value() {
        for (text, version) in [
            ("tls10", TlsRecordVersion::Tls10),
            ("tls12", TlsRecordVersion::Tls12),
        ] {
            let input = json!({
                "strategy": "tls_client_hello_record_version",
                "record_version": text,
            });
            let profile: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
            assert_eq!(serde_json::to_value(&profile).unwrap(), input);
            assert_eq!(
                profile.to_strategy().unwrap().client_hello_record_version(),
                Some(version)
            );
        }

        let missing = json!({"strategy": "tls_client_hello_record_version"});
        let mut unsupported = missing.clone();
        unsupported["record_version"] = json!("tls13");
        for invalid in [missing, unsupported] {
            assert!(serde_json::from_value::<AntiDpiProfileConfig>(invalid).is_err());
        }
    }

    #[test]
    fn tls_record_split_accepts_optional_record_version_standalone_and_in_pipeline() {
        for (text, expected) in [(None, None), (Some("tls12"), Some(TlsRecordVersion::Tls12))] {
            let mut split = json!({"strategy": "tls_record_split", "record_split_offsets": [4]});
            if let Some(text) = text {
                split["record_version"] = json!(text);
            }
            let pipeline = json!({
                "strategy": "tcp_pipeline",
                "prepare": split.clone(),
                "tcp_client_hello_chunk": {"chunk_bytes": 64, "inter_write_delay_ms": 10},
            });
            for input in [split, pipeline] {
                let config: AntiDpiProfileConfig = serde_json::from_value(input.clone()).unwrap();
                assert_eq!(serde_json::to_value(&config).unwrap(), input);
                let strategy = config.to_strategy().unwrap();
                assert_eq!(strategy.client_hello_record_version(), expected);
                assert_eq!(
                    strategy
                        .tls_record_plan()
                        .unwrap()
                        .resolve(&[])
                        .unwrap()
                        .offsets(),
                    [4]
                );
            }
        }

        let invalid = json!({"strategy": "tls_record_split", "record_version": "tls13"});
        assert!(serde_json::from_value::<AntiDpiProfileConfig>(invalid).is_err());
    }
}
