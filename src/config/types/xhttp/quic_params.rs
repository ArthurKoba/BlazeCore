use std::{io, num::NonZeroU64, sync::Arc, time::Duration};

use serde::{Deserialize, Deserializer, Serialize, de::Error};

use crate::{
    config::GlobalLimits,
    xhttp::quic_congestion::{BrutalConfig, log_bbr_diagnostic},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
enum Congestion {
    #[default]
    Bbr,
    Reno,
    ForceBrutal,
}

impl<'de> Deserialize<'de> for Congestion {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        match String::deserialize(input)?.to_ascii_lowercase().as_str() {
            "" | "bbr" => Ok(Self::Bbr),
            "reno" => Ok(Self::Reno),
            "force-brutal" => Ok(Self::ForceBrutal),
            _ => Err(D::Error::custom("unknown XHTTP QUIC congestion controller")),
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "lowercase")]
enum BbrProfile {
    Conservative,
    #[default]
    Standard,
    Aggressive,
}

impl<'de> Deserialize<'de> for BbrProfile {
    fn deserialize<D: Deserializer<'de>>(input: D) -> Result<Self, D::Error> {
        match String::deserialize(input)?.to_ascii_lowercase().as_str() {
            "" | "standard" => Ok(Self::Standard),
            "conservative" => Ok(Self::Conservative),
            "aggressive" => Ok(Self::Aggressive),
            _ => Err(D::Error::custom("unknown XHTTP BBR profile")),
        }
    }
}

impl From<BbrProfile> for quinn_proto::congestion::BbrProfile {
    fn from(profile: BbrProfile) -> Self {
        match profile {
            BbrProfile::Conservative => Self::Conservative,
            BbrProfile::Standard => Self::Standard,
            BbrProfile::Aggressive => Self::Aggressive,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(try_from = "String", into = "String")]
struct Bandwidth(u64);

impl TryFrom<String> for Bandwidth {
    type Error = &'static str;

    fn try_from(value: String) -> Result<Self, Self::Error> {
        let value = value.trim();
        if value.is_empty() {
            return Ok(Self(0));
        }
        let number_end = value
            .find(|ch: char| !ch.is_ascii_digit() && ch != '.')
            .unwrap_or(value.len());
        let number = value[..number_end]
            .parse::<f64>()
            .map_err(|_| "invalid XHTTP QUIC bandwidth")?;
        let shift = match value[number_end..].trim().to_ascii_lowercase().as_str() {
            "" | "b" | "bps" => 0,
            "k" | "kb" | "kbps" => 10,
            "m" | "mb" | "mbps" => 20,
            "g" | "gb" | "gbps" => 30,
            "t" | "tb" | "tbps" => 40,
            _ => return Err("invalid XHTTP QUIC bandwidth unit"),
        };
        let bits = number * (1u64 << shift) as f64;
        if bits >= u64::MAX as f64 {
            return Err("XHTTP QUIC bandwidth is too large");
        }
        Ok(Self(bits as u64 / 8))
    }
}

impl From<Bandwidth> for String {
    fn from(value: Bandwidth) -> Self {
        (value.0 * 8).to_string()
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(default, deny_unknown_fields)]
pub struct XhttpQuicParams {
    congestion: Congestion,
    debug: bool,
    #[serde(alias = "bbrProfile")]
    bbr_profile: BbrProfile,
    #[serde(alias = "brutalUp")]
    brutal_up: Bandwidth,
    #[serde(alias = "brutalDown")]
    brutal_down: Bandwidth,
    #[serde(alias = "brutalDisableLossCompensation")]
    brutal_disable_loss_compensation: bool,
    #[serde(alias = "initStreamReceiveWindow")]
    init_stream_receive_window: u64,
    #[serde(alias = "maxStreamReceiveWindow")]
    max_stream_receive_window: u64,
    #[serde(alias = "initConnectionReceiveWindow")]
    init_conn_receive_window: u64,
    #[serde(alias = "maxConnectionReceiveWindow")]
    max_conn_receive_window: u64,
    #[serde(alias = "maxIdleTimeout")]
    max_idle_timeout: u32,
    #[serde(alias = "keepAlivePeriod")]
    keep_alive_period: u32,
    #[serde(alias = "maxIncomingStreams")]
    max_incoming_streams: i64,
    #[serde(alias = "disablePathMTUDiscovery")]
    disable_path_mtu_discovery: bool,
    #[serde(alias = "disableGso", alias = "disableGSO")]
    disable_gso: bool,
    #[serde(alias = "disableChromeParrot", skip_serializing_if = "Option::is_none")]
    disable_chrome_parrot: Option<bool>,
    #[serde(alias = "disableStatelessReset")]
    disable_stateless_reset: bool,
}

impl XhttpQuicParams {
    pub(crate) fn chrome_initial_profile(&self) -> bool {
        self.disable_chrome_parrot != Some(true)
    }

    pub(crate) fn configure_listener(&self, config: &mut quinn::EndpointConfig) {
        config.send_stateless_resets(!self.disable_stateless_reset);
    }

    pub(crate) fn configure_server(
        params: Option<&Self>,
        server: &mut quinn::ServerConfig,
        max_requests: u32,
    ) -> usize {
        let limits = crate::resources::limits();
        let memory = crate::resources::configure_quic_with_limits(server, max_requests, 16, limits);
        let transport = Arc::get_mut(&mut server.transport).unwrap();
        let max_requests = params.map_or(max_requests, |params| {
            params.stream_limit(max_requests, max_requests)
        });
        transport
            .max_concurrent_bidi_streams(max_requests.into())
            .max_concurrent_uni_streams(16u32.into())
            .datagram_receive_buffer_size(None)
            .datagram_send_buffer_size(0);
        params.unwrap_or(&Self::default()).apply(transport, limits);
        memory
    }

    pub(crate) fn validate(&self, h3: bool) -> io::Result<()> {
        if !h3 {
            return Err(super::invalid("XHTTP quic_params require HTTP/3"));
        }
        self.validate_congestion()?;
        if self.max_incoming_streams != 0
            && !(8..=i64::from(u32::MAX)).contains(&self.max_incoming_streams)
        {
            return Err(super::invalid("invalid XHTTP QUIC incoming stream limit"));
        }
        if self.max_idle_timeout != 0 && !(4..=120).contains(&self.max_idle_timeout) {
            return Err(super::invalid(
                "XHTTP QUIC idle timeout must be 4-120 seconds",
            ));
        }
        if self.keep_alive_period != 0 && !(2..=60).contains(&self.keep_alive_period) {
            return Err(super::invalid("XHTTP QUIC keepalive must be 2-60 seconds"));
        }
        if [
            self.init_stream_receive_window,
            self.max_stream_receive_window,
            self.init_conn_receive_window,
            self.max_conn_receive_window,
        ]
        .into_iter()
        .any(|value| (1..16384).contains(&value))
        {
            return Err(super::invalid(
                "XHTTP QUIC receive windows must be at least 16384 bytes",
            ));
        }
        Ok(())
    }

    fn validate_congestion(&self) -> io::Result<()> {
        if [self.brutal_up, self.brutal_down]
            .iter()
            .any(|rate| (1..65536).contains(&rate.0))
        {
            return Err(super::invalid(
                "XHTTP QUIC bandwidth must be at least 65536 bytes per second",
            ));
        }
        if self.congestion == Congestion::ForceBrutal && self.brutal_up.0 == 0 {
            return Err(super::invalid("XHTTP force-brutal requires brutalUp"));
        }
        Ok(())
    }

    pub(crate) fn apply(&self, transport: &mut quinn::TransportConfig, limits: GlobalLimits) {
        let connection = bounded_window(
            limits.quic_receive_window as u32,
            self.init_conn_receive_window,
            self.max_conn_receive_window,
        );
        let stream = bounded_window(
            connection.min(limits.quic_stream_window as u32),
            self.init_stream_receive_window,
            self.max_stream_receive_window,
        );
        transport
            .receive_window(connection.into())
            .stream_receive_window(stream.into());
        self.configure_congestion(transport);
        if self.max_idle_timeout != 0 {
            let idle = Duration::from_secs(self.max_idle_timeout.into());
            transport.max_idle_timeout(Some(idle.try_into().unwrap()));
        }
        if self.disable_path_mtu_discovery {
            transport.mtu_discovery_config(None);
        }
        if self.disable_gso {
            transport.enable_segmentation_offload(false);
        }
    }

    pub(crate) fn configure_congestion(&self, transport: &mut quinn::TransportConfig) {
        transport
            .congestion_controller_factory(Arc::new(quinn::congestion::NewRenoConfig::default()));
        match self.congestion {
            Congestion::Bbr => {
                let mut config = quinn::congestion::BbrConfig::default();
                config.profile(self.bbr_profile.into());
                if self.debug {
                    config.diagnostics(log_bbr_diagnostic);
                }
                transport.established_congestion_controller_factory(Arc::new(config));
            }
            Congestion::Reno => {}
            Congestion::ForceBrutal => {
                let rate = NonZeroU64::new(self.brutal_up.0).expect("validated XHTTP brutalUp");
                transport.established_congestion_controller_factory(Arc::new(BrutalConfig {
                    rate,
                    disable_loss_compensation: self.brutal_disable_loss_compensation,
                    debug: self.debug,
                }));
            }
        }
    }

    pub(crate) fn stream_limit(&self, default: u32, local_limit: u32) -> u32 {
        match self.max_incoming_streams {
            0 => default,
            value => (value as u32).min(local_limit),
        }
    }

    pub(crate) fn keep_alive(&self) -> Option<Duration> {
        (self.keep_alive_period != 0).then(|| Duration::from_secs(self.keep_alive_period.into()))
    }
}

fn bounded_window(limit: u32, initial: u64, maximum: u64) -> u32 {
    [initial, maximum]
        .into_iter()
        .filter(|&value| value != 0)
        .fold(u64::from(limit), u64::min) as u32
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn force_brutal_requires_a_valid_upload_rate() {
        for rate in [
            "",
            "1 kbps",
            "64 KB/s",
            "1.2.3 mbps",
            "18446744073709551616",
        ] {
            let result = serde_json::from_value::<XhttpQuicParams>(json!({
                "congestion": "force-brutal", "brutalUp": rate,
            }));
            assert!(
                result.is_err() || result.unwrap().validate(true).is_err(),
                "{rate}"
            );
        }
        let config: XhttpQuicParams = serde_json::from_value(json!({
            "congestion": "force-brutal", "brutalUp": "1.5 Mbps",
            "brutalDown": "512 kbps", "brutalDisableLossCompensation": true,
        }))
        .unwrap();
        config.validate(true).unwrap();
        assert_eq!(config.brutal_up.0, 196608);
        assert_eq!(config.brutal_down.0, 65536);
        assert!(config.brutal_disable_loss_compensation);
    }
}
