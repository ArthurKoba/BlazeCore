//! Static data-plane diagnostics for a successfully validated configuration.

use std::fmt;

use blazecore_domain::data_plane::Role;

use crate::config::{
    ResolvedConfig,
    tun::TunStack,
    wireguard::{WireguardBackendPolicy, backend_rejection_reason, resolve_backend},
};

use super::ValidatedConfigs;

impl ValidatedConfigs {
    pub(crate) fn log_data_plane_plan(&self) {
        if log::log_enabled!(log::Level::Info) {
            self.describe_data_plane_plan(|message| log::info!("{message}"));
        }
    }

    fn describe_data_plane_plan(&self, mut report: impl FnMut(fmt::Arguments<'_>)) {
        #[cfg(all(target_os = "linux", not(feature = "flow-stack")))]
        report(format_args!(
            "Data-plane build: Linux flow-stack is disabled"
        ));

        #[cfg(target_os = "linux")]
        if let Some(plan) = &self.linux_wireguard {
            report(format_args!(
                "Data-plane plan: Linux kernel {} requested; interface and kernel availability require runtime verification",
                plan.scope.protocol.label(),
            ));
        }
        #[cfg(windows)]
        if self.windows_wireguard.is_some() {
            report(format_args!(
                "Data-plane plan: Windows WireGuardNT requested; adapter and driver availability require runtime verification",
            ));
        }

        #[cfg(all(target_os = "linux", any(feature = "wireguard", feature = "amneziawg")))]
        if let Some(plan) = &self.raw_tun {
            report(format_args!(
                "Data-plane plan: raw IP TUN selects userspace {:?}",
                plan.backend.provider,
            ));
            if let Some(rejected) = plan.backend.fallback_from {
                report(format_args!(
                    "Data-plane plan: raw IP TUN native preference fell back ({})",
                    backend_rejection_reason(rejected.reason),
                ));
            }
        }

        let flow_tuns = self
            .configs
            .iter()
            .filter(|config| matches!(config, ResolvedConfig::TunServer(tun) if tun.stack == TunStack::Flow))
            .count();
        let flow_endpoints = self.wireguard_endpoints.len();
        if flow_tuns != 0 || flow_endpoints != 0 {
            report(format_args!(
                "Data-plane plan: smoltcp flow stack for {flow_tuns} flow TUN configuration(s) and {flow_endpoints} routed WireGuard/AmneziaWG endpoint(s)",
            ));
        }
        self.describe_flow_fallbacks(report);
    }

    fn describe_flow_fallbacks(&self, mut report: impl FnMut(fmt::Arguments<'_>)) {
        for (index, endpoint) in self.wireguard_endpoints.iter().enumerate() {
            if endpoint.backend != WireguardBackendPolicy::PreferNative {
                continue;
            }
            let role = if endpoint.inbound.is_some() {
                Role::Server
            } else {
                Role::Client
            };
            // Repeat only the pure selection for an explicit native preference.
            if let Ok(plan) = resolve_backend(
                endpoint.backend,
                endpoint.amnezia.is_some(),
                endpoint.peer_client_chain.is_some(),
                role,
            ) && let Some(rejected) = plan.fallback_from
            {
                report(format_args!(
                    "Data-plane plan: routed endpoint {} selects userspace {:?} after native preference fell back ({})",
                    index + 1,
                    plan.provider,
                    backend_rejection_reason(rejected.reason),
                ));
            }
        }
    }
}

#[cfg(all(test, target_os = "linux", feature = "wireguard"))]
mod tests {
    use serde_json::json;

    use crate::{config::create_server_configs, wireguard::test_support};

    #[test]
    fn raw_check_reports_selected_provider_and_fallback_without_endpoint_details() {
        let mut peer = test_support::client(51820)["client_chains"][0].clone();
        peer["address"] = json!("192.0.2.17:51820");
        peer["bind_interface"] = json!("diagnostic-fixture");
        peer["protocol"]["addresses"] = json!(["10.77.0.2/32"]);
        peer["protocol"]["allowed_ips"] = json!(["198.51.100.0/24"]);
        peer["protocol"]["backend"] = json!("prefer_native");
        let source = serde_yaml::to_value(json!([{
            "device_fd": 7,
            "stack": "raw_ip",
            "mtu": 1408,
            "rules": [{
                "masks": "198.51.100.0/24",
                "action": "allow",
                "client_chain": peer,
            }],
        }]))
        .unwrap();
        let validated = create_server_configs(serde_yaml::from_value(source).unwrap()).unwrap();

        let mut lines = Vec::new();
        validated.describe_data_plane_plan(|message| lines.push(message.to_string()));
        let report = lines.join("\n");

        assert!(report.contains("raw IP TUN selects userspace GotaTun"));
        assert!(report.contains("native preference fell back (adapter is not built)"));
        for secret in [
            "192.0.2.17:51820",
            "diagnostic-fixture",
            "10.77.0.2",
            &test_support::key(42),
        ] {
            assert!(!report.contains(secret), "{report}");
        }
    }
}
