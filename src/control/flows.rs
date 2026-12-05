use crate::atomic::AtomicU64;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::{Arc, OnceLock};

use blazecore_domain::anti_dpi::{TcpProtocol, TcpRejectReason};
use parking_lot::Mutex;
use serde::Serialize;
use tokio_util::sync::CancellationToken;

use super::connection_notes::{ConnectionNotes, MAX_FLOWS, Note};
use crate::address::{NetLocation, ResolvedLocation};

#[derive(Debug, Default)]
pub struct FlowCounters {
    upload: AtomicU64,
    download: AtomicU64,
    subject: Option<Arc<crate::inbound_access::Accounting>>,
    udp_repeats: OnceLock<Box<Mutex<UdpRepeatCounts>>>,
    // A single write plan has at most eight boundaries per flow.
    tcp_write_reached: AtomicU8,
    tcp_write_skipped: AtomicU8,
}

impl FlowCounters {
    pub fn upload(&self, bytes: usize) {
        self.upload.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(subject) = &self.subject {
            subject.upload(bytes);
        }
    }
    pub fn download(&self, bytes: usize) {
        self.download.fetch_add(bytes as u64, Ordering::Relaxed);
        if let Some(subject) = &self.subject {
            subject.download(bytes);
        }
    }
    pub fn totals(&self) -> (u64, u64) {
        (
            self.upload.load(Ordering::Relaxed),
            self.download.load(Ordering::Relaxed),
        )
    }

    pub(crate) fn record_udp_repeat(&self, bytes: usize) {
        let mut counts = self
            .udp_repeats
            .get_or_init(|| Box::new(Mutex::new(UdpRepeatCounts::default())))
            .lock();
        counts.add(UdpRepeatCounts {
            datagrams: 1,
            payload_bytes: bytes as u64,
        });
    }

    pub(crate) fn record_tcp_write_boundary(&self) {
        self.tcp_write_reached.fetch_add(1, Ordering::Relaxed);
    }

    pub(crate) fn record_tcp_write_skipped(&self, count: u8) {
        self.tcp_write_skipped.store(count, Ordering::Release);
    }

    fn snapshot(&self) -> (u64, u64, UdpRepeatCounts, TcpWriteBoundaryCounts) {
        // The sender adds the accepted copy to upload before recording the
        // repeat. Read the synchronized repeat pair before loading upload.
        let repeats = self
            .udp_repeats
            .get()
            .map(|counts| *counts.lock())
            .unwrap_or_default();
        let (upload, download) = self.totals();
        // A successful half-close publishes the skips after the final write.
        let skipped = self.tcp_write_skipped.load(Ordering::Acquire);
        let reached = self.tcp_write_reached.load(Ordering::Relaxed);
        (
            upload,
            download,
            repeats,
            TcpWriteBoundaryCounts {
                reached: u64::from(reached),
                skipped: u64::from(skipped),
            },
        )
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
struct TcpWriteBoundaryCounts {
    reached: u64,
    skipped: u64,
}

impl TcpWriteBoundaryCounts {
    fn is_empty(&self) -> bool {
        self.reached == 0 && self.skipped == 0
    }

    fn add(&mut self, counts: Self) {
        self.reached = self.reached.saturating_add(counts.reached);
        self.skipped = self.skipped.saturating_add(counts.skipped);
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct UdpRepeatCounts {
    datagrams: u64,
    payload_bytes: u64,
}

impl UdpRepeatCounts {
    fn is_empty(&self) -> bool {
        self.datagrams == 0
    }

    fn add(&mut self, counts: Self) {
        self.datagrams = self.datagrams.saturating_add(counts.datagrams);
        self.payload_bytes = self.payload_bytes.saturating_add(counts.payload_bytes);
    }
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct AntiDpiRejectCounts {
    tcp_flows: u64,
    udp_destinations: u64,
    #[serde(skip_serializing_if = "TcpRejectCounts::is_empty")]
    tcp_reasons: TcpRejectCounts,
}

#[derive(Debug, Default, Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
struct TcpRejectCounts {
    explicit_tls: u64,
    explicit_http: u64,
    unmatched: u64,
}

impl TcpRejectCounts {
    fn is_empty(&self) -> bool {
        self.explicit_tls == 0 && self.explicit_http == 0 && self.unmatched == 0
    }

    fn record(&mut self, reason: TcpRejectReason) {
        let count = match reason {
            TcpRejectReason::Explicit(TcpProtocol::Tls) => &mut self.explicit_tls,
            TcpRejectReason::Explicit(TcpProtocol::Http) => &mut self.explicit_http,
            TcpRejectReason::Unmatched => &mut self.unmatched,
        };
        *count = count.saturating_add(1);
    }
}

impl AntiDpiRejectCounts {
    fn is_empty(&self) -> bool {
        self.tcp_flows == 0 && self.udp_destinations == 0
    }
}

#[derive(Debug, Clone)]
pub struct FlowContext {
    pub registry: Arc<FlowRegistry>,
    pub generation: u64,
    pub inbound: String,
    pub scope: String,
    pub protocol: String,
}

#[derive(Debug, Default)]
pub struct FlowInfo {
    pub source: Option<std::net::SocketAddr>,
    pub original: Option<NetLocation>,
    pub restored_host: Option<String>,
    pub sniff_host: Option<String>,
    pub sniff_protocol: Option<crate::rules::Protocol>,
    pub fake_dns: bool,
    pub notes: Option<Arc<ConnectionNotes>>,
    pub(crate) auto_selection: Option<AutoSelection>,
}

#[derive(Debug, Clone, Copy, Serialize)]
#[serde(rename_all = "lowercase")]
pub(crate) enum AutoSelectionOutcome {
    Verified,
    Fallback,
}

#[derive(Debug, Clone, Serialize)]
pub(crate) struct AutoSelection {
    #[serde(serialize_with = "serialize_profile_name")]
    pub(crate) profile: Arc<str>,
    pub(crate) outcome: AutoSelectionOutcome,
}

fn serialize_profile_name<S: serde::Serializer>(
    profile: &Arc<str>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    serializer.serialize_str(profile)
}

#[derive(Debug, Default, Clone, Serialize)]
#[serde(rename_all = "camelCase")]
pub struct FlowMetadata {
    pub network: String,
    #[serde(rename = "type")]
    pub protocol: String,
    #[serde(rename = "sourceIP")]
    pub source_ip: String,
    pub source_port: String,
    #[serde(rename = "destinationIP")]
    pub destination_ip: String,
    pub destination_port: String,
    pub host: String,
    pub sniff_host: String,
    pub sniff_protocol: String,
    pub dns_mode: String,
    pub inbound_name: String,
    pub process: String,
    pub process_path: String,
    pub remote_destination: String,
    pub blazecore_original_destination: String,
}

#[derive(Debug)]
pub struct FlowEntry {
    pub id: String,
    pub generation: u64,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub rule_payload: String,
    pub counters: FlowCounters,
    pub cancel: CancellationToken,
    pub notes: Option<Arc<ConnectionNotes>>,
    auto_selection: Option<AutoSelection>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionSnapshot {
    pub id: String,
    pub start: String,
    pub metadata: FlowMetadata,
    pub chains: Vec<String>,
    pub provider_chains: Vec<String>,
    pub rule: &'static str,
    pub rule_payload: String,
    pub upload: u64,
    pub download: u64,
    pub blazecore_generation: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    blazecore_auto_selection: Option<AutoSelection>,
    #[serde(skip_serializing_if = "UdpRepeatCounts::is_empty")]
    blazecore_udp_repeats: UdpRepeatCounts,
    #[serde(skip_serializing_if = "TcpWriteBoundaryCounts::is_empty")]
    blazecore_tcp_write_boundaries: TcpWriteBoundaryCounts,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub notes: Option<Vec<Note>>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct ConnectionsSnapshot {
    #[serde(skip)]
    pub sequence: u64,
    pub upload_total: u64,
    pub download_total: u64,
    pub memory: u64,
    pub connections: Vec<ConnectionSnapshot>,
    #[serde(skip_serializing_if = "UdpRepeatCounts::is_empty")]
    blazecore_udp_repeats: UdpRepeatCounts,
    #[serde(skip_serializing_if = "TcpWriteBoundaryCounts::is_empty")]
    blazecore_tcp_write_boundaries: TcpWriteBoundaryCounts,
    #[serde(skip_serializing_if = "AntiDpiRejectCounts::is_empty")]
    blazecore_anti_dpi_rejects: AntiDpiRejectCounts,
}

#[derive(Debug, Default)]
struct RegistryState {
    snapshot_sequence: u64,
    entries: BTreeMap<String, Arc<FlowEntry>>,
    closed_upload: u64,
    closed_download: u64,
    closed_udp_repeats: UdpRepeatCounts,
    closed_tcp_write_boundaries: TcpWriteBoundaryCounts,
    anti_dpi_rejects: AntiDpiRejectCounts,
}

#[derive(Debug, Default)]
pub struct FlowRegistry {
    state: Mutex<RegistryState>,
    notes_slots: Option<Arc<tokio::sync::Semaphore>>,
}

#[derive(Debug)]
pub struct FlowGuard {
    registry: Arc<FlowRegistry>,
    pub entry: Arc<FlowEntry>,
}

impl FlowContext {
    pub fn register(
        &self,
        network: &str,
        target: &ResolvedLocation,
        chains: Vec<String>,
        rule_payload: &str,
        info: FlowInfo,
    ) -> FlowGuard {
        let destination: &NetLocation = target.location();
        let hostname = destination.address().hostname();
        let entry = Arc::new(FlowEntry {
            id: crate::uuid_util::generate_uuid(),
            generation: self.generation,
            start: chrono::Utc::now().to_rfc3339(),
            metadata: FlowMetadata {
                network: network.into(),
                source_ip: info
                    .source
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_default(),
                source_port: info
                    .source
                    .map(|addr| addr.port().to_string())
                    .unwrap_or_default(),
                protocol: self.protocol.clone(),
                destination_ip: target
                    .resolved_addr()
                    .map(|addr| addr.ip().to_string())
                    .unwrap_or_else(|| {
                        if hostname.is_none() {
                            destination.address().to_string()
                        } else {
                            String::new()
                        }
                    }),
                destination_port: destination.port().to_string(),
                host: info
                    .restored_host
                    .unwrap_or_else(|| hostname.unwrap_or("").to_owned()),
                sniff_host: info.sniff_host.unwrap_or_default(),
                sniff_protocol: info.sniff_protocol.map_or("", |p| p.as_str()).into(),
                remote_destination: destination.to_string(),
                blazecore_original_destination: info
                    .original
                    .as_ref()
                    .map(ToString::to_string)
                    .unwrap_or_default(),
                inbound_name: self.inbound.clone(),
                dns_mode: if info.fake_dns { "fake-ip" } else { "normal" }.into(),
                ..Default::default()
            },
            chains: if chains.is_empty() {
                vec!["DIRECT".into()]
            } else {
                chains
            },
            rule_payload: format!("{} ({}): {}", self.inbound, self.scope, rule_payload),
            counters: FlowCounters {
                subject: crate::inbound_access::accounting(),
                ..FlowCounters::default()
            },
            cancel: CancellationToken::new(),
            notes: info.notes,
            auto_selection: info.auto_selection,
        });
        self.registry
            .state
            .lock()
            .entries
            .insert(entry.id.clone(), entry.clone());
        FlowGuard {
            registry: self.registry.clone(),
            entry,
        }
    }
}

impl FlowRegistry {
    pub fn new(connection_notes: bool) -> Self {
        Self {
            notes_slots: connection_notes.then(|| Arc::new(tokio::sync::Semaphore::new(MAX_FLOWS))),
            ..Default::default()
        }
    }

    pub fn notes_enabled(&self) -> bool {
        self.notes_slots.is_some()
    }

    pub fn start_notes(&self) -> Option<Arc<ConnectionNotes>> {
        let permit = self
            .notes_slots
            .as_ref()?
            .clone()
            .try_acquire_owned()
            .ok()?;
        Some(Arc::new(ConnectionNotes::new(permit)))
    }

    pub fn cancel(&self, id: &str) {
        let entry = self.state.lock().entries.get(id).cloned();
        if let Some(entry) = entry {
            entry.cancel.cancel();
        }
    }

    pub fn cancel_all(&self) {
        let entries: Vec<_> = self.state.lock().entries.values().cloned().collect();
        for entry in entries {
            entry.cancel.cancel();
        }
    }

    pub fn snapshot(&self, memory: u64) -> ConnectionsSnapshot {
        let (
            sequence,
            entries,
            mut upload_total,
            mut download_total,
            mut udp_repeats,
            mut tcp_write_boundaries,
            rejects,
        ) = {
            let mut state = self.state.lock();
            state.snapshot_sequence += 1;
            (
                state.snapshot_sequence,
                state
                    .entries
                    .values()
                    .map(|entry| (entry.clone(), entry.counters.snapshot()))
                    .collect::<Vec<_>>(),
                state.closed_upload,
                state.closed_download,
                state.closed_udp_repeats,
                state.closed_tcp_write_boundaries,
                state.anti_dpi_rejects,
            )
        };
        let connections = entries
            .into_iter()
            .map(|(entry, (upload, download, repeats, boundaries))| {
                upload_total += upload;
                download_total += download;
                udp_repeats.add(repeats);
                tcp_write_boundaries.add(boundaries);
                ConnectionSnapshot {
                    id: entry.id.clone(),
                    start: entry.start.clone(),
                    metadata: entry.metadata.clone(),
                    chains: entry.chains.clone(),
                    provider_chains: Vec::new(),
                    rule: "BlazeCore",
                    rule_payload: entry.rule_payload.clone(),
                    upload,
                    download,
                    blazecore_generation: entry.generation,
                    blazecore_auto_selection: entry.auto_selection.clone(),
                    blazecore_udp_repeats: repeats,
                    blazecore_tcp_write_boundaries: boundaries,
                    notes: entry.notes.as_ref().map(|notes| notes.snapshot()),
                }
            })
            .collect();
        ConnectionsSnapshot {
            sequence,
            upload_total,
            download_total,
            memory,
            connections,
            blazecore_udp_repeats: udp_repeats,
            blazecore_tcp_write_boundaries: tcp_write_boundaries,
            blazecore_anti_dpi_rejects: rejects,
        }
    }

    pub(crate) fn record_anti_dpi_tcp_reject(&self, reason: TcpRejectReason) {
        let mut state = self.state.lock();
        let counts = &mut state.anti_dpi_rejects;
        counts.tcp_flows = counts.tcp_flows.saturating_add(1);
        counts.tcp_reasons.record(reason);
    }

    pub(crate) fn record_anti_dpi_udp_reject(&self) {
        let mut state = self.state.lock();
        let count = &mut state.anti_dpi_rejects.udp_destinations;
        *count = count.saturating_add(1);
    }
}

impl Drop for FlowGuard {
    fn drop(&mut self) {
        let mut state = self.registry.state.lock();
        if state.entries.remove(&self.entry.id).is_some() {
            let (upload, download, repeats, boundaries) = self.entry.counters.snapshot();
            state.closed_upload += upload;
            state.closed_download += download;
            state.closed_udp_repeats.add(repeats);
            state.closed_tcp_write_boundaries.add(boundaries);
        }
    }
}

#[cfg(test)]
pub(crate) fn test_guard() -> FlowGuard {
    FlowContext {
        registry: Arc::new(FlowRegistry::default()),
        generation: 1,
        inbound: "test".into(),
        scope: "root".into(),
        protocol: "Socks5".into(),
    }
    .register(
        "tcp",
        &NetLocation::from_str("test.example:443", None)
            .unwrap()
            .into(),
        vec!["DIRECT".into()],
        "all",
        FlowInfo::default(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn connection_notes_are_optional_and_disappear_with_active_connections() {
        use super::super::connection_notes::Phase;
        for enabled in [false, true] {
            let registry = Arc::new(FlowRegistry::new(enabled));
            let context = FlowContext {
                registry: registry.clone(),
                generation: 7,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "Socks5".into(),
            };
            let notes = registry.start_notes();
            let weak = notes.as_ref().map(Arc::downgrade);
            if let Some(notes) = &notes {
                notes.event(Phase::Routing, format_args!("fixture rule"));
            }
            assert!(registry.snapshot(0).connections.is_empty());
            let guard = context.register(
                "tcp",
                &NetLocation::from_str("fixture.test:443", None)
                    .unwrap()
                    .into(),
                vec!["DIRECT".into()],
                "all",
                FlowInfo {
                    notes,
                    ..Default::default()
                },
            );
            guard.entry.counters.upload(13);
            guard.entry.counters.download(27);
            let snapshot = serde_json::to_value(registry.snapshot(0)).unwrap();
            let connection = &snapshot["connections"][0];
            assert_eq!(connection["id"], guard.entry.id);
            assert_eq!(connection["blazecoreGeneration"], 7);
            assert_eq!(connection["chains"], serde_json::json!(["DIRECT"]));
            assert_eq!(connection.get("notes").is_some(), enabled);
            if enabled {
                assert_eq!(connection["notes"][0]["text"], "fixture rule");
                assert!(connection["notes"][0]["elapsedUs"].is_u64());
            }
            registry.cancel(&guard.entry.id);
            assert!(guard.entry.cancel.is_cancelled());
            drop(guard);
            assert!(weak.is_none_or(|notes| notes.upgrade().is_none()));
            let snapshot = registry.snapshot(0);
            assert!(snapshot.connections.is_empty());
            assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        }
    }

    #[test]
    fn connection_notes_allow_concurrent_snapshots_and_close() {
        use super::super::connection_notes::Phase;
        let registry = Arc::new(FlowRegistry::new(true));
        let context = FlowContext {
            registry: registry.clone(),
            generation: 1,
            inbound: "test".into(),
            scope: "root".into(),
            protocol: "fixture".into(),
        };
        std::thread::scope(|scope| {
            scope.spawn(|| {
                for _ in 0..1000 {
                    registry.snapshot(0);
                }
            });
            for _ in 0..1000 {
                let notes = registry.start_notes().unwrap();
                let guard = context.register(
                    "tcp",
                    &NetLocation::from_str("fixture.test:443", None)
                        .unwrap()
                        .into(),
                    vec![],
                    "all",
                    FlowInfo {
                        notes: Some(notes.clone()),
                        ..Default::default()
                    },
                );
                notes.event(Phase::Setup, format_args!("outbound ready"));
                drop(guard);
            }
        });
        assert!(registry.snapshot(0).connections.is_empty());
    }
    #[test]
    fn sniffed_udp_protocol_is_separate_from_inbound_proxy_type() {
        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "local".into(),
            scope: "default".into(),
            protocol: "Socks5".into(),
        };
        for protocol in [
            None,
            Some(crate::rules::Protocol::Stun),
            Some(crate::rules::Protocol::Dtls),
        ] {
            let guard = context.register(
                "udp",
                &NetLocation::from_str("192.0.2.1:443", None).unwrap().into(),
                vec!["DIRECT".into()],
                "calls",
                FlowInfo {
                    sniff_protocol: protocol,
                    ..Default::default()
                },
            );
            let metadata = serde_json::to_value(&guard.entry.metadata).unwrap();
            assert_eq!(metadata["network"], "udp");
            assert_eq!(metadata["type"], "Socks5");
            assert_eq!(
                metadata["sniffProtocol"],
                protocol.map_or("", |p| p.as_str())
            );
        }
    }

    #[test]
    fn metadata_keeps_wire_restored_sniffed_and_effective_targets_separate() {
        let context = FlowContext {
            registry: Arc::new(FlowRegistry::default()),
            generation: 1,
            inbound: "local".into(),
            scope: "tls/default".into(),
            protocol: "Socks5".into(),
        };
        let guard = context.register(
            "tcp",
            &NetLocation::from_str("override.example:8443", None)
                .unwrap()
                .into(),
            vec!["exit".into(), "outbound".into()],
            "match all",
            FlowInfo {
                source: Some("192.0.2.1:1234".parse().unwrap()),
                original: Some(NetLocation::from_str("198.18.0.1:443", None).unwrap()),
                restored_host: Some("restored.example".into()),
                sniff_host: Some("sniffed.example".into()),
                fake_dns: true,
                ..Default::default()
            },
        );
        let metadata = &guard.entry.metadata;
        assert_eq!(metadata.source_ip, "192.0.2.1");
        assert_eq!(metadata.source_port, "1234");
        assert_eq!(metadata.blazecore_original_destination, "198.18.0.1:443");
        assert_eq!(metadata.host, "restored.example");
        assert_eq!(metadata.sniff_host, "sniffed.example");
        assert_eq!(metadata.remote_destination, "override.example:8443");
        assert_eq!(metadata.dns_mode, "fake-ip");
    }
    #[test]
    fn udp_repeat_totals_include_live_and_closed_generations() {
        let registry = Arc::new(FlowRegistry::default());
        let open = |generation| {
            FlowContext {
                registry: registry.clone(),
                generation,
                inbound: "test".into(),
                scope: "root".into(),
                protocol: "Socks5".into(),
            }
            .register(
                "udp",
                &NetLocation::from_str("fixture.test:443", None)
                    .unwrap()
                    .into(),
                Vec::new(),
                "all",
                FlowInfo::default(),
            )
        };
        let json = || serde_json::to_value(registry.snapshot(0)).unwrap();
        let ordinary = open(1);
        assert!(json().get("blazecoreUdpRepeats").is_none());
        assert!(
            json()["connections"][0]
                .get("blazecoreUdpRepeats")
                .is_none()
        );
        assert!(ordinary.entry.counters.udp_repeats.get().is_none());

        let old = open(1);
        old.entry.counters.upload(18);
        old.entry.counters.record_udp_repeat(9);
        let first = json();
        assert_eq!(
            first["blazecoreUdpRepeats"],
            serde_json::json!({"datagrams":1,"payloadBytes":9})
        );
        drop(old);

        let new = open(2);
        new.entry.counters.upload(21);
        new.entry.counters.record_udp_repeat(7);
        new.entry.counters.record_udp_repeat(7);
        let snapshot = json();
        assert_eq!(snapshot["uploadTotal"], 39);
        assert_eq!(
            snapshot["blazecoreUdpRepeats"],
            serde_json::json!({"datagrams":3,"payloadBytes":23})
        );
        let connections = snapshot["connections"].as_array().unwrap();
        assert_eq!(connections.len(), 2);
        let current = connections
            .iter()
            .find(|row| row["id"] == new.entry.id)
            .unwrap();
        assert_eq!(current["upload"], 21);
        assert_eq!(
            current["blazecoreUdpRepeats"],
            serde_json::json!({"datagrams":2,"payloadBytes":14})
        );

        drop(new);
        drop(ordinary);
        let closed = json();
        assert_eq!(closed["connections"], serde_json::json!([]));
        assert_eq!(closed["uploadTotal"], 39);
        assert_eq!(
            closed["blazecoreUdpRepeats"],
            snapshot["blazecoreUdpRepeats"]
        );
    }

    #[test]
    fn anti_dpi_rejection_totals_are_optional_and_belong_to_the_registry() {
        use blazecore_domain::anti_dpi::{TcpProtocol, TcpRejectReason};

        const FIELD: &str = "blazecoreAntiDpiRejects";
        let guard = test_guard();
        let registry = Arc::clone(&guard.registry);
        let snapshot = || serde_json::to_value(registry.snapshot(0)).unwrap();
        assert!(snapshot().get(FIELD).is_none());

        registry.record_anti_dpi_udp_reject();
        assert_eq!(
            snapshot()[FIELD],
            serde_json::json!({"tcpFlows": 0, "udpDestinations": 1})
        );

        registry.record_anti_dpi_tcp_reject(TcpRejectReason::Unmatched);
        let live = snapshot();
        assert_eq!(
            live[FIELD],
            serde_json::json!({
                "tcpFlows": 1, "udpDestinations": 1,
                "tcpReasons": {"explicitTls": 0, "explicitHttp": 0, "unmatched": 1},
            })
        );
        assert!(live["connections"][0].get(FIELD).is_none());
        drop(guard);

        registry.record_anti_dpi_udp_reject();
        for reason in [
            TcpRejectReason::Explicit(TcpProtocol::Tls),
            TcpRejectReason::Explicit(TcpProtocol::Http),
            TcpRejectReason::Unmatched,
        ] {
            registry.record_anti_dpi_tcp_reject(reason);
        }
        let closed = snapshot();
        assert_eq!(closed["connections"], serde_json::json!([]));
        assert_eq!(
            closed[FIELD],
            serde_json::json!({
                "tcpFlows": 4, "udpDestinations": 2,
                "tcpReasons": {"explicitTls": 1, "explicitHttp": 1, "unmatched": 2},
            })
        );
        let fresh = serde_json::to_value(FlowRegistry::default().snapshot(0)).unwrap();
        assert!(fresh.get(FIELD).is_none());
    }

    #[test]
    fn close_transfers_totals_and_cancel_all_does_not_block_new_flows() {
        let guard = test_guard();
        let registry = guard.registry.clone();
        guard.entry.counters.upload(13);
        guard.entry.counters.download(27);
        registry.cancel_all();
        assert!(guard.entry.cancel.is_cancelled());
        let snapshot = registry.snapshot(0);
        assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        assert_eq!(snapshot.connections.len(), 1);
        drop(guard);
        let snapshot = registry.snapshot(0);
        assert_eq!((snapshot.upload_total, snapshot.download_total), (13, 27));
        assert!(snapshot.connections.is_empty());
        let context = FlowContext {
            registry,
            generation: 2,
            inbound: "new".into(),
            scope: "root".into(),
            protocol: "Socks5".into(),
        };
        let new = context.register(
            "udp",
            &NetLocation::from_str("test.example:443", None)
                .unwrap()
                .into(),
            Vec::new(),
            "all",
            FlowInfo::default(),
        );
        assert!(!new.entry.cancel.is_cancelled());
    }
}
