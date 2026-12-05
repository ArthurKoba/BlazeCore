use std::fmt;
use std::io;
use std::num::{NonZeroU16, NonZeroU32};
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use blazecore_domain::anti_dpi::{
    DatagramStrategy, HostnameMarker, HostnameWritePlan, HttpHostCase, MAX_SPLIT_BOUNDARIES,
    Strategy, TlsHelloFields, TlsRecordBoundaries, TlsRecordPlan, WriteBoundaries,
};

use crate::async_stream::AsyncMessageStream;
use crate::control::connection_notes::{ConnectionNotes, Phase};
use crate::control::flows::FlowRegistry;
use crate::sniff::{
    ClientHelloSni, HandshakeRecordPosition, HttpHeadFields, TLS_RECORD_HEADER,
    TlsDnsLabelPositions, TlsExtensionPositions, ValidatedTls, client_hello_end,
    client_hello_layout, client_hello_record_cuts, coalesce_client_hello, handshake_record_at,
    handshake_wire_offset, rewrite_client_hello_record_version,
};

mod dtls_flight_repeat;
mod one_shot_repeat;
mod paced_repeat;
mod quic_reorder;
mod quic_repeat;
mod tcp;
mod tls_record;

pub(crate) use quic_repeat::{UdpFirstProtocol, reject_buffered_udp};
pub(crate) use tcp::wrap_tcp;
use tls_record::{FIRST_RECORD_PREFIX, first_record_cuts};

pub(crate) struct TcpPrefix<'a> {
    pub bytes: &'a mut Vec<u8>,
    pub http_head_fields: Option<HttpHeadFields>,
    pub tls: Option<ValidatedTls>,
    pub protocol: Option<blazecore_domain::anti_dpi::TcpProtocol>,
}

#[derive(Clone, Copy, Default)]
pub(crate) struct PreparedSplits {
    tls_records: Option<TlsRecordBoundaries>,
    write: Option<WriteBoundaries>,
    preparation: PreparationStatus,
}

impl PreparedSplits {
    pub(crate) fn applies_to_client_hello(self, strategy: Strategy, bytes: usize) -> bool {
        let writes = match strategy {
            Strategy::Stream(blazecore_domain::anti_dpi::StreamStrategy::TcpWriteSplit(plan))
            | Strategy::TcpPipeline {
                write: blazecore_domain::anti_dpi::TcpWritePlan::Absolute(plan),
                ..
            } => Some(plan.boundaries()),
            _ => self.write,
        };
        matches!(self.preparation, PreparationStatus::Prepared)
            || writes.is_some_and(|plan| {
                plan.offsets()
                    .iter()
                    .any(|offset| (*offset as usize) < bytes)
            })
    }
}

pub(crate) fn prepare_auto_tcp(
    strategy: Strategy,
    prefix: TcpPrefix<'_>,
) -> io::Result<PreparedSplits> {
    if prefix.tls.is_none() {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "anti_dpi_auto requires a validated TLS ClientHello",
        ));
    }
    let bytes = &mut *prefix.bytes;
    let prepared = prepare_tcp_splits(strategy, Some(TcpPrefix { bytes, ..prefix }), true);
    if !prepared.applies_to_client_hello(strategy, bytes.len()) {
        return Err(io::Error::new(
            io::ErrorKind::Unsupported,
            "profile does not apply to the TLS ClientHello",
        ));
    }
    Ok(prepared)
}

#[derive(Clone, Copy, Default)]
enum PreparationStatus {
    #[default]
    NotApplicable,
    Deferred,
    Prepared,
}

enum NoteEvent {
    Selected,
    Prepared(Option<usize>),
    Skipped,
    WriteBoundary(usize),
    WriteSkipped(usize),
    Classified(InitialProtocol),
    RepeatSent,
    RepeatFailed,
    RepeatExpired,
    RepeatBusy,
    RepeatPayloadBudget,
    InitialPairReordered,
    InitialFlightReordered(u8),
}

enum InitialProtocol {
    Discord,
    Quic,
}

impl fmt::Display for NoteEvent {
    fn fmt(&self, out: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Selected => out.write_str("selected"),
            Self::Prepared(None) => out.write_str("prepared"),
            Self::Prepared(Some(count)) => write!(out, "prepared write_boundaries={count}"),
            Self::Skipped => out.write_str("skipped reason=not_applicable"),
            Self::WriteBoundary(ordinal) => write!(out, "write_boundary reached={ordinal}"),
            Self::WriteSkipped(remaining) => write!(
                out,
                "write_skipped reason=stream_ended remaining_boundaries={remaining}"
            ),
            Self::Classified(InitialProtocol::Discord) => {
                out.write_str("classified protocol=discord")
            }
            Self::Classified(InitialProtocol::Quic) => out.write_str("classified protocol=quic"),
            Self::RepeatSent => out.write_str("repeat_sent"),
            Self::RepeatFailed => out.write_str("repeat_failed"),
            Self::RepeatExpired => out.write_str("repeat_skipped reason=deadline"),
            Self::RepeatBusy => out.write_str("repeat_skipped reason=socket_busy"),
            Self::RepeatPayloadBudget => out.write_str("repeat_skipped reason=payload_budget"),
            Self::InitialPairReordered => out.write_str("initial_pair_reordered"),
            Self::InitialFlightReordered(count) => {
                write!(out, "initial_flight_reordered datagrams={count}")
            }
        }
    }
}

fn note(notes: &ConnectionNotes, strategy: &'static str, event: NoteEvent) {
    notes.event(
        Phase::Setup,
        format_args!("anti_dpi strategy={strategy} event={event}"),
    );
}

pub(crate) fn strategy_kind(strategy: Strategy) -> &'static str {
    strategy.kind().as_str()
}

pub(crate) fn wrap_udp(
    stream: Box<dyn AsyncMessageStream>,
    strategy: Option<blazecore_domain::anti_dpi::UdpProfiles>,
    registry: Option<&Arc<FlowRegistry>>,
) -> Box<dyn AsyncMessageStream> {
    use blazecore_domain::anti_dpi::UdpProfiles::{ByProtocol, Fixed};

    match strategy {
        Some(Fixed(DatagramStrategy::QuicInitialRepeat(budget))) => {
            Box::new(quic_repeat::QuicInitialRepeat::new(stream, budget))
        }
        Some(Fixed(DatagramStrategy::QuicInitialReorder(budget))) => {
            Box::new(quic_reorder::QuicInitialReorder::new(stream, budget))
        }
        Some(Fixed(DatagramStrategy::DtlsClientHelloRepeat(budget))) if budget.tracks_flight() => {
            Box::new(dtls_flight_repeat::DtlsFlightRepeat::new(
                stream, budget, false,
            ))
        }
        Some(Fixed(
            strategy @ (DatagramStrategy::DiscordDiscoveryRepeat(_)
            | DatagramStrategy::DtlsClientHelloRepeat(_)
            | DatagramStrategy::StunBindingRepeat(_)
            | DatagramStrategy::WireguardInitiationRepeat(_)),
        )) => {
            if strategy.repeat_delay().is_some() {
                Box::new(quic_repeat::QuicInitialRepeat::for_strategy(
                    stream, strategy,
                ))
            } else {
                Box::new(one_shot_repeat::OneShotRepeat::new(stream, strategy))
            }
        }
        Some(Fixed(DatagramStrategy::UdpInitialRepeat(budget))) => {
            Box::new(quic_repeat::QuicInitialRepeat::with_discord(stream, budget))
        }
        Some(ByProtocol(protocols)) => {
            let rejects = registry
                .filter(|_| protocols.can_reject())
                .map(Arc::downgrade);
            Box::new(quic_repeat::QuicInitialRepeat::with_protocols(
                stream, protocols, rejects,
            ))
        }
        None => stream,
    }
}

fn note_udp(stream: &dyn AsyncMessageStream, strategy: DatagramStrategy, event: NoteEvent) {
    if matches!(
        event,
        NoteEvent::RepeatSent
            | NoteEvent::InitialPairReordered
            | NoteEvent::InitialFlightReordered(_)
    ) {
        stream.record_udp_profile_effect();
    }
    if let Some(notes) = stream.flow().and_then(|flow| flow.notes.as_deref()) {
        note(notes, strategy_kind(Strategy::Datagram(strategy)), event);
    }
}

fn send_udp_repeats(
    stream: &mut dyn AsyncMessageStream,
    strategy: DatagramStrategy,
    cx: &mut Context<'_>,
    bytes: &[u8],
    deadline: Option<tokio::time::Instant>,
    mut remaining_bytes: Option<&mut u32>,
) {
    for _ in 0..strategy.repeat_copies().get() {
        if deadline.is_some_and(|deadline| tokio::time::Instant::now() >= deadline) {
            note_udp(stream, strategy, NoteEvent::RepeatExpired);
            break;
        }
        if remaining_bytes
            .as_deref()
            .is_some_and(|&remaining| bytes.len() > remaining as usize)
        {
            note_udp(stream, strategy, NoteEvent::RepeatPayloadBudget);
            break;
        }
        if !send_udp_repeat(stream, strategy, cx, bytes) {
            break;
        }
        if let Some(remaining) = remaining_bytes.as_deref_mut() {
            *remaining -= bytes.len() as u32;
        }
    }
}

fn send_udp_repeat(
    stream: &mut dyn AsyncMessageStream,
    strategy: DatagramStrategy,
    cx: &mut Context<'_>,
    bytes: &[u8],
) -> bool {
    // The original was accepted. An optional copy gets one attempt and
    // never becomes work that the caller must flush before moving on.
    let writer = Pin::new(&mut *stream);
    let result = match strategy.repeat_hop_limit() {
        Some(hop_limit) => writer.poll_udp_copy_with_hop_limit(cx, bytes, hop_limit),
        None => writer.poll_write_message(cx, bytes),
    };
    let event = match result {
        Poll::Ready(Ok(())) => {
            if let Some(flow) = stream.flow() {
                flow.counters.record_udp_repeat(bytes.len());
            }
            NoteEvent::RepeatSent
        }
        Poll::Ready(Err(error)) => {
            log::debug!(
                "{} repeat failed: {error}",
                strategy_kind(Strategy::Datagram(strategy))
            );
            NoteEvent::RepeatFailed
        }
        Poll::Pending => NoteEvent::RepeatBusy,
    };
    let sent = matches!(event, NoteEvent::RepeatSent);
    note_udp(stream, strategy, event);
    sent
}

pub(crate) fn prepare_tcp_splits(
    strategy: Strategy,
    prefix: Option<TcpPrefix<'_>>,
    direct: bool,
) -> PreparedSplits {
    let records = strategy.tls_record_plan();
    let hostname = direct.then(|| strategy.hostname_write_plan()).flatten();
    let chunk_bytes = direct.then(|| strategy.client_hello_chunk()).flatten();
    let record_version = direct
        .then(|| strategy.client_hello_record_version())
        .flatten();
    let Some(TcpPrefix {
        bytes,
        mut http_head_fields,
        tls,
        ..
    }) = prefix
    else {
        let tls_records = records.and_then(|plan| plan.resolve(&[]));
        return PreparedSplits {
            tls_records,
            write: hostname.and_then(|plan| plan.resolve(|_| None)),
            preparation: tls_preparation_status(None, tls_records.as_ref()),
        };
    };

    let hello_coalesced = direct
        && tls.is_some()
        && strategy.coalesces_client_hello()
        && coalesce_client_hello(bytes);
    let tls_points = tls.and_then(|validated| {
        let needs_hello_end = chunk_bytes.is_some()
            || record_version.is_some()
            || records
                .and_then(TlsRecordPlan::client_hello_chunk_bytes)
                .is_some();
        TlsSplitPoints::inspect(bytes, validated, hostname, records, needs_hello_end)
    });
    let hello_end = tls_points.as_ref().map(|points| points.hello_end);
    // Validate the original record length before any cut and let derived headers inherit its version.
    let version_changed = record_version
        .zip(hello_end)
        .is_some_and(|(version, end)| rewrite_client_hello_record_version(bytes, end, version));
    let original_len = bytes.len();
    let tls_records =
        records.and_then(|plan| prepare_tls_marker_splits(bytes, plan, tls_points.as_ref()));
    let inserted_record_headers = (bytes.len() - original_len) / TLS_RECORD_HEADER;
    let host_changed = strategy
        .http_host_case()
        .zip(http_head_fields.as_mut())
        .is_some_and(|(settings, fields)| rewrite_http_host(bytes, fields, settings));
    let write = if let Some(chunk_bytes) = chunk_bytes {
        hello_end.and_then(|end| {
            resolve_client_hello_chunks(
                chunk_bytes,
                bytes,
                end,
                tls_records.as_ref(),
                inserted_record_headers,
            )
        })
    } else {
        hostname.and_then(|plan| {
            resolve_hostname_write(
                plan,
                bytes,
                http_head_fields.as_ref(),
                tls_points.as_ref(),
                tls_records.as_ref(),
                inserted_record_headers,
            )
        })
    };
    let preparation =
        if host_changed || version_changed || hello_coalesced || inserted_record_headers != 0 {
            PreparationStatus::Prepared
        } else {
            tls_preparation_status(Some(bytes), tls_records.as_ref())
        };
    PreparedSplits {
        tls_records,
        write,
        preparation,
    }
}

struct TlsSplitPoints {
    hello_end: usize,
    sni: Option<ClientHelloSni>,
    fields: TlsHelloFields,
    extensions: Option<TlsExtensionPositions>,
    labels: TlsDnsLabelPositions,
}

impl TlsSplitPoints {
    fn inspect(
        bytes: &[u8],
        tls: ValidatedTls,
        hostname: Option<HostnameWritePlan>,
        records: Option<TlsRecordPlan>,
        needs_hello_end: bool,
    ) -> Option<Self> {
        let needs_sni = tls == ValidatedTls::WithSni
            && (hostname.is_some_and(HostnameWritePlan::needs_sni_fields)
                || records.is_some_and(TlsRecordPlan::needs_sni_fields));
        let needs_fields = hostname.is_some_and(HostnameWritePlan::needs_client_hello_fields)
            || records.is_some_and(TlsRecordPlan::needs_client_hello_fields);
        if needs_sni || needs_fields {
            let ids = hostname
                .iter()
                .flat_map(HostnameWritePlan::tls_extension_ids)
                .chain(records.iter().flat_map(TlsRecordPlan::tls_extension_ids));
            let mut extensions = TlsExtensionPositions::new(ids);
            let indices = hostname
                .iter()
                .flat_map(HostnameWritePlan::dns_label_indices)
                .chain(records.iter().flat_map(TlsRecordPlan::dns_label_indices));
            let mut labels = TlsDnsLabelPositions::new(indices);
            if let Some(layout) =
                client_hello_layout(bytes, needs_sni, &mut extensions, &mut labels)
                && (needs_fields || layout.sni.is_some())
            {
                return Some(Self {
                    hello_end: layout.hello_end,
                    sni: layout.sni,
                    fields: layout.fields,
                    extensions: Some(extensions),
                    labels,
                });
            }
        }
        let needs_hello_end = needs_hello_end
            || hostname.is_some_and(HostnameWritePlan::uses_client_hello_boundaries)
            || records.is_some_and(TlsRecordPlan::uses_client_hello_boundaries);
        Some(Self {
            hello_end: needs_hello_end.then(|| client_hello_end(bytes)).flatten()?,
            sni: None,
            fields: TlsHelloFields::default(),
            extensions: None,
            labels: TlsDnsLabelPositions::default(),
        })
    }

    fn extension_offset(&self, id: u16) -> Option<usize> {
        self.extensions.as_ref()?.get(id)
    }

    fn sni_fields(&self) -> Option<(std::ops::Range<usize>, usize)> {
        self.sni
            .as_ref()
            .map(|sni| (sni.hostname.clone(), sni.extension_data_start))
    }

    fn position(&self, marker: HostnameMarker) -> Option<usize> {
        if let Some(index) = marker.dns_label_index() {
            let hostname_start = self.sni.as_ref()?.hostname.start;
            let label = self.labels.get(index)?;
            return marker.dns_label_offset(
                hostname_start + label.start..hostname_start + label.end,
                self.hello_end,
            );
        }
        marker.tls_offset_with_extensions(self.sni_fields(), self.hello_end, self.fields, |id| {
            self.extension_offset(id)
        })
    }
}

fn tls_preparation_status(
    prefix: Option<&[u8]>,
    tls_records: Option<&TlsRecordBoundaries>,
) -> PreparationStatus {
    let Some(tls_records) = tls_records else {
        return PreparationStatus::NotApplicable;
    };
    let Some(prefix) = prefix else {
        return PreparationStatus::Deferred;
    };
    if !first_record_cuts(prefix, tls_records).is_empty() {
        return PreparationStatus::Prepared;
    }
    if prefix.len() < FIRST_RECORD_PREFIX && prefix.first().is_none_or(|&byte| byte == 0x16) {
        PreparationStatus::Deferred
    } else {
        PreparationStatus::NotApplicable
    }
}

fn resolve_client_hello_chunks(
    chunk_bytes: NonZeroU16,
    prefix: &[u8],
    end: usize,
    tls_records: Option<&TlsRecordBoundaries>,
    inserted_record_headers: usize,
) -> Option<WriteBoundaries> {
    let cuts = tls_records.map_or(&[][..], |bounds| first_record_cuts(prefix, bounds));
    let wire_end = prepared_tls_offset(prefix, end, cuts, inserted_record_headers)?;
    WriteBoundaries::chunked_before(chunk_bytes, wire_end)
}

fn resolve_hostname_write(
    plan: HostnameWritePlan,
    prefix: &[u8],
    http_head_fields: Option<&HttpHeadFields>,
    tls_points: Option<&TlsSplitPoints>,
    tls_records: Option<&TlsRecordBoundaries>,
    inserted_record_headers: usize,
) -> Option<WriteBoundaries> {
    let cuts = tls_records.map_or(&[][..], |bounds| first_record_cuts(prefix, bounds));
    plan.resolve(|marker| {
        let offset = if let Some(fields) = http_head_fields {
            fields
                .write_position_in(prefix, marker)
                .filter(|&offset| offset <= prefix.len())?
        } else {
            let points = tls_points?;
            let position = points.position(marker)?;
            prepared_tls_offset(prefix, position, cuts, inserted_record_headers)?
        };
        NonZeroU32::new(u32::try_from(offset).ok()?)
    })
}

fn prepared_tls_offset(
    prefix: &[u8],
    position: usize,
    first_record_cuts: &[u32],
    inserted_record_headers: usize,
) -> Option<usize> {
    let offset = handshake_wire_offset(prefix, position, inserted_record_headers)?;
    let prior_cuts =
        first_record_cuts.partition_point(|&cut| TLS_RECORD_HEADER + (cut as usize) < offset);
    Some(offset + prior_cuts * TLS_RECORD_HEADER)
}

fn prepare_tls_marker_splits(
    prefix: &mut Vec<u8>,
    plan: TlsRecordPlan,
    tls_points: Option<&TlsSplitPoints>,
) -> Option<TlsRecordBoundaries> {
    let mut buffer = [HandshakeRecordPosition::default(); MAX_SPLIT_BOUNDARIES];
    let count = if let Some(chunk_bytes) = plan.client_hello_chunk_bytes() {
        client_hello_record_cuts(prefix, tls_points?.hello_end, chunk_bytes, &mut buffer)
    } else {
        let absolute = plan.resolve(&[]);
        let Some(points) = tls_points.filter(|points| {
            plan.uses_tls_markers()
                && (points.sni.is_some()
                    || plan.uses_client_hello_boundaries()
                    || plan.needs_client_hello_fields())
        }) else {
            return absolute;
        };
        collect_marker_record_cuts(prefix, &plan, points, absolute.as_ref(), &mut buffer)
    };
    apply_tls_record_cuts(prefix, plan, &mut buffer[..count])
}

fn collect_marker_record_cuts(
    prefix: &[u8],
    plan: &TlsRecordPlan,
    points: &TlsSplitPoints,
    absolute: Option<&TlsRecordBoundaries>,
    buffer: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let positions = plan.markers().filter_map(|marker| points.position(marker));
    let cuts = positions
        .filter_map(|position| handshake_record_at(prefix, position))
        .chain(tiny_first_record_numeric_cuts(prefix, absolute));
    collect_record_cuts(cuts, buffer)
}

fn apply_tls_record_cuts(
    prefix: &mut Vec<u8>,
    plan: TlsRecordPlan,
    cuts: &mut [HandshakeRecordPosition],
) -> Option<TlsRecordBoundaries> {
    cuts.sort_unstable_by_key(|cut| (cut.header, cut.offset));
    // The stream splitter needs the first record to hold the four-byte handshake header.
    let streaming_count = cuts.partition_point(|cut| cut.header == 0 && cut.payload_len >= 4);
    let (streaming, buffered) = cuts.split_at(streaming_count);

    // Work back to front so every header and cut position still refers to the original prefix.
    prefix.reserve(buffered.len() * TLS_RECORD_HEADER);
    for &cut in buffered.iter().rev() {
        insert_record_header(prefix, cut);
    }
    let mut first_record_offsets = [0; MAX_SPLIT_BOUNDARIES];
    for (offset, cut) in first_record_offsets.iter_mut().zip(streaming) {
        *offset = cut.offset;
    }
    plan.resolve(&first_record_offsets[..streaming.len()])
}

fn collect_record_cuts(
    positions: impl Iterator<Item = HandshakeRecordPosition>,
    cuts: &mut [HandshakeRecordPosition; MAX_SPLIT_BOUNDARIES],
) -> usize {
    let mut count = 0;
    for cut in positions {
        if !cuts[..count].contains(&cut) {
            cuts[count] = cut;
            count += 1;
        }
    }
    count
}

fn tiny_first_record_numeric_cuts<'a>(
    prefix: &[u8],
    absolute: Option<&'a TlsRecordBoundaries>,
) -> impl Iterator<Item = HandshakeRecordPosition> + use<'a> {
    let first = handshake_record_at(prefix, 1).filter(|cut| cut.header == 0 && cut.payload_len < 4);
    absolute
        .into_iter()
        .flat_map(TlsRecordBoundaries::offsets)
        .filter_map(move |&offset| {
            let record = first?;
            (offset < u32::from(record.payload_len)).then_some(HandshakeRecordPosition {
                offset: offset as u16,
                ..record
            })
        })
}

fn insert_record_header(prefix: &mut Vec<u8>, cut: HandshakeRecordPosition) {
    let payload = cut.header + TLS_RECORD_HEADER;
    let mut next_header: [u8; TLS_RECORD_HEADER] = prefix[cut.header..payload].try_into().unwrap();
    // A previous cut in this record may have shortened the retained left fragment.
    let len = u16::from_be_bytes([next_header[3], next_header[4]]);
    next_header[3..].copy_from_slice(&(len - cut.offset).to_be_bytes());
    prefix[cut.header + 3..payload].copy_from_slice(&cut.offset.to_be_bytes());
    let position = payload + usize::from(cut.offset);
    drop(prefix.splice(position..position, next_header));
}

fn rewrite_http_host(
    prefix: &mut Vec<u8>,
    fields: &mut HttpHeadFields,
    settings: HttpHostCase,
) -> bool {
    let Some([name, domain]) = fields.parts_mut(prefix) else {
        return false;
    };
    let mut changed = false;
    if let Some(spelling) = settings.spelling() {
        changed |= name != spelling.as_slice();
        name.copy_from_slice(&spelling);
    }
    if settings.mix_domain_case() {
        for (index, byte) in domain.iter_mut().enumerate() {
            let case = if index % 2 == 0 {
                byte.to_ascii_uppercase()
            } else {
                byte.to_ascii_lowercase()
            };
            changed |= *byte != case;
            *byte = case;
        }
    }
    if settings.trim_host_ows() {
        let len = prefix.len();
        fields.trim_ows(prefix);
        changed |= prefix.len() != len;
    }
    if settings.move_host_space_to_user_agent() {
        changed |= fields.move_host_space_to_user_agent(prefix);
    }
    if settings.host_trailing_dot() {
        changed |= fields.add_host_trailing_dot(prefix);
    }
    if settings.host_trailing_tab() {
        changed |= fields.add_host_trailing_tab(prefix);
    }
    if let Some(padding) = settings.host_padding() {
        changed |= fields.pad_host(prefix, padding);
    }
    changed
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sniff::client_hello_sni;
    use blazecore_domain::anti_dpi::{
        HostnameMarker, StreamStrategy, TcpPreparation, TcpWritePlan, TlsRecordVersion,
    };
    use std::num::NonZeroU16;

    #[test]
    fn tls_record_plan_combines_numeric_and_sni_positions() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint;

        let offsets = [4, 10, 20].map(|offset| NonZeroU16::new(offset).unwrap());
        let absolute = TlsRecordBoundaries::new(&offsets).unwrap();
        let plan =
            TlsRecordPlan::new(Some(absolute), &[HostnameSplitPoint::Middle.into()]).unwrap();
        assert_eq!(plan.sni_positions(10..20, 5, 20).next(), Some(15));
        assert_eq!(plan.resolve(&[15]).unwrap().offsets(), [4, 10, 15, 20]);
        assert_eq!(plan.resolve(&[4]), Some(absolute));
        assert_eq!(plan.resolve(&[]), Some(absolute));
        let only_sni = TlsRecordPlan::new(None, &[HostnameSplitPoint::End.into()]).unwrap();
        assert_eq!(only_sni.resolve(&[]), None);
        assert_eq!(only_sni.sni_positions(6..16, 1, 16).next(), Some(16));
        assert_eq!(only_sni.resolve(&[16]).unwrap().offsets(), [16]);
    }

    #[tokio::test]
    async fn http_pipeline_resolves_hostname_boundaries_after_trimming() {
        use crate::sniff::StreamProbe;
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            End, HttpHostHeaderStart, HttpMethodEnd, Start,
        };

        let original =
            b"POST / HTTP/1.1\r\nHost: \texample.test:8080 \t \r\nContent-Length: 4\r\n\r\n";
        let trimmed = b"POST / HTTP/1.1\r\nHost:example.test:8080\r\nContent-Length: 4\r\n\r\n";
        let body = b"body";
        let start = b"POST / HTTP/1.1\r\nHost:".len();
        let end_to_head = i32::try_from(trimmed.len() - (start + b"example.test".len())).unwrap();
        let write = HostnameWritePlan::new(
            &[
                Start.into(),
                HostnameMarker::new(HttpMethodEnd, -1),
                HostnameMarker::new(HttpHostHeaderStart, 8),
                HostnameMarker::new(End, end_to_head),
                HostnameMarker::new(End, end_to_head + 1),
            ],
            &[NonZeroU16::new(4).unwrap()],
        )
        .unwrap();
        let strategy = Strategy::TcpPipeline {
            prepare: TcpPreparation::HttpHostCase(HttpHostCase::new(None, false, true).unwrap()),
            write: TcpWritePlan::Hostname(write),
        };
        let mut probe = StreamProbe::from_prefix([original.as_slice(), body].concat())
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: probe.http_head_fields,
                tls: None,
                protocol: None,
            }),
            true,
        );
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [3, 4, start as u32, (start + 3) as u32, trimmed.len() as u32]
        );
        assert_eq!(probe.prefix, [trimmed.as_slice(), body].concat());
    }

    #[tokio::test]
    async fn http_pipeline_resolves_hostname_boundaries_after_host_formatting() {
        use crate::sniff::StreamProbe;
        use blazecore_domain::anti_dpi::{
            HostnameSplitPoint::{End, HttpHostHeaderStart, HttpRequestTargetEnd, Start},
            HttpHostOptions, HttpHostPadding,
        };

        let tail = b"bodyGET /next HTTP/1.1\r\nHost: untouched.test\r\n\r\n";
        let original =
            b"POST /abc HTTP/1.1\r\nHost: \texample.test:80 \t\r\nContent-Length: 4\r\n\r\n";
        let expected = b"POST /abc HTTP/1.1\r\nX-Padding: 00000\r\nhOsT:example.test.:80\t\r\nContent-Length: 4\r\n\r\n";
        let settings = HttpHostCase::with_host_options(
            Some("hOsT"),
            HttpHostOptions {
                trim_host_ows: true,
                host_trailing_dot: true,
                host_trailing_tab: true,
                host_padding: HttpHostPadding::new(5),
                ..HttpHostOptions::default()
            },
        )
        .unwrap();
        let strategy = Strategy::TcpPipeline {
            prepare: TcpPreparation::HttpHostCase(settings),
            write: TcpWritePlan::Hostname(
                HostnameWritePlan::new(
                    &[
                        HttpRequestTargetEnd.into(),
                        HttpHostHeaderStart.into(),
                        Start.into(),
                        End.into(),
                    ],
                    &[],
                )
                .unwrap(),
            ),
        };
        let mut probe = StreamProbe::from_prefix([original.as_slice(), tail].concat())
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: probe.http_head_fields,
                tls: None,
                protocol: None,
            }),
            true,
        );
        let host_start = b"POST /abc HTTP/1.1\r\nX-Padding: 00000\r\n".len() as u32;
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [
                9,
                host_start,
                host_start + 5,
                host_start + b"hOsT:example.test.".len() as u32
            ]
        );
        assert_eq!(probe.prefix, [expected.as_slice(), tail].concat());
    }

    #[test]
    fn tcp_hostname_split_maps_signed_sni_markers_across_record_headers() {
        use crate::sniff::TLS_RECORD_HEADER;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, SniExtensionDataStart, Start};

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let seam = sni.hostname.start + 1;
        let wire = records(&original, seam);
        let backward = -i32::try_from(sni.hostname.end - seam).unwrap();
        let list_on_wire = u32::try_from(sni.hostname.start - 3 + TLS_RECORD_HEADER).unwrap();
        let plan = HostnameWritePlan::new(
            &[
                HostnameMarker::new(End, backward),
                HostnameMarker::new(Start, 2),
                HostnameMarker::new(SniExtensionDataStart, 2),
            ],
            &[],
        )
        .unwrap();
        let points = TlsSplitPoints {
            hello_end: sni.hello_end,
            sni: Some(sni),
            fields: TlsHelloFields::default(),
            extensions: None,
            labels: TlsDnsLabelPositions::default(),
        };
        let boundaries = resolve_hostname_write(plan, &wire, None, Some(&points), None, 0).unwrap();
        let seam_on_wire = u32::try_from(seam + TLS_RECORD_HEADER).unwrap();
        let after_next_header = u32::try_from(seam + 2 * TLS_RECORD_HEADER + 1).unwrap();
        assert_eq!(
            boundaries.offsets(),
            [list_on_wire, seam_on_wire, after_next_header]
        );
        assert_eq!(wire[seam_on_wire as usize], 0x16);
    }

    #[test]
    fn tcp_hostname_split_stops_at_client_hello_even_with_trailing_record_payload() {
        use crate::sniff::TLS_RECORD_HEADER;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::End;

        let mut wire = records(&hello(&rustls::version::TLS13, true), 16_384);
        let sni = client_hello_sni(&wire).unwrap();
        let hello_end = u32::try_from(wire.len()).unwrap();
        wire.extend_from_slice(&[11, 0, 0, 0]);
        let record_payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
        wire[3..5].copy_from_slice(&record_payload_len.to_be_bytes());

        let delta = i32::try_from(sni.hello_end - sni.hostname.end).unwrap();
        let plan = HostnameWritePlan::new(
            &[
                HostnameMarker::new(End, delta),
                HostnameMarker::new(End, delta + 1),
            ],
            &[],
        )
        .unwrap();
        let points = TlsSplitPoints {
            hello_end: sni.hello_end,
            sni: Some(sni),
            fields: TlsHelloFields::default(),
            extensions: None,
            labels: TlsDnsLabelPositions::default(),
        };
        let boundaries = resolve_hostname_write(plan, &wire, None, Some(&points), None, 0).unwrap();
        assert_eq!(boundaries.offsets(), [hello_end]);
    }

    #[test]
    fn tcp_hostname_split_keeps_numeric_fallback_without_a_validated_hostname() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint::Start;

        let offset = NonZeroU16::new(4).unwrap();
        let plan = HostnameWritePlan::new(&[Start.into()], &[offset]).unwrap();
        assert_eq!(
            resolve_hostname_write(plan, b"", None, None, None, 0)
                .unwrap()
                .offsets(),
            [4]
        );
    }

    pub(super) fn prepare_hostname_pipeline(
        wire: &mut Vec<u8>,
        tls: TlsRecordPlan,
        write: HostnameWritePlan,
    ) -> PreparedSplits {
        prepare_tcp_splits(
            Strategy::TcpPipeline {
                prepare: TcpPreparation::TlsRecordSplit(tls),
                write: TcpWritePlan::Hostname(write),
            },
            Some(TcpPrefix {
                bytes: wire,
                http_head_fields: None,
                tls: Some(ValidatedTls::WithSni),
                protocol: None,
            }),
            true,
        )
    }

    pub(super) fn client_hello_records(original: &[u8], cuts: &[usize]) -> Vec<u8> {
        let payload = &original[TLS_RECORD_HEADER..];
        let mut wire = Vec::new();
        let mut start = 0;
        for end in cuts.iter().copied().chain([payload.len()]) {
            let len = u16::try_from(end - start).unwrap();
            wire.extend_from_slice(&original[..3]);
            wire.extend_from_slice(&len.to_be_bytes());
            wire.extend_from_slice(&payload[start..end]);
            start = end;
        }
        wire
    }

    fn prepare_record_version(
        prefix: &mut Vec<u8>,
        tls: Option<ValidatedTls>,
        version: TlsRecordVersion,
    ) -> PreparationStatus {
        prepare_tcp_splits(
            Strategy::Stream(StreamStrategy::TlsClientHelloRecordVersion(version)),
            Some(TcpPrefix {
                bytes: prefix,
                http_head_fields: None,
                tls,
                protocol: None,
            }),
            true,
        )
        .preparation
    }

    #[tokio::test]
    async fn tls_client_hello_record_version_changes_only_first_fragment_without_sni() {
        use crate::sniff::StreamProbe;
        use crate::sniff::tests::{hello, records};

        let original = hello(&rustls::version::TLS13, false);
        for fragment in [1, 2, 3, 16_384] {
            let mut probe = StreamProbe::from_prefix(records(&original, fragment))
                .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
                .await
                .unwrap();
            let tls = probe.validated_tls();
            assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));

            for (version, minor) in [(TlsRecordVersion::Tls12, 3), (TlsRecordVersion::Tls10, 1)] {
                let mut expected = probe.prefix.clone();
                expected[2] = minor;
                let result = prepare_record_version(&mut probe.prefix, tls, version);
                assert!(matches!(result, PreparationStatus::Prepared));
                assert_eq!(probe.prefix, expected);

                let result = prepare_record_version(&mut probe.prefix, tls, version);
                assert!(matches!(result, PreparationStatus::NotApplicable));
                assert_eq!(probe.prefix, expected);
            }
        }
    }

    #[test]
    fn tls_client_hello_record_version_preserves_unvalidated_and_coalesced_records() {
        use crate::sniff::tests::{hello, records};

        let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
        let version = TlsRecordVersion::Tls12;
        let original = wire.clone();
        let result = prepare_record_version(&mut wire, None, version);
        assert!(matches!(result, PreparationStatus::NotApplicable));
        assert_eq!(wire, original);

        wire.extend_from_slice(&[11, 0, 0, 0]);
        let payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
        wire[3..5].copy_from_slice(&payload_len.to_be_bytes());
        let coalesced = wire.clone();
        let result = prepare_record_version(&mut wire, Some(ValidatedTls::WithoutSni), version);
        assert!(matches!(result, PreparationStatus::NotApplicable));
        assert_eq!(wire, coalesced);
    }

    #[test]
    fn tls_record_split_preserves_version_in_coalesced_initial_record() {
        use crate::sniff::tests::{hello, records};

        let mut wire = records(&hello(&rustls::version::TLS13, false), 16_384);
        wire.extend_from_slice(&[11, 0, 0, 0]);
        let payload_len = u16::try_from(wire.len() - TLS_RECORD_HEADER).unwrap();
        wire[3..5].copy_from_slice(&payload_len.to_be_bytes());
        let original = wire.clone();
        let records = TlsRecordPlan::new(None, &[])
            .unwrap()
            .with_record_version(Some(TlsRecordVersion::Tls12));
        let prepared = prepare_tcp_splits(
            Strategy::Stream(StreamStrategy::TlsRecordSplit(records)),
            Some(TcpPrefix {
                bytes: &mut wire,
                http_head_fields: None,
                tls: Some(ValidatedTls::WithoutSni),
                protocol: None,
            }),
            true,
        );
        assert_eq!(wire, original);
        assert_eq!(
            first_record_cuts(&wire, &prepared.tls_records.unwrap()),
            [4]
        );
    }

    #[tokio::test]
    async fn client_hello_markers_project_record_and_tcp_boundaries_without_sni() {
        use crate::sniff::StreamProbe;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            TlsCipherSuitesStart, TlsClientHelloEnd, TlsClientHelloStart, TlsExtensionStart,
            TlsExtensionsStart,
        };

        let hello = hello(&rustls::version::TLS13, false);
        let end = client_hello_end(&hello).unwrap();
        let contiguous = records(&hello, 16_384);
        let handshake = &contiguous[TLS_RECORD_HEADER..];
        let session_id = 4 + 2 + 32;
        let suites_start = session_id + 1 + usize::from(handshake[session_id]) + 2;
        let suites_len = u16::from_be_bytes(
            handshake[suites_start - 2..suites_start]
                .try_into()
                .unwrap(),
        );
        let compression = suites_start + usize::from(suites_len);
        let extensions_start = compression + 1 + usize::from(handshake[compression]) + 2;
        let mut supported_versions = extensions_start;
        while handshake[supported_versions..supported_versions + 2] != [0, 43] {
            let size = u16::from_be_bytes(
                handshake[supported_versions + 2..supported_versions + 4]
                    .try_into()
                    .unwrap(),
            );
            supported_versions += 4 + usize::from(size);
        }
        let probe = StreamProbe::from_prefix(records(&hello, 3))
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let tls = probe.validated_tls();
        assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
        let mut wire = probe.prefix;
        let mut expected_cuts = (3..end)
            .step_by(3)
            .chain([1, supported_versions + 1, end - 1])
            .collect::<Vec<_>>();
        expected_cuts.sort_unstable();
        expected_cuts.dedup();
        let expected = client_hello_records(&hello, &expected_cuts);
        let records = TlsRecordPlan::new(
            None,
            &[
                TlsClientHelloStart.into(),
                TlsClientHelloEnd.into(),
                HostnameMarker::new(TlsClientHelloStart, 1),
                HostnameMarker::new(TlsClientHelloEnd, -1),
                HostnameMarker::new(TlsExtensionStart(43), 1),
            ],
        )
        .unwrap();
        let write = HostnameWritePlan::new(
            &[
                TlsClientHelloStart.into(),
                TlsClientHelloEnd.into(),
                HostnameMarker::new(TlsClientHelloStart, 1),
                HostnameMarker::new(TlsClientHelloStart, -1),
                HostnameMarker::new(TlsClientHelloEnd, 1),
                HostnameMarker::new(TlsCipherSuitesStart, 1),
                HostnameMarker::new(TlsExtensionsStart, -1),
                HostnameMarker::new(TlsExtensionStart(43), 2),
            ],
            &[],
        )
        .unwrap();
        let strategy = Strategy::TcpPipeline {
            prepare: TcpPreparation::TlsRecordSplit(records),
            write: TcpWritePlan::Hostname(write),
        };
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut wire,
                http_head_fields: None,
                tls,
                protocol: None,
            }),
            true,
        );
        assert!(prepared.tls_records.is_none());
        assert_eq!(wire, expected);
        let field_offset = |position| {
            let preceding_cuts = expected_cuts.partition_point(|&cut| cut < position);
            u32::try_from(position + (1 + preceding_cuts) * TLS_RECORD_HEADER).unwrap()
        };
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [
                5,
                6,
                field_offset(suites_start + 1),
                field_offset(extensions_start - 1),
                field_offset(supported_versions + 2),
                expected.len() as u32,
            ]
        );
    }

    #[test]
    fn tls_dns_label_write_position_includes_prepared_record_headers() {
        use crate::sniff::tests::hello;
        use blazecore_domain::anti_dpi::{DnsLabelBoundary, DnsLabelIndex, HostnameSplitPoint};

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let start = sni.hostname.start;
        assert_eq!(
            &original[TLS_RECORD_HEADER + start..TLS_RECORD_HEADER + sni.hostname.end],
            b"sniff.example"
        );
        let original_cuts = [start + 1, start + 7];
        let mut wire = client_hello_records(&original, &original_cuts);
        let marker = |boundary, index| {
            HostnameSplitPoint::DnsLabel(boundary, DnsLabelIndex::new(index).unwrap()).into()
        };
        let records = TlsRecordPlan::new(None, &[marker(DnsLabelBoundary::Middle, 2)]).unwrap();
        let write = HostnameWritePlan::new(&[marker(DnsLabelBoundary::End, 1)], &[]).unwrap();
        let prepared = prepare_tcp_splits(
            Strategy::TcpPipeline {
                prepare: TcpPreparation::TlsRecordSplit(records),
                write: TcpWritePlan::Hostname(write),
            },
            Some(TcpPrefix {
                bytes: &mut wire,
                http_head_fields: None,
                tls: Some(ValidatedTls::WithSni),
                protocol: None,
            }),
            true,
        );
        assert_eq!(
            wire,
            client_hello_records(&original, &[start + 1, start + 2, start + 7])
        );
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [(sni.hostname.end + 4 * TLS_RECORD_HEADER) as u32]
        );
    }

    #[test]
    fn tls_pipeline_applies_signed_and_numeric_cuts_to_tiny_first_record_in_buffer() {
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::Start;

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let mut prefix = records(&original, 3);
        let first = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 1).unwrap());
        let second = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 2).unwrap());
        let third = HostnameMarker::new(Start, -i32::try_from(sni.hostname.start - 3).unwrap());
        let numeric = TlsRecordBoundaries::new(&[NonZeroU16::new(2).unwrap()]);
        let tls = TlsRecordPlan::new(numeric, &[first])
            .unwrap()
            .with_record_version(Some(TlsRecordVersion::Tls12));
        let write = HostnameWritePlan::new(&[first, second, third], &[]).unwrap();
        let original_len = prefix.len();

        let prepared = prepare_hostname_pipeline(&mut prefix, tls, write);
        assert_eq!(prepared.tls_records, numeric);
        assert!(first_record_cuts(&prefix, &numeric.unwrap()).is_empty());
        assert_eq!(prefix.len(), original_len + 2 * TLS_RECORD_HEADER);
        let (records, _) = prefix[..18].as_chunks::<6>();
        for (index, record) in records.iter().enumerate() {
            assert_eq!(record[..5], [0x16, 3, 3, 0, 1]);
            assert_eq!(record[5], original[TLS_RECORD_HEADER + index]);
        }
        assert_eq!(prefix[18..23], [0x16, 3, 1, 0, 3]);
        assert_eq!(prepared.write.unwrap().offsets(), [6, 12, 18]);
    }

    #[tokio::test]
    async fn tls_record_chunks_skip_original_seams_and_project_tcp_writes() {
        use crate::sniff::StreamProbe;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            TlsClientHelloEnd, TlsClientHelloStart,
        };

        let hello = records(&hello(&rustls::version::TLS13, false), 16_384);
        let end = client_hello_end(&hello).unwrap();
        let mut probe = StreamProbe::from_prefix(records(&hello, 12))
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let tls = probe.validated_tls();
        assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
        let plan = TlsRecordPlan::for_client_hello_chunks(NonZeroU16::new(4).unwrap())
            .unwrap()
            .with_record_version(Some(TlsRecordVersion::Tls12));
        let write = HostnameWritePlan::new(
            &[
                HostnameMarker::new(TlsClientHelloStart, 8),
                HostnameMarker::new(TlsClientHelloStart, 17),
                TlsClientHelloEnd.into(),
            ],
            &[],
        )
        .unwrap();
        let strategy = Strategy::TcpPipeline {
            prepare: TcpPreparation::TlsRecordSplit(plan),
            write: TcpWritePlan::Hostname(write),
        };
        assert!(
            prepare_tcp_splits(strategy, None, true)
                .tls_records
                .is_none()
        );
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: None,
                tls,
                protocol: None,
            }),
            true,
        );
        assert_eq!(prepared.tls_records.unwrap().offsets(), [4, 8]);
        let mut buffered_cuts = (12..end)
            .step_by(12)
            .chain([16, 20, 28, 32, 40, 44])
            .collect::<Vec<_>>();
        buffered_cuts.sort_unstable();
        let mut expected = client_hello_records(&hello, &buffered_cuts);
        expected[2] = 3;
        assert_eq!(probe.prefix, expected);
        assert_eq!(
            prepared.write.unwrap().offsets(),
            [18, 42, (expected.len() + 2 * TLS_RECORD_HEADER) as u32]
        );
    }

    #[tokio::test]
    async fn tls_client_hello_coalesce_projects_write_markers_after_removing_headers() {
        use crate::sniff::StreamProbe;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            TlsClientHelloEnd, TlsClientHelloStart,
        };

        let whole = records(&hello(&rustls::version::TLS13, false), 16_384);
        let mut fragmented = records(&whole, 13);
        let write = HostnameWritePlan::new(
            &[
                HostnameMarker::new(TlsClientHelloStart, 31),
                TlsClientHelloEnd.into(),
            ],
            &[],
        )
        .unwrap();
        let strategy = Strategy::TcpPipeline {
            prepare: TcpPreparation::TlsClientHelloCoalesce,
            write: TcpWritePlan::Hostname(write),
        };
        let original = fragmented.clone();
        let skipped = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut fragmented,
                http_head_fields: None,
                tls: None,
                protocol: None,
            }),
            true,
        );
        assert!(skipped.write.is_none());
        assert_eq!(fragmented, original);
        let mut probe = StreamProbe::from_prefix(fragmented)
            .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
            .await
            .unwrap();
        let tls = probe.validated_tls();
        assert!(matches!(tls, Some(ValidatedTls::WithoutSni)));
        let prepared = prepare_tcp_splits(
            strategy,
            Some(TcpPrefix {
                bytes: &mut probe.prefix,
                http_head_fields: None,
                tls,
                protocol: None,
            }),
            true,
        );
        assert!(matches!(prepared.preparation, PreparationStatus::Prepared));
        assert!(prepared.tls_records.is_none());
        assert_eq!(probe.prefix, whole);
        assert_eq!(prepared.write.unwrap().offsets(), [36, whole.len() as u32]);
    }

    #[test]
    fn tcp_pipeline_projects_only_hostname_markers_past_actual_first_record_cuts() {
        use crate::sniff::TLS_RECORD_HEADER;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, Start};

        let mut wire = records(&hello(&rustls::version::TLS13, true), 16_384);
        let sni = client_hello_sni(&wire).unwrap();
        let seam = sni.hostname.start + 1;
        let cuts = [4, seam, sni.hello_end]
            .map(|point| NonZeroU16::new(u16::try_from(point).unwrap()).unwrap());
        let tls = TlsRecordPlan::new(TlsRecordBoundaries::new(&cuts), &[]).unwrap();
        let stop = i32::try_from(sni.hello_end - sni.hostname.end).unwrap();
        let write = HostnameWritePlan::new(
            &[
                HostnameMarker::new(Start, 1),
                HostnameMarker::new(Start, 2),
                HostnameMarker::new(End, stop),
            ],
            &[NonZeroU16::new(7).unwrap()],
        )
        .unwrap();
        let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
        let expected = [
            7,
            seam + 2 * TLS_RECORD_HEADER,
            seam + 1 + 3 * TLS_RECORD_HEADER,
            sni.hello_end + 3 * TLS_RECORD_HEADER,
        ]
        .map(|wire| u32::try_from(wire).unwrap());
        assert_eq!(prepared.write.unwrap().offsets(), expected);
    }

    #[test]
    fn tcp_pipeline_resolves_against_rewritten_later_records_without_inapplicable_first_cut() {
        use crate::sniff::TLS_RECORD_HEADER;
        use crate::sniff::tests::{hello, records};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{End, Start};

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let first_len = sni.hostname.start - 1;
        let mut wire = records(&original, first_len);
        let original_len = wire.len();
        let cut = NonZeroU16::new(u16::try_from(first_len).unwrap()).unwrap();
        let tls = TlsRecordPlan::new(TlsRecordBoundaries::new(&[cut]), &[Start.into()]).unwrap();
        let write = HostnameWritePlan::new(&[Start.into(), End.into()], &[]).unwrap();

        let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
        let expected = [
            sni.hostname.start + 2 * TLS_RECORD_HEADER,
            sni.hostname.end + 3 * TLS_RECORD_HEADER,
        ]
        .map(|wire| u32::try_from(wire).unwrap());
        assert_eq!(wire.len(), original_len + TLS_RECORD_HEADER);
        assert_eq!(wire[expected[0] as usize], 0x16);
        assert_eq!(prepared.write.unwrap().offsets(), expected);
    }

    #[test]
    fn tcp_pipeline_projects_hostname_marker_beyond_u16_in_a_prepared_client_hello() {
        use crate::sniff::TLS_RECORD_HEADER;
        use crate::sniff::tests::{extend_hello, hello};
        use blazecore_domain::anti_dpi::HostnameSplitPoint::End;

        let original = hello(&rustls::version::TLS13, true);
        let sni = client_hello_sni(&original).unwrap();
        let wire_end = usize::from(u16::MAX) + 1;
        let hello_end = wire_end - 4 * TLS_RECORD_HEADER;
        let mut extension = vec![0; hello_end - sni.hello_end];
        let extension_len = u16::try_from(extension.len() - 4).unwrap();
        extension[..2].copy_from_slice(&0xffafu16.to_be_bytes());
        extension[2..4].copy_from_slice(&extension_len.to_be_bytes());
        let mut wire = extend_hello(original, &extension);
        assert_eq!(wire.len(), wire_end);

        let tls = TlsRecordPlan::new(Some(TlsRecordBoundaries::default()), &[]).unwrap();
        let delta = i32::try_from(hello_end - sni.hostname.end).unwrap();
        let write = HostnameWritePlan::new(&[HostnameMarker::new(End, delta)], &[]).unwrap();
        let prepared = prepare_hostname_pipeline(&mut wire, tls, write);
        let projected = u32::try_from(wire_end + TLS_RECORD_HEADER).unwrap();
        assert_eq!(prepared.write.unwrap().offsets(), [projected]);
    }

    #[tokio::test]
    async fn http_host_case_applies_each_setting_independently() {
        use crate::sniff::StreamProbe;

        let original = b"GET / HTTP/1.1\r\nHost: \texample.test:8080 \t \r\n\r\n";
        for (name, mix, trim, expected) in [
            (
                Some("HOST"),
                false,
                false,
                &b"GET / HTTP/1.1\r\nHOST: \texample.test:8080 \t \r\n\r\n"[..],
            ),
            (
                None,
                true,
                false,
                &b"GET / HTTP/1.1\r\nHost: \tExAmPlE.TeSt:8080 \t \r\n\r\n"[..],
            ),
            (
                None,
                false,
                true,
                &b"GET / HTTP/1.1\r\nHost:example.test:8080\r\n\r\n"[..],
            ),
        ] {
            let mut result = StreamProbe::from_prefix(original.to_vec())
                .finish(&mut tokio::io::empty(), std::time::Duration::ZERO)
                .await
                .unwrap();
            let settings = HttpHostCase::new(name, mix, trim).unwrap();
            let fields = result.http_head_fields.as_mut().unwrap();
            assert!(rewrite_http_host(&mut result.prefix, fields, settings));
            assert_eq!(result.prefix, expected);
            assert!(!rewrite_http_host(&mut result.prefix, fields, settings));
        }
    }
}
