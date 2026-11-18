//! Chrome client packet layout from apernet/quic-go at 184d081eef3e.
//! Copyright (c) 2016 the quic-go authors & Google, Inc. (MIT).

use std::collections::VecDeque;

use rand::{RngExt, seq::SliceRandom};

use super::SentFrames;
use crate::{FrameStats, VarInt, coding::BufMutExt, frame, packet::PacketNumber};

#[derive(Default)]
pub(super) struct ClientProfile {
    pub(super) last_padding: usize,
    pub(super) handshake_crypto_sent_end: u64,
}

pub(super) fn packet_number(
    number: u64,
    largest_acked: Option<u64>,
    window: u64,
    mtu: u16,
    padding: usize,
) -> PacketNumber {
    let unit = if padding >= 40 {
        padding as u64
    } else {
        mtu.into()
    };
    let unacked = largest_acked.map_or(number + 1, |acked| number - acked);
    match unacked.max(window / unit) {
        0..64 => PacketNumber::U8(number as u8),
        64..16384 => PacketNumber::U16(number as u16),
        _ => PacketNumber::U32(number as u32),
    }
}

pub(super) fn write_crypto(
    out: &mut Vec<u8>,
    max_size: usize,
    pending: &mut VecDeque<frame::Crypto>,
    sent: &mut SentFrames,
    stats: &mut FrameStats,
    rng: &mut impl RngExt,
) {
    let available = max_size.saturating_sub(out.len());
    let frames = take_crypto(pending, available, rng);
    if frames.is_empty() {
        return;
    }

    let encoded: usize = frames
        .iter()
        .map(|frame| frame_len(frame) + frame.data.len())
        .sum();
    let padding = available - encoded;
    sent.chrome_initial_padding = Some(padding);
    for frame in &frames {
        // Loss and ACKs apply to the packet as a whole, so track the original ranges.
        sent.retransmits
            .get_or_create()
            .crypto
            .push_back(frame.clone());
    }
    encode_payload(out, frames, padding, stats, rng);
}

fn take_crypto(
    pending: &mut VecDeque<frame::Crypto>,
    mut room: usize,
    rng: &mut impl RngExt,
) -> Vec<frame::Crypto> {
    if let Some(frame) = pending.front_mut() {
        if frame.offset == 0 {
            if let Some(frames) = take_first_packet(frame, room, rng) {
                return frames;
            }
        }
    }

    let mut frames = Vec::new();
    while let Some(frame) = pending.front_mut() {
        let max_data = frame.data.len().min(room);
        let header = header_len(frame.offset, max_data);
        let len = max_data.min(room.saturating_sub(header));
        if len == 0 {
            break;
        }
        let part = take_prefix(frame, len);
        room -= frame_len(&part) + len;
        frames.push(part);
        if frame.data.is_empty() {
            pending.pop_front();
        }
    }
    frames
}

fn take_first_packet(
    frame: &mut frame::Crypto,
    room: usize,
    rng: &mut impl RngExt,
) -> Option<Vec<frame::Crypto>> {
    let len = frame.data.len();
    let header = header_len(len.saturating_sub(1) as u64, len);
    let first_capacity = room.checked_sub(2 * header)?;
    if len <= first_capacity {
        return None;
    }

    // Balance the ClientHello across Initials. Send the two ends first and
    // leave the middle queued at its original stream offset.
    let next_capacity = room - header;
    let total = len + header;
    let packets = total.div_ceil(next_capacity);
    let first_data_len = total.div_ceil(packets).checked_sub(header)?;
    let head_len = rng.random_range(55..87);
    if first_data_len <= head_len {
        return None;
    }
    let tail_offset = len - (first_data_len - head_len);
    let tail = frame::Crypto {
        offset: tail_offset as u64,
        data: frame.data.split_off(tail_offset),
    };
    Some(vec![take_prefix(frame, head_len), tail])
}

fn take_prefix(frame: &mut frame::Crypto, len: usize) -> frame::Crypto {
    let part = frame::Crypto {
        offset: frame.offset,
        data: frame.data.split_to(len),
    };
    frame.offset += len as u64;
    part
}

fn frame_len(frame: &frame::Crypto) -> usize {
    header_len(frame.offset, frame.data.len())
}

fn header_len(offset: u64, len: usize) -> usize {
    1 + VarInt::from_u64(offset).unwrap().size() + VarInt::try_from(len).unwrap().size()
}

enum Item {
    Crypto(frame::Crypto),
    Ping,
    Padding(usize),
}

fn encode_payload(
    out: &mut Vec<u8>,
    mut frames: Vec<frame::Crypto>,
    mut padding: usize,
    stats: &mut FrameStats,
    rng: &mut impl RngExt,
) {
    split_frames(&mut frames, &mut padding, rng);
    let mut items: Vec<_> = frames.into_iter().map(Item::Crypto).collect();
    let pings = padding.min(rng.random_range(2..=10));
    padding -= pings;
    items.extend((0..pings).map(|_| Item::Ping));
    spread_padding(&mut items, padding, rng);
    items.shuffle(rng);

    for item in items {
        match item {
            Item::Crypto(frame) => {
                frame.encode(out);
                stats.crypto += 1;
            }
            Item::Ping => {
                out.write(frame::FrameType::PING);
                stats.ping += 1;
            }
            Item::Padding(len) => out.resize(out.len() + len, 0),
        }
    }
}

fn split_frames(frames: &mut Vec<frame::Crypto>, padding: &mut usize, rng: &mut impl RngExt) {
    let lowest = frames.iter().map(|frame| frame.offset).min().unwrap();
    let highest = frames
        .iter()
        .map(|frame| frame.offset + frame.data.len() as u64)
        .max()
        .unwrap();
    let max_header = header_len(highest, (highest - lowest) as usize);
    for _ in 0..rng.random_range(2..=10) {
        if *padding < max_header {
            break;
        }
        let index = rng.random_range(0..frames.len());
        let frame = &mut frames[index];
        if frame.data.len() <= 1 {
            continue;
        }
        let cut = rng.random_range(1..frame.data.len());
        let original_header = frame_len(frame);
        let head = take_prefix(frame, cut);
        *padding = *padding + original_header - frame_len(&head) - frame_len(frame);
        let tail = std::mem::replace(frame, head);
        frames.push(tail);
    }
}

fn spread_padding(items: &mut Vec<Item>, mut padding: usize, rng: &mut impl RngExt) {
    for _ in 0..items.len() {
        if padding == 0 {
            return;
        }
        let run = rng.random_range(0..=padding);
        if run != 0 {
            items.push(Item::Padding(run));
            padding -= run;
        }
    }
    if padding != 0 {
        items.push(Item::Padding(padding));
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use rand::{SeedableRng, rngs::StdRng};

    use super::*;

    #[test]
    fn chrome_initial_reassembles_shuffled_crypto_ranges() {
        for size in [37, 1777, 6789] {
            let data: Bytes = (0..size).map(|index| (index % 251) as u8).collect();
            let mut pending = VecDeque::from([frame::Crypto {
                offset: 0,
                data: data.clone(),
            }]);
            let mut rng = StdRng::seed_from_u64(17);
            let mut ranges = Vec::new();
            let mut packets = 0;
            while !pending.is_empty() {
                let mut out = Vec::new();
                let mut stats = FrameStats::default();
                write_crypto(
                    &mut out,
                    1217,
                    &mut pending,
                    &mut SentFrames::default(),
                    &mut stats,
                    &mut rng,
                );
                assert_eq!(out.len(), 1217);
                let mut packet_ranges = read_crypto(out);
                assert_eq!(packet_ranges.len() as u64, stats.crypto);
                if packets == 0 && size == 1777 {
                    assert!(stats.ping >= 2);
                    assert!(packet_ranges.len() > 2);
                    assert!(packet_ranges.iter().any(|(offset, _)| *offset == 0));
                    assert!(
                        packet_ranges
                            .iter()
                            .any(|(offset, bytes)| offset + bytes.len() as u64 == size as u64)
                    );
                }
                packets += 1;
                ranges.append(&mut packet_ranges);
            }
            ranges.sort_unstable_by_key(|(offset, _)| *offset);
            let mut cursor = 0;
            for (offset, part) in ranges {
                assert_eq!(offset as usize, cursor);
                assert_eq!(part, data.slice(cursor..cursor + part.len()));
                cursor += part.len();
            }
            assert_eq!(cursor, data.len());
        }
    }

    fn read_crypto(out: Vec<u8>) -> Vec<(u64, Bytes)> {
        frame::Iter::new(out.into())
            .unwrap()
            .filter_map(|frame| match frame.unwrap() {
                frame::Frame::Crypto(frame) => Some((frame.offset, frame.data)),
                frame::Frame::Padding | frame::Frame::Ping => None,
                other => panic!("unexpected frame {other:?}"),
            })
            .collect()
    }

    #[test]
    fn chrome_initial_packet_number_uses_padding_and_window() {
        assert_eq!(packet_number(1, None, 40000, 1250, 0).len(), 1);
        assert_eq!(packet_number(2, None, 40000, 1250, 330).len(), 2);
        assert_eq!(packet_number(16384, Some(0), 40000, 1250, 39).len(), 4);
    }
}
