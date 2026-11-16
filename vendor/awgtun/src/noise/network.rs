// SPDX-License-Identifier: BSD-3-Clause

use std::net::IpAddr;

use crate::amnezia::{random_trailer_len, FastRandom, RandomSource, AWG31_DEFAULT_UDP_WINDOW};

use super::{
    errors::WireGuardError, rate_limiter::RateLimiter, Packet, PacketClassifier, TunnResult,
    COOKIE_REPLY_SZ, TRANSPORT_HEADER_SZ,
};

impl PacketClassifier<'_> {
    /// Classify and unprotect a datagram before the receiver knows its peer.
    /// The rate limiter checks handshake MACs and may return a padded cookie
    /// reply in `cookie_dst`. The caller must still authenticate the packet
    /// with the selected tunnel.
    pub fn verify_datagram<'a, 'b>(
        &self,
        rate_limiter: &RateLimiter,
        source: IpAddr,
        datagram: &'a mut [u8],
        cookie_dst: &'b mut [u8],
        disable_cookies: bool,
    ) -> Result<Packet<'a>, TunnResult<'b>> {
        let classified = self
            .classify(datagram)
            .ok_or(TunnResult::Err(WireGuardError::InvalidPacket))?;
        let (prefix, message) = datagram.split_at_mut(classified.padding);
        match classified.header_mask {
            Some(mask) if classified.protected_len == TRANSPORT_HEADER_SZ => {
                for (byte, mask_byte) in message.iter_mut().zip(mask) {
                    *byte ^= mask_byte;
                }
            }
            _ => {
                if let Some(protection) = self.header_protection {
                    protection.apply(prefix, &mut message[..classified.protected_len]);
                }
            }
        }
        let message = &message[..classified.msg_size.unwrap_or(message.len())];
        let mut cookie = [0; COOKIE_REPLY_SZ];
        match rate_limiter.verify_packet(
            Some(source),
            message,
            &mut cookie,
            self.headers,
            disable_cookies,
        ) {
            Ok(packet) => Ok(packet),
            Err(TunnResult::WriteToNetwork(reply)) => Err(self.wrap_cookie(reply, cookie_dst)),
            Err(TunnResult::Err(error)) => Err(TunnResult::Err(error)),
            _ => unreachable!(),
        }
    }

    fn wrap_cookie<'a>(&self, reply: &[u8], dst: &'a mut [u8]) -> TunnResult<'a> {
        let padding = self.paddings.s3 as usize;
        let message_len = padding + reply.len();
        let trailer = if self.random_trailers {
            random_trailer_len(message_len, AWG31_DEFAULT_UDP_WINDOW, &mut FastRandom)
                .min(dst.len().saturating_sub(message_len))
        } else {
            0
        };
        let Some(dst) = dst.get_mut(..message_len + trailer) else {
            return TunnResult::Err(WireGuardError::DestinationBufferTooSmall);
        };
        let (record, trailer) = dst.split_at_mut(message_len);
        let (prefix, message) = record.split_at_mut(padding);
        FastRandom.fill_bytes(prefix);
        message.copy_from_slice(reply);
        if let Some(protection) = self.header_protection {
            protection.apply(prefix, message);
        }
        FastRandom.fill_bytes(trailer);
        TunnResult::WriteToNetwork(dst)
    }
}
