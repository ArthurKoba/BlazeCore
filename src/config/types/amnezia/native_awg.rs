//! AmneziaWG 3.1 settings that the pinned Linux ABI can represent.

use std::io;

use zeroize::Zeroize;

use super::{AmneziaConfig, ProfileRange};

/// Expected immutable state of the operator-owned link.
#[derive(Clone, PartialEq, Eq)]
pub(crate) struct NativeAwgProfile {
    pub(crate) junk: [u16; 3],
    pub(crate) padding: [u16; 4],
    pub(crate) headers: [u64; 4],
    pub(crate) ranges: [u32; 6],
    pub(crate) keepalive: u32,
    pub(crate) random_trailers: bool,
    pub(crate) disable_cookies: bool,
}

impl AmneziaConfig {
    pub(crate) fn native_header_protection(&self) -> Option<&[u8; 32]> {
        self.0
            .header_protection_key
            .as_ref()
            .map(|key| &key.0)
            .filter(|key| **key != [0; 32])
    }

    pub(crate) fn native_awg_profile(
        &self,
        mtu: u16,
        keepalive: u16,
    ) -> io::Result<NativeAwgProfile> {
        let fields = &self.0;
        if [&fields.i1, &fields.i2, &fields.i3, &fields.i4, &fields.i5]
            .into_iter()
            .any(Option::is_some)
        {
            return Err(unsupported(
                "native AmneziaWG cannot attest configured init packets",
            ));
        }
        let mut provider = self.provider_config(mtu)?;
        provider.header_protection_key.zeroize();
        let padding = [fields.s1, fields.s2, fields.s3, fields.s4];
        if fields.random_trailers && padding.iter().any(|offset| *offset != padding[0]) {
            return Err(unsupported(
                "native AmneziaWG random trailers require equal padding offsets",
            ));
        }
        let reject_after = packed_range(&fields.reject_after_time)?;
        if reject_after != 0 && reject_after != (180 << 16 | 180) {
            return Err(unsupported(
                "native AmneziaWG requires the standard reject-after time",
            ));
        }
        let [h1, h2, h3, h4] = [&fields.h1, &fields.h2, &fields.h3, &fields.h4];
        let profile_keepalive = packed_range(&fields.persistent_keepalive_interval)?;
        Ok(NativeAwgProfile {
            junk: [
                fields.jc,
                fields.jmin,
                junk_max(fields.jc, fields.jmin, fields.jmax)?,
            ],
            padding,
            headers: [header(h1)?, header(h2)?, header(h3)?, header(h4)?],
            ranges: [
                packed_range(&fields.content_padding_addition)?,
                packed_range(&fields.rekey_after_time)?,
                packed_range(&fields.rekey_timeout)?,
                reject_after,
                packed_range(&fields.keepalive_timeout)?,
                packed_range(&fields.max_handshake_attempts)?,
            ],
            keepalive: if profile_keepalive == 0 {
                u32::from(keepalive) << 16 | u32::from(keepalive)
            } else {
                profile_keepalive
            },
            random_trailers: fields.random_trailers,
            disable_cookies: fields.disable_cookies,
        })
    }
}

fn junk_max(count: u16, min: u16, max: u16) -> io::Result<u16> {
    // The Rust provider draws from [min, max), the Linux module from [min, max].
    let inclusive = if count != 0 && min < max {
        max - 1
    } else {
        max
    };
    if count != 0 && inclusive == 0 {
        return Err(unsupported(
            "native AmneziaWG cannot send zero-length junk packets",
        ));
    }
    Ok(inclusive)
}

fn header(range: &ProfileRange) -> io::Result<u64> {
    let (lo, hi) = range.bounds()?;
    Ok(u64::from(hi) << 32 | u64::from(lo))
}

fn packed_range(range: &ProfileRange) -> io::Result<u32> {
    let (lo, hi) = range.bounds()?;
    let hi =
        u16::try_from(hi).map_err(|_| unsupported("AmneziaWG range exceeds the native ABI"))?;
    Ok(u32::from(hi) << 16 | lo)
}

fn unsupported(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, message)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn profile_uses_native_inclusive_bounds() {
        let profile: AmneziaConfig = serde_yaml::from_str(
            "version: '3.1'\njc: 2\njmin: 9\njmax: 15\nh1: '100-102'\npersistent_keepalive_interval: '15-19'\n",
        )
        .unwrap();
        let native = profile.native_awg_profile(1380, 25).unwrap();
        assert_eq!(native.junk, [2, 9, 14]);
        assert_eq!(native.headers[0], 102 << 32 | 100);
        assert_eq!(native.keepalive, 19 << 16 | 15);
    }

    #[test]
    fn unobservable_init_packets_and_incompatible_timers_are_rejected() {
        for settings in [
            "version: '3.1'\nreject_after_time: '178-180'",
            "version: '3.1'\ni1: '<b 0x01>'",
        ] {
            let profile: AmneziaConfig = serde_yaml::from_str(settings).unwrap();
            assert!(profile.native_awg_profile(1380, 0).is_err());
        }
    }
}
