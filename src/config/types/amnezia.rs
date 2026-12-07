//! Optional AmneziaWG 3.1 profile. Plain WireGuard has no profile.

use std::{fmt, io};

use serde::{Deserialize, Serialize};

#[cfg(all(target_os = "linux", feature = "amneziawg"))]
mod native_awg;
#[cfg(all(target_os = "linux", feature = "amneziawg"))]
pub(crate) use native_awg::NativeAwgProfile;

#[derive(Clone, Serialize)]
#[serde(transparent)]
pub struct AmneziaConfig(AmneziaFields);

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
const MAX_JUNK_BATCH_BYTES: usize = 256 * 1024;

impl fmt::Debug for AmneziaConfig {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("AmneziaConfig([redacted])")
    }
}

impl<'de> Deserialize<'de> for AmneziaConfig {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_yaml::Value::deserialize(deserializer)
            .map_err(|_| serde::de::Error::custom("invalid Amnezia profile"))?;
        if !value.is_mapping() {
            return Err(serde::de::Error::custom(
                "Amnezia profile must be a mapping",
            ));
        }
        let fields: AmneziaFields = serde_yaml::from_value(value)
            .map_err(|_| serde::de::Error::custom("invalid Amnezia profile fields"))?;
        let config = Self(fields);
        config
            .validate_shape()
            .map_err(|_| serde::de::Error::custom("invalid Amnezia 3.1 profile"))?;
        Ok(config)
    }
}

pub(in crate::config) fn deserialize_optional<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<AmneziaConfig>, D::Error> {
    AmneziaConfig::deserialize(deserializer).map(Some)
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct AmneziaFields {
    version: String,
    #[serde(default)]
    jc: u16,
    #[serde(default)]
    jmin: u16,
    #[serde(default)]
    jmax: u16,
    #[serde(default)]
    s1: u16,
    #[serde(default)]
    s2: u16,
    #[serde(default)]
    s3: u16,
    #[serde(default)]
    s4: u16,
    #[serde(default = "header_one")]
    h1: ProfileRange,
    #[serde(default = "header_two")]
    h2: ProfileRange,
    #[serde(default = "header_three")]
    h3: ProfileRange,
    #[serde(default = "header_four")]
    h4: ProfileRange,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i1: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i2: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i3: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i4: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    i5: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    header_protection_key: Option<SecretHex32>,
    #[serde(default)]
    content_padding_addition: ProfileRange,
    #[serde(default)]
    rekey_after_time: ProfileRange,
    #[serde(default)]
    rekey_timeout: ProfileRange,
    #[serde(default)]
    reject_after_time: ProfileRange,
    #[serde(default)]
    keepalive_timeout: ProfileRange,
    #[serde(default)]
    max_handshake_attempts: ProfileRange,
    #[serde(default)]
    persistent_keepalive_interval: ProfileRange,
    #[serde(default)]
    random_trailers: bool,
    #[serde(default)]
    disable_cookies: bool,
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(untagged)]
enum ProfileRange {
    Single(u32),
    Inclusive(String),
}

impl Default for ProfileRange {
    fn default() -> Self {
        Self::Single(0)
    }
}

impl ProfileRange {
    fn bounds(&self) -> io::Result<(u32, u32)> {
        let (lo, hi) = match self {
            Self::Single(value) => (*value, *value),
            Self::Inclusive(value) => {
                let (lo, hi) = value.split_once('-').ok_or_else(invalid_range)?;
                (
                    lo.parse().map_err(|_| invalid_range())?,
                    hi.parse().map_err(|_| invalid_range())?,
                )
            }
        };
        if lo > hi {
            return Err(invalid_range());
        }
        Ok((lo, hi))
    }

    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    fn header(&self) -> io::Result<awgtun::amnezia::HeaderRange> {
        let (lo, hi) = self.bounds()?;
        awgtun::amnezia::HeaderRange::new(lo, hi).map_err(|_| invalid_range())
    }

    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    fn timing(&self) -> io::Result<awgtun::amnezia::U32Range> {
        let (lo, hi) = self.bounds()?;
        awgtun::amnezia::U32Range::new(lo, hi).map_err(|_| invalid_range())
    }
}

#[derive(Clone)]
struct SecretHex32([u8; 32]);

impl Serialize for SecretHex32 {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use fmt::Write;
        let mut encoded = String::with_capacity(64);
        for byte in self.0 {
            write!(&mut encoded, "{byte:02x}").expect("writing into a String cannot fail");
        }
        serializer.serialize_str(&encoded)
    }
}

impl<'de> Deserialize<'de> for SecretHex32 {
    fn deserialize<D: serde::Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let value = serde_yaml::Value::deserialize(deserializer)?;
        let decoded = value.as_str().and_then(decode_key);
        decoded.map(Self).ok_or_else(|| {
            serde::de::Error::custom("Amnezia header protection key must contain 64 hex characters")
        })
    }
}

fn decode_key(value: &str) -> Option<[u8; 32]> {
    if value.len() != 64 || !value.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return None;
    }
    let mut decoded = [0; 32];
    for (index, byte) in decoded.iter_mut().enumerate() {
        *byte = u8::from_str_radix(&value[index * 2..index * 2 + 2], 16).ok()?;
    }
    Some(decoded)
}

fn header_one() -> ProfileRange {
    ProfileRange::Single(1)
}

fn header_two() -> ProfileRange {
    ProfileRange::Single(2)
}

fn header_three() -> ProfileRange {
    ProfileRange::Single(3)
}

fn header_four() -> ProfileRange {
    ProfileRange::Single(4)
}

fn invalid_range() -> io::Error {
    invalid("invalid Amnezia inclusive range")
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

impl AmneziaConfig {
    fn validate_shape(&self) -> io::Result<()> {
        if self.0.version != "3.1" {
            return Err(invalid("unsupported Amnezia version"));
        }
        for range in [
            &self.0.h1,
            &self.0.h2,
            &self.0.h3,
            &self.0.h4,
            &self.0.content_padding_addition,
            &self.0.rekey_after_time,
            &self.0.rekey_timeout,
            &self.0.reject_after_time,
            &self.0.keepalive_timeout,
            &self.0.max_handshake_attempts,
            &self.0.persistent_keepalive_interval,
        ] {
            range.bounds()?;
        }
        Ok(())
    }

    pub fn validate(&self, mtu: u16) -> io::Result<()> {
        #[cfg(all(any(unix, windows), feature = "amneziawg"))]
        {
            self.provider_config(mtu).map(|_| ())
        }
        #[cfg(all(any(unix, windows), not(feature = "amneziawg")))]
        {
            let _ = mtu;
            Err(super::wireguard::backend_unavailable(true))
        }
        #[cfg(not(any(unix, windows)))]
        {
            let _ = mtu;
            Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "AmneziaWG requires Unix or Windows",
            ))
        }
    }

    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    pub(crate) fn provider_config(&self, mtu: u16) -> io::Result<awgtun::amnezia::Amnezia3Config> {
        use awgtun::amnezia::{Amnezia3Config, HeaderConfig, JunkConfig, PaddingConfig};
        self.validate_shape()?;
        let mut config = Amnezia3Config::default();
        config.headers = HeaderConfig::new(
            self.0.h1.header()?,
            self.0.h2.header()?,
            self.0.h3.header()?,
            self.0.h4.header()?,
        )
        .map_err(|_| invalid("invalid Amnezia headers"))?;
        config.junk = JunkConfig::new(self.0.jc, self.0.jmin, self.0.jmax)
            .map_err(|_| invalid("invalid Amnezia junk settings"))?;
        config.paddings = PaddingConfig::new(self.0.s1, self.0.s2, self.0.s3, self.0.s4)
            .map_err(|_| invalid("invalid Amnezia padding settings"))?;
        config.init_packets = self.init_packets()?;
        config.header_protection_key = self
            .0
            .header_protection_key
            .as_ref()
            .map(|key| key.0)
            .filter(|key| *key != [0; 32]);
        let content_padding = self.0.content_padding_addition.timing()?;
        config.content_padding_addition = (!content_padding.is_zero()).then_some(content_padding);
        config.timing_ranges = self.timing_ranges()?;
        config.random_trailers = self.0.random_trailers;
        config.disable_cookies = self.0.disable_cookies;
        config.mtu = u32::from(mtu);
        config
            .validate()
            .map_err(|_| invalid("invalid Amnezia profile settings"))?;
        validate_datagram_sizes(&config, mtu)?;
        Ok(config)
    }

    /// Largest fixed-size or explicitly configured UDP payload.
    ///
    /// Provider content padding is bounded by the configured MTU; random trailers
    /// use a dynamic session window and do not define a static carrier requirement.
    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    pub(crate) fn required_datagram_size(&self, mtu: u16) -> io::Result<usize> {
        let config = self.provider_config(mtu)?;
        let junk_size = if config.junk.count == 0 {
            0
        } else if config.junk.min_size == config.junk.max_size {
            usize::from(config.junk.max_size)
        } else {
            // The provider generates sizes in [min, max) when the bounds differ.
            usize::from(config.junk.max_size - 1)
        };
        let [init, response, cookie, transport] = required_protocol_datagram_sizes(&config, mtu);
        Ok([init, response, transport]
            .into_iter()
            .chain((!config.disable_cookies).then_some(cookie))
            .chain(
                config
                    .init_packets
                    .active_chains()
                    .map(|chain| chain.encoded_len_for_init()),
            )
            .chain(std::iter::once(junk_size))
            .max()
            .unwrap_or_default())
    }

    #[cfg(all(any(unix, windows), not(feature = "amneziawg")))]
    pub(crate) fn required_datagram_size(&self, _mtu: u16) -> io::Result<usize> {
        Err(super::wireguard::backend_unavailable(true))
    }

    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    fn init_packets(&self) -> io::Result<awgtun::amnezia::InitPacketConfig> {
        Ok(awgtun::amnezia::InitPacketConfig {
            i1: parse_cps(self.0.i1.as_deref(), "invalid Amnezia i1")?,
            i2: parse_cps(self.0.i2.as_deref(), "invalid Amnezia i2")?,
            i3: parse_cps(self.0.i3.as_deref(), "invalid Amnezia i3")?,
            i4: parse_cps(self.0.i4.as_deref(), "invalid Amnezia i4")?,
            i5: parse_cps(self.0.i5.as_deref(), "invalid Amnezia i5")?,
        })
    }

    #[cfg(all(any(unix, windows), feature = "amneziawg"))]
    fn timing_ranges(&self) -> io::Result<awgtun::amnezia::TimingRanges> {
        Ok(awgtun::amnezia::TimingRanges {
            rekey_after_time: self.0.rekey_after_time.timing()?,
            rekey_timeout: self.0.rekey_timeout.timing()?,
            reject_after_time: self.0.reject_after_time.timing()?,
            keepalive_timeout: self.0.keepalive_timeout.timing()?,
            max_handshake_attempts: self.0.max_handshake_attempts.timing()?,
            persistent_keepalive: self.0.persistent_keepalive_interval.timing()?,
        })
    }
}

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn validate_datagram_sizes(config: &awgtun::amnezia::Amnezia3Config, mtu: u16) -> io::Result<()> {
    use crate::wireguard::MAX_DATAGRAM;

    config
        .junk
        .validate_for_mtu(MAX_DATAGRAM)
        .map_err(|_| invalid("Amnezia junk exceeds the datagram limit"))?;
    // The provider materializes the entire junk batch before sending.
    let junk_packet_bytes = usize::from(config.junk.max_size) + size_of::<Vec<u8>>();
    if usize::from(config.junk.count) > MAX_JUNK_BATCH_BYTES / junk_packet_bytes {
        return Err(invalid("Amnezia junk exceeds the handshake batch limit"));
    }
    if required_protocol_datagram_sizes(config, mtu)
        .into_iter()
        .any(|size| size > MAX_DATAGRAM)
        || config
            .init_packets
            .active_chains()
            .any(|chain| !chain.fits_init_datagram(MAX_DATAGRAM))
    {
        return Err(invalid(
            "Amnezia padding or init packet exceeds the datagram limit",
        ));
    }
    Ok(())
}

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn required_protocol_datagram_sizes(
    config: &awgtun::amnezia::Amnezia3Config,
    mtu: u16,
) -> [usize; 4] {
    let padding = config.paddings;
    // The fixed messages include authentication overhead. AWG transport does
    // not apply the plain WireGuard 16-byte alignment.
    [
        148 + usize::from(padding.s1),
        92 + usize::from(padding.s2),
        64 + usize::from(padding.s3),
        32 + usize::from(padding.s4) + usize::from(mtu),
    ]
}

#[cfg(all(any(unix, windows), feature = "amneziawg"))]
fn parse_cps(
    value: Option<&str>,
    message: &'static str,
) -> io::Result<Option<awgtun::amnezia::CpsChain>> {
    value
        .map(awgtun::amnezia::CpsChain::parse)
        .transpose()
        .map_err(|_| invalid(message))
}

pub(super) fn validate_optional(config: Option<&AmneziaConfig>, mtu: u16) -> io::Result<()> {
    config.map_or(Ok(()), |config| config.validate(mtu))
}

#[cfg(test)]
mod tests;
