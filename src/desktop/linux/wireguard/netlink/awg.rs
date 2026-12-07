//! Read-only verification of the operator-owned AmneziaWG 3.1 shaping profile.

// UAPI of amneziawg-linux-kernel-module 63ed35de3d3f (v3.1.20261113-02).
pub(super) const VERSION: u8 = 3;
pub(super) const MAX_ATTRIBUTE: u32 = 34;
pub(super) const PEER_PROTOCOL_FLAG: u32 = 8;

#[cfg(feature = "amneziawg")]
pub(super) use profile::ProfileReadback;

#[cfg(feature = "amneziawg")]
mod profile {
    use std::io;

    use subtle::ConstantTimeEq;

    use crate::config::amnezia::NativeAwgProfile;

    use super::super::codec::{Attribute, invalid};

    const OPTIONAL: u32 = bits(21, 26);
    const MANDATORY: u32 = bits(9, 17) | bits(19, 20) | bits(27, 34);

    const fn bits(first: u16, last: u16) -> u32 {
        ((1 << (last - first + 1)) - 1) << (first - 9)
    }

    /// One shaping header. Every occurrence must match the configured profile.
    pub(in super::super) struct ProfileReadback<'a> {
        expected: &'a NativeAwgProfile,
        protection: Option<&'a [u8; 32]>,
        seen: u32,
    }

    impl<'a> ProfileReadback<'a> {
        pub(in super::super) fn new(
            expected: &'a NativeAwgProfile,
            protection: Option<&'a [u8; 32]>,
        ) -> Self {
            Self {
                expected,
                protection,
                seen: 0,
            }
        }

        pub(in super::super) fn read(&mut self, attribute: Attribute<'_>) -> io::Result<()> {
            let kind = attribute.kind;
            if !(9..=34).contains(&kind) || kind == 18 {
                return Err(invalid("unexpected native AmneziaWG device attribute"));
            }
            let mask = bits(kind, kind);
            if self.seen & mask != 0 {
                return Err(invalid("duplicate native AmneziaWG profile attribute"));
            }
            self.seen |= mask;
            if !self.matches(attribute)? {
                return Err(invalid(
                    "operator AmneziaWG profile does not match configuration",
                ));
            }
            Ok(())
        }

        fn matches(&self, attribute: Attribute<'_>) -> io::Result<bool> {
            let kind = attribute.kind;
            let expected = self.expected;
            Ok(match kind {
                9..=11 => {
                    u16::from_ne_bytes(attribute.scalar()?) == expected.junk[usize::from(kind - 9)]
                }
                12..=13 => {
                    u16::from_ne_bytes(attribute.scalar()?)
                        == expected.padding[usize::from(kind - 12)]
                }
                14..=17 => {
                    u64::from_ne_bytes(attribute.scalar()?)
                        == expected.headers[usize::from(kind - 14)]
                }
                19..=20 => {
                    u16::from_ne_bytes(attribute.scalar()?)
                        == expected.padding[usize::from(kind - 17)]
                }
                // GET reports a description that can survive a failed recompilation.
                21..=25 => false,
                26 => self.matches_protection(attribute)?,
                27..=32 => {
                    u32::from_ne_bytes(attribute.scalar()?)
                        == expected.ranges[usize::from(kind - 27)]
                }
                33 => attribute.scalar::<1>()?[0] == u8::from(expected.random_trailers),
                34 => attribute.scalar::<1>()?[0] == u8::from(expected.disable_cookies),
                _ => return Err(invalid("unexpected native AmneziaWG profile attribute")),
            })
        }

        fn matches_protection(&self, attribute: Attribute<'_>) -> io::Result<bool> {
            if attribute.flags != 0 || attribute.data.len() != 32 {
                return Err(invalid(
                    "invalid native AmneziaWG header protection attribute",
                ));
            }
            Ok(self
                .protection
                .is_some_and(|expected| bool::from(attribute.data.ct_eq(expected.as_slice()))))
        }

        pub(in super::super) fn finish(self, has_device_header: bool) -> io::Result<()> {
            if !has_device_header && self.seen == 0 {
                return Ok(());
            }
            let optional = u32::from(self.protection.is_some()) * bits(26, 26);
            if has_device_header
                && self.seen & MANDATORY == MANDATORY
                && self.seen & OPTIONAL == optional
            {
                Ok(())
            } else {
                Err(invalid("incomplete native AmneziaWG profile readback"))
            }
        }
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        use crate::config::amnezia::AmneziaConfig;

        #[test]
        fn rejects_missing_duplicate_or_changed_operator_profile_fields() {
            let profile: AmneziaConfig = serde_yaml::from_str("version: '3.1'").unwrap();
            let expected = profile.native_awg_profile(1380, 0).unwrap();
            let check = ProfileReadback::new(&expected, None);
            assert!(check.finish(true).is_err());
            let mut check = ProfileReadback::new(&expected, None);
            let field = || Attribute {
                kind: 33,
                flags: 0,
                data: &[0],
            };
            check.read(field()).unwrap();
            assert!(check.read(field()).is_err());
            let mut check = ProfileReadback::new(&expected, None);
            assert!(
                check
                    .read(Attribute {
                        data: &[1],
                        ..field()
                    })
                    .is_err()
            );
        }
    }
}
