use std::fmt::Write;

use aws_lc_rs::rand::{SecureRandom, SystemRandom};

/// Parse a hexadecimal UUID string (with or without dashes) into 16 bytes.
/// Preserve all bits: VLESS and VMess identifiers do not require a UUID version or variant.
#[inline]
pub fn parse_uuid(uuid_str: &str) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::with_capacity(16);
    let mut first_nibble: Option<u8> = None;
    for &c in uuid_str.as_bytes() {
        let hex = match c {
            b'0'..=b'9' => c - b'0',
            b'a'..=b'f' => c - b'a' + 10,
            b'A'..=b'F' => c - b'A' + 10,
            b'-' => continue,
            _ => {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidData,
                    format!("Invalid uuid: {uuid_str}"),
                ));
            }
        };
        if let Some(first) = first_nibble.take() {
            bytes.push((first << 4) | hex);
        } else {
            first_nibble = Some(hex);
        }
    }
    if first_nibble.is_some() || bytes.len() != 16 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidData,
            format!("Invalid uuid: {uuid_str}"),
        ));
    }

    Ok(bytes)
}

/// Generate a random UUID v4 and return it as a formatted string.
#[inline]
pub fn generate_uuid() -> String {
    let rng = SystemRandom::new();
    let mut bytes = [0u8; 16];
    rng.fill(&mut bytes).expect("RNG failed");

    // Set version (4) in bits 12-15 of byte 6
    bytes[6] = (bytes[6] & 0x0f) | 0x40;

    // Set variant (RFC 4122) in bits 6-7 of byte 8
    bytes[8] = (bytes[8] & 0x3f) | 0x80;

    let mut s = String::with_capacity(36);
    for (i, &b) in bytes.iter().enumerate() {
        if i == 4 || i == 6 || i == 8 || i == 10 {
            s.push('-');
        }
        write!(s, "{:02x}", b).unwrap();
    }
    s
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_generate_uuid_format() {
        let uuid = generate_uuid();
        // Check format: 8-4-4-4-12
        assert_eq!(uuid.len(), 36);
        assert_eq!(uuid.chars().nth(8), Some('-'));
        assert_eq!(uuid.chars().nth(13), Some('-'));
        assert_eq!(uuid.chars().nth(18), Some('-'));
        assert_eq!(uuid.chars().nth(23), Some('-'));

        // Check version (4) at position 14
        assert_eq!(uuid.chars().nth(14), Some('4'));

        // Check variant at position 19 (must be 8, 9, a, or b)
        let variant_char = uuid.chars().nth(19).unwrap();
        assert!(
            variant_char == '8'
                || variant_char == '9'
                || variant_char == 'a'
                || variant_char == 'b'
        );
    }

    #[test]
    fn test_generate_uuid_roundtrip() {
        let uuid = generate_uuid();
        let bytes = parse_uuid(&uuid).unwrap();
        assert_eq!(bytes.len(), 16);

        // Verify version nibble
        assert_eq!(bytes[6] >> 4, 4);

        // Verify variant bits
        assert_eq!(bytes[8] >> 6, 2);
    }

    #[test]
    fn test_parse_uuid_with_dashes() {
        // Valid v4 UUID (version=4, variant=10xx)
        let uuid = "550e8400-e29b-41d4-a716-446655440000";
        let bytes = parse_uuid(uuid).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[0], 0x55);
        assert_eq!(bytes[1], 0x0e);
    }

    #[test]
    fn test_parse_uuid_without_dashes() {
        // Valid v4 UUID (version=4, variant=10xx)
        let uuid = "550e8400e29b41d4a716446655440000";
        let bytes = parse_uuid(uuid).unwrap();
        assert_eq!(bytes.len(), 16);
        assert_eq!(bytes[0], 0x55);
        assert_eq!(bytes[1], 0x0e);
    }

    #[test]
    fn test_parse_uuid_preserves_every_version_and_variant() {
        for version in 0..16 {
            for variant_byte in 0..=255 {
                let uuid =
                    format!("550e8400-e29b-{version:x}1d4-{variant_byte:02x}16-446655440000");
                let expected = [
                    0x55,
                    0x0e,
                    0x84,
                    0x00,
                    0xe2,
                    0x9b,
                    (version << 4) | 1,
                    0xd4,
                    variant_byte,
                    0x16,
                    0x44,
                    0x66,
                    0x55,
                    0x44,
                    0x00,
                    0x00,
                ];
                assert_eq!(parse_uuid(&uuid).unwrap(), expected);
                assert_eq!(parse_uuid(&uuid.replace('-', "")).unwrap(), expected);
                assert_eq!(parse_uuid(&uuid.to_uppercase()).unwrap(), expected);
            }
        }
    }

    #[test]
    fn test_parse_uuid_rejects_malformed_identifiers() {
        for uuid in [
            "",
            "not-a-uuid",
            "550e8400-e29b-41d4-a716-44665544000",
            "550e8400-e29b-41d4-a716-4466554400000",
            "550e8400-e29b-41d4-a716-44665544000000",
            "550e8400-e29b-41d4-a716-44665544000g",
            "550e8400-e29b-41d4-a716-446655440000 ",
        ] {
            assert_eq!(
                parse_uuid(uuid).unwrap_err().kind(),
                std::io::ErrorKind::InvalidData
            );
        }
    }

    #[test]
    fn test_vless_and_vmess_config_accepts_non_v4_identifiers() {
        for kind in ["vless", "vmess"] {
            for uuid in [
                "550e8400-e29b-11d4-a716-446655440000",
                "feb54431-301b-52bb-a6dd-e1e93e81bb9e",
                "550e8400-e29b-41d4-c716-446655440000",
                "00000000-0000-0000-0000-000000000000",
                "ffffffff-ffff-ffff-ffff-ffffffffffff",
            ] {
                let mut protocol = serde_json::json!({"type":kind,"user_id":uuid});
                if kind == "vmess" {
                    protocol["cipher"] = serde_json::json!("aes-128-gcm");
                }
                let configs = serde_json::from_value(serde_json::json!([{
                    "address":"127.0.0.1:0", "protocol":protocol,
                    "rules":[{"mask":"0.0.0.0/0", "action":"allow", "client_chain":{
                        "address":"127.0.0.1:443", "protocol":protocol
                    }}]
                }]))
                .unwrap();
                crate::config::create_server_configs(configs).unwrap();
            }
        }
    }
}
