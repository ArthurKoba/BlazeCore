pub use blazecore_matching::ip::IpRanges;

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn ranges_and_families() {
        let mut ranges = IpRanges::default();
        ranges.add_cidr("10.1.0.0/16").unwrap();
        ranges.add_cidr("10.0.0.0/8").unwrap();
        ranges.add_cidr("::/0").unwrap();
        let ranges = ranges.finish();
        for ip in [
            "10.0.0.0",
            "10.255.255.255",
            "::ffff:10.1.2.3",
            "::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            assert!(ranges.contains(ip.parse().unwrap()));
        }
        assert!(!ranges.contains("11.0.0.0".parse().unwrap()));
        let mut ranges = IpRanges::default();
        assert!(ranges.add_cidr("::ffff:10.0.0.0/104").is_err());
        ranges.add_legacy("::ffff:10.0.0.0".parse().unwrap(), !((1u128 << 24) - 1));
        assert!(ranges.finish().contains("10.0.0.1".parse().unwrap()));
    }
}
