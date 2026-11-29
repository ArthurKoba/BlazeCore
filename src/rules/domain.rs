use std::borrow::Cow;
use std::io;

pub use blazecore_matching::names::{DomainKind, Names};

pub fn normalize(name: &str) -> io::Result<Cow<'_, str>> {
    blazecore_matching::names::normalize(name).map_err(super::invalid_error)
}

pub fn wildcard(pattern: &str) -> io::Result<String> {
    blazecore_matching::names::wildcard(pattern).map_err(super::invalid_error)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_labels_have_context_appropriate_diagnostics() {
        for pattern in ["a*.example.com", "**.x"] {
            assert_eq!(
                normalize(pattern).unwrap_err().to_string(),
                "invalid hostname label"
            );
            assert_eq!(
                wildcard(pattern).unwrap_err().to_string(),
                "wildcard labels must be '*' or a literal hostname label: invalid hostname label"
            );
        }
        for pattern in ["", ".", &"*".repeat(254)] {
            assert_eq!(
                wildcard(pattern).unwrap_err().to_string(),
                "wildcard pattern must be 1-253 bytes"
            );
        }
    }

    #[test]
    fn normalization_and_boundaries() {
        assert_eq!(normalize("ExAmPlE.com.").unwrap(), "example.com");
        for bad in [
            "",
            ".",
            "example.com..",
            "*.x",
            "a b",
            "x/y",
            "a\n",
            "é.com",
        ] {
            assert!(normalize(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn domain_boundaries_hold_for_small_and_indexed_sets() {
        for count in [1, 16, 17] {
            let names = Names::new((0..count).map(|i| format!("{i}.example")).collect()).unwrap();
            assert!(names.matches("a.0.example", DomainKind::Suffix));
            assert!(names.matches("0.example", DomainKind::Suffix));
            assert!(!names.matches("0.example", DomainKind::Subdomains));
            assert!(!names.matches("a0.example", DomainKind::Suffix));
            assert!(names.matches("0.example", DomainKind::Exact));
            assert!(!names.matches("a.0.example", DomainKind::Exact));
            assert!(names.matches("a.b.0.example", DomainKind::Subdomains));
            assert!(!names.matches("a0.example", DomainKind::Subdomains));
        }
    }

    #[test]
    fn wildcard_matches_exactly_one_label() {
        let regex = regex::Regex::new(&wildcard("*.Example.com").unwrap()).unwrap();
        assert!(regex.is_match("a.example.com"));
        assert!(!regex.is_match("a.b.example.com"));
        assert!(!regex.is_match("example.com"));
    }
}
