use core::fmt;
use std::borrow::Cow;
use std::collections::HashSet;

#[derive(Debug)]
pub enum NameError {
    HostnameLengthOrEncoding,
    InvalidLabel,
    InvalidDomain { name: String, cause: Box<Self> },
    WildcardLength,
    WildcardLabel(Box<Self>),
}

impl fmt::Display for NameError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::HostnameLengthOrEncoding => {
                f.write_str("invalid hostname: use an ASCII A-label name of 1-253 bytes")
            }
            Self::InvalidLabel => f.write_str("invalid hostname label"),
            Self::InvalidDomain { name, cause } => write!(f, "domain {name:?}: {cause}"),
            Self::WildcardLength => f.write_str("wildcard pattern must be 1-253 bytes"),
            Self::WildcardLabel(cause) => write!(
                f,
                "wildcard labels must be '*' or a literal hostname label: {cause}"
            ),
        }
    }
}

impl core::error::Error for NameError {}

fn valid_label(label: &str) -> bool {
    !label.is_empty()
        && label.len() <= 63
        && label
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || c == b'-' || c == b'_')
}

pub fn normalize(name: &str) -> Result<Cow<'_, str>, NameError> {
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.is_empty() || name.len() > 253 || !name.is_ascii() {
        return Err(NameError::HostnameLengthOrEncoding);
    }
    if !name.split('.').all(valid_label) {
        return Err(NameError::InvalidLabel);
    }
    Ok(if name.bytes().any(|c| c.is_ascii_uppercase()) {
        Cow::Owned(name.to_ascii_lowercase())
    } else {
        Cow::Borrowed(name)
    })
}

#[derive(Debug)]
pub enum Names {
    Small(Box<[Box<str>]>),
    Indexed(HashSet<Box<str>>),
}

impl Names {
    pub(super) fn retained_bytes(&self) -> usize {
        match self {
            Self::Small(names) => names.iter().map(|name| name.len() + 32).sum(),
            Self::Indexed(names) => {
                names.capacity() * 32 + names.iter().map(|name| name.len() + 16).sum::<usize>()
            }
        }
    }

    pub fn new(names: Vec<String>) -> Result<Self, NameError> {
        let mut names = names
            .into_iter()
            .map(|s| {
                normalize(&s)
                    .map(|s| s.into_owned().into_boxed_str())
                    .map_err(|cause| NameError::InvalidDomain {
                        name: s,
                        cause: Box::new(cause),
                    })
            })
            .collect::<Result<Vec<_>, _>>()?;
        names.sort_unstable();
        names.dedup();
        Ok(if names.len() <= 16 {
            Self::Small(names.into())
        } else {
            Self::Indexed(names.into_iter().collect())
        })
    }

    pub fn matches(&self, name: &str, kind: DomainKind) -> bool {
        let names = match self {
            Self::Small(names) => {
                return names.iter().any(|base| {
                    (kind != DomainKind::Subdomains && &**base == name)
                        || (kind != DomainKind::Exact
                            && name.strip_suffix(&**base).is_some_and(|p| p.ends_with('.')))
                });
            }
            Self::Indexed(names) => names,
        };
        if kind != DomainKind::Subdomains && names.contains(name) {
            return true;
        }
        if kind == DomainKind::Exact {
            return false;
        }
        name.match_indices('.')
            .any(|(i, _)| names.contains(&name[i + 1..]))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DomainKind {
    Exact,
    Suffix,
    Subdomains,
}

pub fn wildcard(pattern: &str) -> Result<String, NameError> {
    let pattern = pattern.strip_suffix('.').unwrap_or(pattern);
    if pattern.is_empty() || pattern.len() > 253 {
        return Err(NameError::WildcardLength);
    }
    let mut result = String::from("^(?:");
    for (i, label) in pattern.split('.').enumerate() {
        if i != 0 {
            result.push_str("\\.");
        }
        if label == "*" {
            result.push_str("[^.]+");
        } else {
            // Normalize only literal labels; '*' is an operator, not a hostname.
            let label =
                normalize(label).map_err(|cause| NameError::WildcardLabel(Box::new(cause)))?;
            result.push_str(&regex::escape(&label));
        }
    }
    result.push_str(")$");
    Ok(result)
}
