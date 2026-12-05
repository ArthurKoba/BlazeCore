use std::net::IpAddr;
use std::num::NonZeroU16;
use std::ops::Range;

use blazecore_domain::anti_dpi::{HostnameMarker, HttpHostPadding, TcpInspectionLimit};
use rustls::pki_types::DnsName;

use crate::address::NetLocation;

const MAX_HEADERS: usize = 128;
const ABSOLUTE_SCHEMES: [(&str, u16); 2] = [("http://", 80), ("https://", 443)];
const MAX_SCHEME_PREFIX: usize = "https://".len();

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) enum Inspection {
    NeedMore,
    Finished(Option<Head>),
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(super) struct Head {
    pub(super) hostname: Option<String>,
    pub(super) fields: HttpHeadFields,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct Host {
    hostname: String,
    fields: HttpHostFields,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
struct HttpHostFields {
    name: Range<usize>,
    domain: Range<usize>,
    authority_end: usize,
    can_pad: bool,
    can_dot: bool,
}

#[cfg_attr(test, derive(Debug, PartialEq, Eq))]
pub(crate) struct HttpHeadFields {
    method_end: usize,
    request_target: Range<usize>,
    head_end: usize,
    host: Option<HttpHostFields>,
}

impl HttpHeadFields {
    pub(crate) fn write_position_in(&self, prefix: &[u8], marker: HostnameMarker) -> Option<usize> {
        if let Some(index) = marker.dns_label_index() {
            let hostname = &self.host.as_ref()?.domain;
            let label = index.range(prefix.get(hostname.clone())?)?;
            return marker.dns_label_offset(
                hostname.start + label.start..hostname.start + label.end,
                self.head_end,
            );
        }
        self.write_position(marker)
    }

    fn write_position(&self, marker: HostnameMarker) -> Option<usize> {
        let host = self
            .host
            .as_ref()
            .map(|host| (host.domain.clone(), host.name.start));
        marker.http_offset(
            self.method_end,
            self.request_target.clone(),
            host,
            self.head_end,
        )
    }

    pub(crate) fn parts_mut<'a>(&self, prefix: &'a mut [u8]) -> Option<[&'a mut [u8]; 2]> {
        let host = self.host.as_ref()?;
        prefix
            .get_disjoint_mut([host.name.clone(), host.domain.clone()])
            .ok()
    }

    pub(crate) fn trim_ows(&mut self, prefix: &mut Vec<u8>) {
        let Some(host) = &mut self.host else {
            return;
        };
        let Some((leading, trailing)) = host.outer_ows_lengths(prefix, self.head_end) else {
            return;
        };
        if leading == 0 && trailing == 0 {
            return;
        }

        let authority_start = host.domain.start - leading;
        let authority_end = host.authority_end - leading;
        let removed = leading + trailing;
        prefix.copy_within(host.domain.start..host.authority_end, authority_start);
        prefix.copy_within(host.authority_end + trailing.., authority_end);
        prefix.truncate(prefix.len() - removed);
        host.domain = authority_start..host.domain.end - leading;
        host.authority_end = authority_end;
        self.head_end -= removed;
    }

    pub(crate) fn move_host_space_to_user_agent(&mut self, prefix: &mut [u8]) -> bool {
        let Some(host) = &mut self.host else {
            return false;
        };
        let space = host.name.end + 1;
        if prefix.get(host.name.end..=space) != Some(b": ".as_slice())
            || host.outer_ows_lengths(prefix, self.head_end).is_none()
        {
            return false;
        }
        let Some(user_agent_end) = prefix
            .get(..self.head_end)
            .and_then(unique_user_agent_line_end)
        else {
            return false;
        };
        match space.cmp(&user_agent_end) {
            std::cmp::Ordering::Less => {
                prefix.copy_within(space + 1..user_agent_end, space);
                prefix[user_agent_end - 1] = b' ';
                host.domain = host.domain.start - 1..host.domain.end - 1;
                host.authority_end -= 1;
            }
            std::cmp::Ordering::Greater => {
                prefix.copy_within(user_agent_end..space, user_agent_end + 1);
                prefix[user_agent_end] = b' ';
                host.name = host.name.start + 1..host.name.end + 1;
            }
            std::cmp::Ordering::Equal => return false,
        }
        true
    }

    pub(crate) fn add_host_trailing_tab(&mut self, prefix: &mut Vec<u8>) -> bool {
        let Some(host) = &self.host else {
            return false;
        };
        let Some((_, trailing)) = host.outer_ows_lengths(prefix, self.head_end) else {
            return false;
        };
        let offset = host.authority_end + trailing;
        let Some(inserted) = insert_head_space(prefix, self.head_end, offset, 1) else {
            return false;
        };
        inserted[0] = b'\t';
        self.head_end += 1;
        true
    }

    pub(crate) fn add_host_trailing_dot(&mut self, prefix: &mut Vec<u8>) -> bool {
        let Some(host) = &mut self.host else {
            return false;
        };
        if !host.can_dot
            || prefix.get(host.domain.clone()).is_none_or(|domain| {
                domain.is_empty() || domain.ends_with(b".") || !has_dns_spelling(domain)
            })
            || host.outer_ows_lengths(prefix, self.head_end).is_none()
        {
            return false;
        }
        let Some(inserted) = insert_head_space(prefix, self.head_end, host.domain.end, 1) else {
            return false;
        };
        inserted[0] = b'.';
        host.domain.end += 1;
        host.authority_end += 1;
        self.head_end += 1;
        true
    }

    pub(crate) fn pad_host(&mut self, prefix: &mut Vec<u8>, padding: HttpHostPadding) -> bool {
        const FIELD: &[u8] = b"X-Padding: ";
        const END: &[u8] = b"\r\n";

        let Some(host) = &mut self.host else {
            return false;
        };
        let value_len = usize::from(padding.bytes());
        let added = FIELD.len() + value_len + END.len();
        let start = host.name.start;
        if !host.can_pad
            || !prefix
                .get(..start)
                .is_some_and(|before| before.ends_with(END))
            || host.outer_ows_lengths(prefix, self.head_end).is_none()
        {
            return false;
        }

        let Some(inserted) = insert_head_space(prefix, self.head_end, start, added) else {
            return false;
        };
        let (field, rest) = inserted.split_at_mut(FIELD.len());
        let (value, ending) = rest.split_at_mut(value_len);
        field.copy_from_slice(FIELD);
        value.fill(b'0');
        ending.copy_from_slice(END);
        host.name = host.name.start + added..host.name.end + added;
        host.domain = host.domain.start + added..host.domain.end + added;
        host.authority_end += added;
        self.head_end += added;
        host.can_pad = false;
        true
    }
}

fn unique_user_agent_line_end(head: &[u8]) -> Option<usize> {
    const NAME: &[u8] = b"user-agent";
    const CRLF: &[u8] = b"\r\n";

    let mut lines = head.split_inclusive(|&byte| byte == b'\n');
    let mut start = lines.next()?.strip_suffix(CRLF)?.len() + CRLF.len();
    let mut user_agent_end = None;
    for line in lines {
        let field = line.strip_suffix(CRLF)?;
        if field.is_empty() {
            return user_agent_end.filter(|_| start + line.len() == head.len());
        }
        if let Some((name, rest)) = field.split_at_checked(NAME.len())
            && name.eq_ignore_ascii_case(NAME)
            && let Some(value) = rest.strip_prefix(b":")
        {
            if value.trim_ascii().is_empty() || user_agent_end.is_some() {
                return None;
            }
            user_agent_end = Some(start + field.len());
        }
        start += line.len();
    }
    None
}

fn insert_head_space(
    prefix: &mut Vec<u8>,
    head_end: usize,
    start: usize,
    added: usize,
) -> Option<&mut [u8]> {
    let old_len = prefix.len();
    if start > head_end
        || head_end > old_len
        || head_end.checked_add(added)? > TcpInspectionLimit::MAX_BYTES as usize
    {
        return None;
    }
    prefix.try_reserve_exact(added).ok()?;
    let end = start + added;
    prefix.resize(old_len + added, 0);
    prefix.copy_within(start..old_len, end);
    Some(&mut prefix[start..end])
}

impl HttpHostFields {
    fn outer_ows_lengths(&self, prefix: &[u8], head_end: usize) -> Option<(usize, usize)> {
        let leading = prefix
            .get(self.name.end..self.domain.start)?
            .strip_prefix(b":")?;
        if !leading.iter().all(is_ows) {
            return None;
        }
        let tail = prefix.get(self.authority_end..head_end)?;
        let trailing = tail.iter().take_while(|byte| is_ows(byte)).count();
        tail[trailing..]
            .starts_with(b"\r\n")
            .then_some((leading.len(), trailing))
    }
}

fn is_ows(byte: &u8) -> bool {
    matches!(byte, b' ' | b'\t')
}

fn field_range(prefix: &[u8], field: &str) -> Option<Range<usize>> {
    let offset = field.as_ptr().addr().checked_sub(prefix.as_ptr().addr())?;
    let end = offset.checked_add(field.len())?;
    (end <= prefix.len()).then_some(offset..end)
}

#[derive(Default)]
pub(super) struct HttpProbe {
    scanned: usize,
    line_start: usize,
    request_line_complete: bool,
    method_end: Option<usize>,
    #[cfg(test)]
    work: ProbeWork,
}

#[cfg(test)]
#[derive(Default)]
struct ProbeWork {
    scanned_bytes: usize,
    request_line_parses: usize,
    head_parses: usize,
}

impl HttpProbe {
    pub(super) fn inspect(&mut self, prefix: &[u8]) -> Inspection {
        // Scan each byte once, then parse the completed head once. Tiny TCP fragments
        // must not repeatedly reparse an ever-growing header section.
        for index in self.scanned..prefix.len() {
            #[cfg(test)]
            {
                self.work.scanned_bytes += 1;
            }
            let byte = prefix[index];
            if (index > 0 && prefix[index - 1] == b'\r' && byte != b'\n')
                || (byte == b'\n' && (index == 0 || prefix[index - 1] != b'\r'))
                || (byte.is_ascii_control() && !matches!(byte, b'\r' | b'\n' | b'\t'))
            {
                return Inspection::Finished(None);
            }
            if !self.request_line_complete && !self.inspect_request_line_byte(prefix, index) {
                return Inspection::Finished(None);
            }
            if byte != b'\n' {
                continue;
            }
            let end = index + 1;
            if !self.request_line_complete {
                #[cfg(test)]
                {
                    self.work.request_line_parses += 1;
                }
                let mut request = httparse::Request::new(&mut []);
                if request.parse(&prefix[..end]).is_err() || request_target(&request).is_none() {
                    return Inspection::Finished(None);
                }
                self.request_line_complete = true;
            } else if end - self.line_start == 2 {
                #[cfg(test)]
                {
                    self.work.head_parses += 1;
                }
                return Inspection::Finished(
                    self.method_end
                        .and_then(|method_end| parse_head(&prefix[..end], method_end)),
                );
            }
            self.line_start = end;
        }
        self.scanned = prefix.len();
        Inspection::NeedMore
    }

    fn inspect_request_line_byte(&mut self, prefix: &[u8], index: usize) -> bool {
        let byte = prefix[index];
        if !byte.is_ascii() {
            return false;
        }
        if let Some(method_end) = self.method_end {
            return index - method_end > MAX_SCHEME_PREFIX
                || supported_target_prefix(prefix, method_end, index);
        }
        if byte == b' ' {
            if ::http::Method::from_bytes(&prefix[..index]).is_err() {
                return false;
            }
            self.method_end = Some(index);
        }
        true
    }
}

fn supported_target_prefix(prefix: &[u8], method_end: usize, index: usize) -> bool {
    let target = &prefix[method_end + 1..=index];
    if matches!(target[0], b'/' | b'*') {
        return true;
    }
    if &prefix[..method_end] == b"CONNECT" {
        return false;
    }
    ABSOLUTE_SCHEMES.iter().any(|(scheme, _)| {
        let len = target.len().min(scheme.len());
        target[..len].eq_ignore_ascii_case(&scheme.as_bytes()[..len])
    })
}

enum RequestTarget<'a> {
    Local,
    Absolute {
        authority: DnsAuthority<'a>,
        default_port: u16,
    },
}

struct DnsAuthority<'a> {
    domain: &'a str,
    port: u16,
}

fn request_target<'a>(request: &httparse::Request<'_, 'a>) -> Option<RequestTarget<'a>> {
    if !matches!(request.version, Some(0 | 1)) || request.method == Some("CONNECT") {
        return None;
    }
    match request.path? {
        "*" => (request.method == Some("OPTIONS")).then_some(RequestTarget::Local),
        target if target.starts_with('/') => {
            valid_path_query(target).then_some(RequestTarget::Local)
        }
        target => absolute_target(target),
    }
}

fn absolute_target(target: &str) -> Option<RequestTarget<'_>> {
    let (scheme, default_port) = ABSOLUTE_SCHEMES.into_iter().find(|(scheme, _)| {
        target
            .get(..scheme.len())
            .is_some_and(|start| start.eq_ignore_ascii_case(scheme))
    })?;
    let remainder = &target[scheme.len()..];
    let authority_end = remainder.find(['/', '?']).unwrap_or(remainder.len());
    let (authority, path_query) = remainder.split_at(authority_end);
    if !valid_path_query(path_query) {
        return None;
    }
    Some(RequestTarget::Absolute {
        authority: dns_authority(authority, default_port)?,
        default_port,
    })
}

fn dns_authority(authority: &str, default_port: u16) -> Option<DnsAuthority<'_>> {
    let (domain, port) = match authority.split_once(':') {
        Some((domain, port)) if port.bytes().all(|byte| byte.is_ascii_digit()) => {
            (domain, port.parse::<NonZeroU16>().ok()?.get())
        }
        Some(_) => return None,
        None => (authority, default_port),
    };
    if !has_dns_spelling(domain.as_bytes()) {
        return None;
    }
    // The borrowed validator also rejects ambiguous IPv4-like numeric names.
    DnsName::try_from(domain).ok()?;
    Some(DnsAuthority { domain, port })
}

fn has_dns_spelling(domain: &[u8]) -> bool {
    domain
        .iter()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.'))
}

fn valid_path_query(target: &str) -> bool {
    // httparse checks request-line syntax, not RFC 3986 path/query characters.
    let mut bytes = target.bytes();
    while let Some(byte) = bytes.next() {
        if byte == b'%' {
            if !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
                || !bytes.next().is_some_and(|byte| byte.is_ascii_hexdigit())
            {
                return false;
            }
        } else if !byte.is_ascii_alphanumeric() && !b"-._~!$&'()*+,;=:@/?".contains(&byte) {
            return false;
        }
    }
    true
}

fn parse_head(bytes: &[u8], method_end: usize) -> Option<Head> {
    let mut headers = [httparse::EMPTY_HEADER; MAX_HEADERS];
    let mut request = httparse::Request::new(&mut headers);
    if !request.parse(bytes).ok()?.is_complete() {
        return None;
    }
    let target_range = field_range(bytes, request.path?)?;
    let (hostname, host) = match request_target(&request)? {
        RequestTarget::Local => parse_host(&request, bytes).map_or((None, None), |host| {
            (Some(host.hostname), Some(host.fields))
        }),
        RequestTarget::Absolute {
            authority,
            default_port,
        } => {
            let (header_name, host_value, can_pad) = unique_host(&request)?;
            let host = dns_authority(host_value, default_port)?;
            if !host.domain.eq_ignore_ascii_case(authority.domain) || host.port != authority.port {
                return None;
            }
            // Validate both authorities for the profile without deriving a routing hostname.
            (
                None,
                Some(host_fields(
                    bytes,
                    header_name,
                    host_value,
                    host.domain,
                    can_pad,
                    false,
                )?),
            )
        }
    };
    Some(Head {
        hostname,
        fields: HttpHeadFields {
            method_end,
            request_target: target_range,
            head_end: bytes.len(),
            host,
        },
    })
}

fn unique_host<'a>(request: &httparse::Request<'_, 'a>) -> Option<(&'a str, &'a str, bool)> {
    let mut host = None;
    let mut can_pad = request.headers.len() < MAX_HEADERS
        && request
            .method
            .is_some_and(|method| !method.eq_ignore_ascii_case("CONNECT"));
    for header in request.headers.iter() {
        if header.name.eq_ignore_ascii_case("host") {
            if host.replace(header).is_some() {
                return None;
            }
        } else if can_pad && padding_conflict(header) {
            can_pad = false;
        }
    }
    let header = host?;
    let authority = std::str::from_utf8(header.value)
        .ok()?
        .trim_matches([' ', '\t']);
    Some((header.name, authority, can_pad))
}

fn padding_conflict(header: &httparse::Header<'_>) -> bool {
    header.name.eq_ignore_ascii_case("x-padding")
        || header.name.eq_ignore_ascii_case("upgrade")
        || header.name.eq_ignore_ascii_case("transfer-encoding")
        || header.name.eq_ignore_ascii_case("trailer")
        || (header.name.eq_ignore_ascii_case("connection")
            && header.value.split(|&byte| byte == b',').any(|token| {
                let token = token.trim_ascii();
                token.eq_ignore_ascii_case(b"x-padding") || token.eq_ignore_ascii_case(b"upgrade")
            }))
}

fn parse_host(request: &httparse::Request<'_, '_>, prefix: &[u8]) -> Option<Host> {
    let (header_name, authority, can_pad) = unique_host(request)?;
    if let Some((_, port)) = authority.rsplit_once(':')
        && (port.is_empty() || !port.bytes().all(|byte| byte.is_ascii_digit()))
    {
        return None;
    }
    let location = NetLocation::from_authority(authority, Some(80)).ok()?;
    let name = location.address().hostname()?;
    let name = name.strip_suffix('.').unwrap_or(name);
    if name.ends_with('.') || name.parse::<IpAddr>().is_ok() || DnsName::try_from(name).is_err() {
        return None;
    }
    let domain = authority
        .split_once(':')
        .map_or(authority, |(domain, _)| domain);
    Some(Host {
        hostname: name.to_ascii_lowercase(),
        fields: host_fields(prefix, header_name, authority, domain, can_pad, true)?,
    })
}

fn host_fields(
    prefix: &[u8],
    header_name: &str,
    authority: &str,
    domain: &str,
    can_pad: bool,
    can_dot: bool,
) -> Option<HttpHostFields> {
    let authority_range = field_range(prefix, authority)?;
    Some(HttpHostFields {
        name: field_range(prefix, header_name)?,
        domain: authority_range.start..authority_range.start + domain.len(),
        authority_end: authority_range.end,
        can_pad,
        can_dot,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_host_space_move_preserves_length_and_marker_targets_in_both_field_orders() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            End, HttpHostHeaderStart, HttpRequestTargetEnd, Start,
        };

        let host = "hOsT: \texample.test:80 \t\r\n";
        let agent = "uSeR-AgEnT: product/1 \t\r\n";
        let moved_host = "hOsT:\texample.test:80 \t\r\n";
        let moved_agent = "uSeR-AgEnT: product/1 \t \r\n";
        let request = |first, second| {
            format!(
            "POST /path HTTP/1.1\r\n{first}{second}Content-Length: 4\r\n\r\nbodyGET /next HTTP/1.1\r\nHost: next.test\r\n\r\n"
        ).into_bytes()
        };
        for (original, expected) in [
            (request(host, agent), request(moved_host, moved_agent)),
            (request(agent, host), request(moved_agent, moved_host)),
        ] {
            let mut bytes = original;
            let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
                panic!("expected a validated HTTP request");
            };
            let mut fields = parsed.fields;
            let head_end = fields.head_end;
            assert!(fields.move_host_space_to_user_agent(&mut bytes));
            assert_eq!(bytes, expected);
            assert_eq!(fields.head_end, head_end);
            assert_eq!(fields.write_position(HttpRequestTargetEnd.into()), Some(10));

            let name = fields.write_position(HttpHostHeaderStart.into()).unwrap();
            assert!(bytes[name..].starts_with(b"hOsT:"));
            let start = fields.write_position(Start.into()).unwrap();
            let end = fields.write_position(End.into()).unwrap();
            assert_eq!(&bytes[start..end], b"example.test");
            assert!(bytes[end..].starts_with(b":80"));
            assert!(fields.add_host_trailing_dot(&mut bytes));
            let dotted_end = fields.write_position(End.into()).unwrap();
            assert_eq!(&bytes[start..dotted_end], b"example.test.");
            assert!(bytes[dotted_end..].starts_with(b":80"));
        }
    }

    #[test]
    fn http_host_space_move_requires_a_literal_space_and_a_unique_nonempty_user_agent() {
        for fields in [
            "Host: example.test\r\n",
            "Host: example.test\r\nUser-Agent: \t \r\n",
            "Host: example.test\r\nUser-Agent: a\r\nuSeR-aGeNt: b\r\n",
            "Host:\texample.test\r\nUser-Agent: a\r\n",
            "Host:example.test\r\nUser-Agent: a\r\n",
        ] {
            let request = format!(
                "GET / HTTP/1.1\r\n{fields}\r\nGET /later HTTP/1.1\r\nHost: later.test\r\nUser-Agent: later\r\n\r\n"
            );
            let mut bytes = request.as_bytes().to_vec();
            let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
                panic!("expected a structurally complete HTTP request");
            };
            let mut fields = parsed.fields;
            assert!(!fields.move_host_space_to_user_agent(&mut bytes));
            assert_eq!(bytes, request.as_bytes());
        }
    }

    #[test]
    fn http_host_trailing_dot_uses_only_eligible_dns_authorities() {
        for (request_line, host, inserts_dot) in [
            ("GET /path?x=1", "example.test", true),
            ("OPTIONS *", "example.test", true),
            ("GET /", "example.test.", false),
            ("GET /", "under_score.test", false),
            ("GET /", "127.0.0.1", false),
            ("GET http://example.test:8080/path", "example.test", false),
        ] {
            let request = |host| {
                format!(
                "{request_line} HTTP/1.1\r\nHost: \t{host}:8080 \t\r\nContent-Length: 4\r\n\r\nbody"
            ).into_bytes()
            };
            let mut bytes = request(host);
            let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
                panic!("expected a structurally complete HTTP request");
            };
            let mut fields = parsed.fields;
            assert_eq!(fields.add_host_trailing_dot(&mut bytes), inserts_dot);
            let expected = if inserts_dot { "example.test." } else { host };
            assert_eq!(bytes, request(expected));
        }
    }

    #[test]
    fn http_host_trailing_tab_preserves_whitespace_and_the_body_after_the_host() {
        let before = b"POST / HTTP/1.1\r\nHost: \texample.test:8080 \t ";
        let suffix = b"\r\nX-Padding: existing\r\nContent-Length: 4\r\n\r\nbody";
        let mut bytes = [before.as_slice(), suffix].concat();
        let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
            panic!("expected a validated HTTP request");
        };
        let mut fields = parsed.fields;
        assert!(fields.add_host_trailing_tab(&mut bytes));
        assert_eq!(bytes, [before.as_slice(), b"\t", suffix].concat());
    }

    #[test]
    fn http_host_suffixes_obey_the_prepared_head_byte_limit_in_order() {
        let before = "GET / HTTP/1.1\r\nHost: example.test\r\nX-Large: ";
        for room in [0, 1, 2] {
            let value =
                "x".repeat(TcpInspectionLimit::MAX_BYTES as usize - before.len() - 4 - room);
            let mut bytes = format!("{before}{value}\r\n\r\n").into_bytes();
            let Inspection::Finished(Some(parsed)) = fragmented(&bytes, bytes.len()) else {
                panic!("expected a complete HTTP head");
            };
            let mut fields = parsed.fields;
            assert_eq!(fields.add_host_trailing_dot(&mut bytes), room >= 1);
            assert_eq!(fields.add_host_trailing_tab(&mut bytes), room == 2);
            assert_eq!(bytes.len(), TcpInspectionLimit::MAX_BYTES as usize);
            assert!(!fields.pad_host(&mut bytes, HttpHostPadding::new(1).unwrap()));
        }
    }

    #[test]
    fn http_host_padding_requires_room_and_skips_conflicting_fields() {
        let before = "GET / HTTP/1.1\r\nHost: example.test\r\n";
        let full = format!(
            "{before}{}\r\n",
            "X-Test: value\r\n".repeat(MAX_HEADERS - 1)
        );
        let large_header = "X-Large: ";
        let long_value = "x"
            .repeat(TcpInspectionLimit::MAX_BYTES as usize - before.len() - large_header.len() - 4);
        let large = format!("{before}{large_header}{long_value}\r\n\r\n");
        let request = |header| format!("{before}{header}\r\n\r\n");
        for input in [
            request("HOST: example.test"),
            request("x-PadDING:"),
            request("uPgRaDe: websocket"),
            request("Connection: keep-alive,\t UpGrAdE"),
            request("Connection: keep-alive,\t X-PaDDinG"),
            request("Transfer-Encoding: chunked"),
            request("Trailer: X-Padding"),
            full,
            large,
        ] {
            let Inspection::Finished(Some(parsed)) = fragmented(input.as_bytes(), input.len())
            else {
                panic!("expected a structurally complete HTTP request");
            };
            let mut fields = parsed.fields;
            let mut prepared = input.as_bytes().to_vec();
            assert!(!fields.pad_host(&mut prepared, HttpHostPadding::new(1).unwrap()));
            assert_eq!(prepared, input.as_bytes());
        }
    }

    fn fragmented(bytes: &[u8], chunk_size: usize) -> Inspection {
        let mut probe = HttpProbe::default();
        let mut result = Inspection::NeedMore;
        for end in (chunk_size..bytes.len())
            .step_by(chunk_size)
            .chain([bytes.len()])
        {
            result = probe.inspect(&bytes[..end]);
            if matches!(result, Inspection::Finished(_)) {
                break;
            }
        }
        result
    }

    fn inspect(bytes: &[u8]) -> Option<String> {
        let expected = HttpProbe::default().inspect(bytes);
        for split in 0..=bytes.len() {
            let mut probe = HttpProbe::default();
            let mut result = probe.inspect(&bytes[..split]);
            if matches!(result, Inspection::NeedMore) {
                result = probe.inspect(bytes);
            }
            assert_eq!(result, expected, "split {split}: {bytes:?}");
        }
        for chunk_size in [1, 3, 17] {
            assert_eq!(
                fragmented(bytes, chunk_size),
                expected,
                "chunk {chunk_size}: {bytes:?}"
            );
        }
        match expected {
            Inspection::Finished(head) => head.and_then(|head| head.hostname),
            Inspection::NeedMore => panic!("expected completed inspection: {bytes:?}"),
        }
    }

    #[test]
    fn origin_form_and_options_use_one_valid_host() {
        for line in [
            "GET / HTTP/1.0",
            "POST /path?q=yes HTTP/1.1",
            "GET /a%20b/%2F?q=%FF&next=/a?b HTTP/1.1",
            "GET /a%2fb?q=%ff HTTP/1.1",
            "GET /AZaz09-._~!$&'()*+,;=:@/? HTTP/1.1",
            "CUSTOM / HTTP/1.1",
            "OPTIONS * HTTP/1.1",
        ] {
            for host in [
                "example.com",
                "ExAmPlE.CoM.",
                "example.com:8080",
                "example.com.:0",
            ] {
                let request = format!("{line}\r\nhOsT:\t {host}\t \r\nOther: ok\r\n\r\nbody");
                assert_eq!(inspect(request.as_bytes()).as_deref(), Some("example.com"));
            }
        }
    }

    #[test]
    fn invalid_or_ambiguous_heads_are_misses() {
        for headers in [
            "",
            "Host: \r\n",
            "Host: example.com\r\nHost: example.com\r\n",
            "Host: example.com\r\nhost: other.example\r\n",
            "Host: example.com,other.example\r\n",
            "Host: user@example.com\r\n",
            "Host: example.com/path\r\n",
            "Host: example.com?x\r\n",
            "Host: example.com#x\r\n",
            "Host: example.com..\r\n",
            "Host: example.com:+80\r\n",
            "Host: example.com:65536\r\n",
            "Host: example.com:abc\r\n",
            "Host: example.com:\r\n",
            "Host: 192.0.2.1\r\n",
            "Host: 192.0.2.1.:80\r\n",
            "Host: 127.1\r\n",
            "Host: 0177.0.0.1\r\n",
            "Host: [::1]\r\n",
            "Host: [::1]:80\r\n",
            "Host: ::1\r\n",
            "Host: \u{e9}.example\r\n",
            "Host : example.com\r\n",
            "Host: example.com\r\n folded: value\r\n",
            "Host: example.com\r\nBad header: x\r\n",
            "Host: example.com\r\nMissing colon\r\n",
            "Host: example.com\r\nBad: \0\r\n",
        ] {
            let request = format!("GET / HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "{headers:?}");
        }
        for line in [
            "CONNECT proxy.example:80 HTTP/1.1",
            "CONNECT / HTTP/1.1",
            "CONNECT http://example.com/ HTTP/1.1",
            "GET * HTTP/1.1",
            "GET /#fragment HTTP/1.1",
            "GET /bad\\path HTTP/1.1",
            "GET /bad%zz HTTP/1.1",
            "GET /bad% HTTP/1.1",
            "GET /bad%2 HTTP/1.1",
            "GET /bad|path HTTP/1.1",
            "GET /bad[path] HTTP/1.1",
            "GET /bad{path} HTTP/1.1",
            "GET /path?q=%zz HTTP/1.1",
            "GET /path?q=\\ HTTP/1.1",
            "GET / HTTP/2.0",
            "GET / HTTP/1.2",
            "GET / HTTP/0.9",
            "GET /",
            "BAD(METHOD / HTTP/1.1",
            "",
        ] {
            let request = format!("{line}\r\nHost: example.com\r\n\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "{line:?}");
        }
        for request in [
            &b"GET / HTTP/1.1\nHost: example.com\n\n"[..],
            &b"GET / HTTP/1.1\r\nHost: example.com\rwrong\r\n\r\n"[..],
            &b"PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n"[..],
            &b"SSH-2.0\r\n"[..],
        ] {
            assert_eq!(inspect(request), None);
        }
    }

    #[test]
    fn absolute_form_exposes_profile_fields_without_a_hostname_hint() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            HttpRequestTargetEnd, HttpRequestTargetStart,
        };

        for (target, version, host) in [
            ("HTTP://EXAMPLE.com/a%2fb?next=%2F", "1.1", "example.COM:80"),
            ("https://example.com:443?x=%20", "1.0", "EXAMPLE.com"),
            ("https://example.com", "1.1", "example.com:443"),
            ("http://example.com.:8080", "1.1", "Example.COM.:8080"),
        ] {
            let request = format!("GET {target} HTTP/{version}\r\nhOsT: \t{host} \t\r\n\r\nbody");
            let Inspection::Finished(Some(parsed)) = fragmented(request.as_bytes(), 1) else {
                panic!("expected a validated absolute request");
            };
            assert!(parsed.hostname.is_none());
            let mut fields = parsed.fields;
            let mut prepared = request.into_bytes();
            fields.trim_ows(&mut prepared);
            let [header_name, domain] = fields.parts_mut(&mut prepared).unwrap();
            header_name.make_ascii_uppercase();
            domain.make_ascii_lowercase();
            let start = fields
                .write_position(HttpRequestTargetStart.into())
                .unwrap();
            let end = fields.write_position(HttpRequestTargetEnd.into()).unwrap();
            assert_eq!(&prepared[start..end], target.as_bytes());
            assert_eq!(prepared[end], b' ');
            let expected = format!(
                "GET {target} HTTP/{version}\r\nHOST:{}\r\n\r\nbody",
                host.to_ascii_lowercase()
            );
            assert_eq!(prepared, expected.into_bytes());
        }
    }

    #[test]
    fn absolute_form_rejects_ambiguous_authorities_and_invalid_targets() {
        for (target, headers) in [
            ("http://example.com/", ""),
            (
                "http://example.com/",
                "Host: example.com\r\nhost: example.com\r\n",
            ),
            ("http://example.com/", "Host: other.example\r\n"),
            ("http://example.com/", "Host: example.com:443\r\n"),
            ("https://example.com/", "Host: example.com:80\r\n"),
            ("http://example.com./", "Host: example.com\r\n"),
            ("http://example.com%2e/", "Host: example.com\r\n"),
            ("http://user@example.com/", "Host: example.com\r\n"),
            ("http://example.com:/", "Host: example.com\r\n"),
            ("http://example.com:0/", "Host: example.com:0\r\n"),
            ("http://127.1/", "Host: 127.1\r\n"),
            ("http://[::1]/", "Host: [::1]\r\n"),
            ("http://example.com?x=%zz", "Host: example.com\r\n"),
            ("http://example.com/#fragment", "Host: example.com\r\n"),
            ("ftp://example.com/", "Host: example.com\r\n"),
        ] {
            let request = format!("GET {target} HTTP/1.1\r\n{headers}\r\n");
            assert_eq!(
                fragmented(request.as_bytes(), 1),
                Inspection::Finished(None)
            );
        }
    }

    #[test]
    fn header_count_is_bounded_and_duplicates_are_not_hidden() {
        for count in [127, 128, 129] {
            let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
            request.push_str(&"X: y\r\n".repeat(count - 1));
            request.push_str("\r\n");
            assert_eq!(inspect(request.as_bytes()).is_some(), count <= MAX_HEADERS);
        }
        for duplicate_at in [MAX_HEADERS - 1, MAX_HEADERS, MAX_HEADERS + 1] {
            let mut request = "GET / HTTP/1.1\r\nHost: example.com\r\n".to_owned();
            request.push_str(&"X: y\r\n".repeat(duplicate_at - 2));
            request.push_str("hOsT: other.example\r\n\r\n");
            assert_eq!(inspect(request.as_bytes()), None, "header {duplicate_at}");
        }
    }

    #[test]
    fn bounded_mutations_are_independent_of_fragment_boundaries() {
        for seed in [
            &b"GET /a%2fb?q=yes HTTP/1.1\r\nHost: Example.com.:80\r\n\r\nbody"[..],
            &b"OPTIONS * HTTP/1.0\r\nHost: first.example\r\nHost: second.example\r\n\r\n"[..],
            &b"GET / HTTP/1.1\r\nHost: example.com\r\n"[..],
        ] {
            for index in 0..seed.len() {
                for replacement in [0, b'\r', b'\n', b'\t', b' ', b'%', b':', 0xff] {
                    let mut bytes = seed.to_vec();
                    bytes[index] = replacement;
                    let expected = HttpProbe::default().inspect(&bytes);
                    for chunk_size in [1, 3, 17, 4096] {
                        assert_eq!(
                            fragmented(&bytes, chunk_size),
                            expected,
                            "index {index}, byte {replacement}, chunk {chunk_size}"
                        );
                    }
                    if let Inspection::Finished(Some(Head {
                        hostname: Some(name),
                        ..
                    })) = expected
                    {
                        assert_eq!(name, name.to_ascii_lowercase());
                        assert!(!name.ends_with('.'));
                        assert!(name.parse::<IpAddr>().is_err());
                    }
                }
            }
        }
    }

    #[test]
    fn write_points_use_complete_heads_and_require_a_valid_host_for_its_name() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{HttpHostHeaderStart, HttpMethodEnd};

        let line = b"PATCH /path HTTP/1.1\r\n";
        let host = b"hOsT: example.com\r\n";
        let duplicate_hosts = [host.as_slice(), host.as_slice()].concat();
        for (fields, host_start) in [
            (&b""[..], None),
            (host.as_slice(), Some(line.len())),
            (duplicate_hosts.as_slice(), None),
            (&b"Host: 192.0.2.1\r\n"[..], None),
        ] {
            let request = [line.as_slice(), fields, b"\r\n"].concat();
            let Inspection::Finished(Some(parsed)) = fragmented(&request, 1) else {
                panic!("expected a complete supported request head");
            };
            assert_eq!(parsed.fields.write_position(HttpMethodEnd.into()), Some(5));
            assert_eq!(
                parsed.fields.write_position(HttpHostHeaderStart.into()),
                host_start
            );
        }

        let incomplete = [line.as_slice(), host.as_slice()].concat();
        assert!(matches!(fragmented(&incomplete, 1), Inspection::NeedMore));
    }

    #[test]
    fn request_target_points_survive_host_trim_and_support_asterisk_without_host() {
        use blazecore_domain::anti_dpi::HostnameSplitPoint::{
            HttpRequestTargetEnd, HttpRequestTargetStart,
        };

        for (request, method, target) in [
            (
                &b"GET /a%2fb?q=1 HTTP/1.1\r\nHost: \texample.com \t\r\n\r\nbody"[..],
                &b"GET "[..],
                &b"/a%2fb?q=1"[..],
            ),
            (
                &b"OPTIONS * HTTP/1.0\r\n\r\n"[..],
                &b"OPTIONS "[..],
                &b"*"[..],
            ),
        ] {
            let Inspection::Finished(Some(parsed)) = fragmented(request, 1) else {
                panic!("expected a complete supported request head");
            };
            let mut fields = parsed.fields;
            let mut prepared = request.to_vec();
            fields.trim_ows(&mut prepared);
            let start = fields
                .write_position(HttpRequestTargetStart.into())
                .unwrap();
            let end = fields.write_position(HttpRequestTargetEnd.into()).unwrap();
            assert_eq!(&prepared[..start], method);
            assert_eq!(&prepared[start..end], target);
            assert_eq!(prepared[end], b' ');
            assert_eq!(
                fields.write_position(HostnameMarker::new(HttpRequestTargetEnd, 1)),
                Some(end + 1)
            );
            assert_eq!(
                fields.write_position(HostnameMarker::new(HttpRequestTargetStart, -100)),
                None
            );
        }
    }

    #[test]
    fn request_body_and_later_requests_are_not_parsed() {
        for first in ["Host: first.example\r\n", ""] {
            let request = format!(
                "POST / HTTP/1.1\r\n{first}Content-Length: 999\r\nExpect: 100-continue\r\n\r\n\0Host: body.example\r\nGET / HTTP/1.1\r\nHost: second.example\r\n\r\n"
            );
            assert_eq!(
                inspect(request.as_bytes()).as_deref(),
                (!first.is_empty()).then_some("first.example")
            );
        }
    }

    #[test]
    fn tiny_fragments_advance_the_scan_without_reparsing_the_head() {
        let request = format!(
            "GET / HTTP/1.1\r\nHost: example.com\r\nX: {}\r\n\r\n",
            "a".repeat(60000)
        );
        let request_line_end = request.find("\r\n").unwrap() + 2;
        let mut probe = HttpProbe::default();
        for end in 1..request.len() {
            assert!(matches!(
                probe.inspect(&request.as_bytes()[..end]),
                Inspection::NeedMore
            ));
            assert_eq!(probe.scanned, end);
            assert_eq!(probe.work.scanned_bytes, end);
            assert_eq!(
                probe.work.request_line_parses,
                usize::from(end >= request_line_end)
            );
            assert_eq!(probe.work.head_parses, 0);
        }
        assert!(matches!(
            probe.inspect(request.as_bytes()),
            Inspection::Finished(Some(_))
        ));
        assert_eq!(probe.work.scanned_bytes, request.len());
        assert_eq!(probe.work.request_line_parses, 1);
        assert_eq!(probe.work.head_parses, 1);
    }
}
