use std::{collections::BTreeMap, io};

use http::{HeaderMap, Method, Request, StatusCode};
use subtle::ConstantTimeEq;

use crate::config::xhttp::{
    ResolvedXhttpClientConfig, ResolvedXhttpServerConfig, XhttpMetadata, XhttpMode, XhttpPadding,
    XhttpRange,
};

mod metadata;
pub(super) mod padding;
pub(super) mod uplink;

const PATH_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~')
    .remove(b'/')
    .remove(b'$')
    .remove(b'&')
    .remove(b'+')
    .remove(b',')
    .remove(b':')
    .remove(b';')
    .remove(b'=')
    .remove(b'@');

const SESSION_ESCAPE: &percent_encoding::AsciiSet = &percent_encoding::NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'_')
    .remove(b'.')
    .remove(b'~');

#[derive(Clone, Debug)]
pub struct Path {
    pub base: String,
    query: String,
}

impl Path {
    pub fn new(value: &str, use_path_metadata: bool) -> io::Result<Self> {
        let (path, query) = value.split_once('?').unwrap_or((value, ""));
        let mut base = path.to_owned();
        if !base.starts_with('/') {
            base.insert(0, '/');
        }
        if use_path_metadata && !base.ends_with('/') {
            base.push('/');
        }
        let path = Self {
            base,
            query: query.into(),
        };
        let _: http::uri::PathAndQuery = path
            .request("", None, &path.query)
            .parse()
            .map_err(io::Error::other)?;
        Ok(path)
    }
    fn request(&self, session: &str, sequence: Option<&str>, query: &str) -> String {
        let mut path = format!(
            "{}{}",
            percent_encoding::utf8_percent_encode(&self.base, PATH_ESCAPE),
            percent_encoding::utf8_percent_encode(session, SESSION_ESCAPE),
        );
        if let Some(sequence) = sequence {
            if !path.ends_with('/') {
                path.push('/');
            }
            path.push_str(sequence);
        }
        if !query.is_empty() {
            path.push('?');
            path.push_str(query);
        }
        path
    }
}

pub fn sample(range: (u32, u32)) -> u32 {
    rand::random_range(range.0..=range.1)
}

pub(super) struct RequestTarget<'a> {
    pub path: &'a Path,
    pub authority: &'a str,
    pub headers: &'a BTreeMap<String, String>,
    pub metadata: XhttpMetadata<'a>,
    pub padding: &'a XhttpPadding,
    pub padding_bytes: &'a XhttpRange,
}

pub(super) fn request(
    config: &ResolvedXhttpClientConfig,
    target: RequestTarget<'_>,
    secure: bool,
    session: &str,
    sequence: Option<u64>,
    upload: bool,
) -> io::Result<Request<()>> {
    let RequestTarget {
        path,
        authority,
        headers,
        metadata,
        padding,
        padding_bytes,
    } = target;
    let scheme = if secure { "https" } else { "http" };
    let sequence_text = sequence.map(|sequence| sequence.to_string());
    let metadata = metadata::Outgoing::new(metadata, session, sequence_text.as_deref());
    let uri = format!("{scheme}://{authority}{}", metadata.target(path));
    let mut request = Request::builder()
        .method(if upload {
            config.uplink.method()?
        } else {
            Method::GET
        })
        .uri(uri);
    for (name, value) in headers {
        request = request.header(name, value);
    }
    let base = percent_encoding::utf8_percent_encode(&path.base, PATH_ESCAPE);
    let mut request = request.body(()).map_err(io::Error::other)?;
    padding::write(
        padding,
        padding_bytes,
        &mut request,
        &format!("{scheme}://{authority}{base}"),
    )?;
    metadata.apply_headers(request.headers_mut())?;
    if upload && sequence.is_none() && !config.no_grpc_header {
        request.headers_mut().insert(
            http::header::CONTENT_TYPE,
            http::HeaderValue::from_static("application/grpc"),
        );
    }
    Ok(request)
}

#[derive(Debug, PartialEq, Eq)]
pub enum Kind {
    Options,
    One,
    Download(String),
    Upload(String),
    Packet(String, u64),
}

pub fn has_matching_headers(config: &ResolvedXhttpServerConfig, headers: &HeaderMap) -> bool {
    config.matching_headers.iter().all(|(name, accepted)| {
        let mut values = headers.get_all(name.as_str()).iter();
        let Some(value) = values.next() else {
            return false;
        };
        if values.next().is_some() {
            return false;
        }
        accepted
            .iter()
            .any(|candidate| bool::from(value.as_bytes().ct_eq(candidate.as_bytes())))
    })
}

pub fn classify(
    config: &ResolvedXhttpServerConfig,
    path: &Path,
    request: &Request<()>,
) -> Result<Kind, StatusCode> {
    if let Some(host) = config.host.as_ref().filter(|host| !host.is_empty()) {
        let actual = request
            .uri()
            .authority()
            .map(|a| a.as_str())
            .or_else(|| request.headers().get("host").and_then(|v| v.to_str().ok()))
            .unwrap_or("");
        let actual: http::uri::Authority = actual.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        let host: http::uri::Authority = host.parse().map_err(|_| StatusCode::NOT_FOUND)?;
        if !actual.host().eq_ignore_ascii_case(host.host()) {
            return Err(StatusCode::NOT_FOUND);
        }
    }
    let decoded_path = percent_encoding::percent_decode_str(request.uri().path())
        .decode_utf8()
        .map_err(|_| StatusCode::NOT_FOUND)?;
    let metadata = config.metadata();
    let suffix = if metadata.uses_path() {
        decoded_path.strip_prefix(&path.base)
    } else {
        (decoded_path == path.base).then_some("")
    }
    .ok_or(StatusCode::NOT_FOUND)?;
    if request
        .headers()
        .iter()
        .map(|(k, v)| k.as_str().len() + v.len() + 4)
        .sum::<usize>()
        > config.header_limit()
    {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    let uplink_method = config
        .uplink
        .configured_method()
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let valid_padding = padding::validate(&config.padding, &config.x_padding_bytes, request);
    if request.method() == Method::OPTIONS
        && (is_cors_preflight(request)
            || uplink_method.as_ref() != Some(&Method::OPTIONS) && valid_padding.is_err())
    {
        return Ok(Kind::Options);
    }
    valid_padding?;
    let mut segments = suffix.split('/');
    let session = metadata::read(metadata.session, request, &mut segments)?;
    let sequence = metadata::read(metadata.sequence, request, &mut segments)?;
    if session.len() > config.header_limit() {
        return Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE);
    }
    classify_metadata(
        config.mode,
        uplink_method.as_ref(),
        request.method(),
        &session,
        &sequence,
    )
}

fn is_cors_preflight(request: &Request<()>) -> bool {
    request
        .headers()
        .get("access-control-request-method")
        .is_some_and(|value| !value.is_empty())
}

fn classify_metadata(
    mode: XhttpMode,
    configured_uplink: Option<&Method>,
    method: &Method,
    session: &str,
    sequence: &str,
) -> Result<Kind, StatusCode> {
    if session
        .bytes()
        .any(|byte| !crate::config::xhttp::valid_session_byte(byte))
    {
        return Err(StatusCode::BAD_REQUEST);
    }
    let auto = mode == XhttpMode::Auto;
    let uplink = method != Method::GET && configured_uplink.is_none_or(|allowed| method == allowed);
    if session.is_empty() {
        if !sequence.is_empty()
            || !uplink
            || !(auto || matches!(mode, XhttpMode::StreamOne | XhttpMode::StreamUp))
        {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok(Kind::One);
    }
    if !sequence.is_empty() {
        if !(auto || mode == XhttpMode::PacketUp) {
            return Err(StatusCode::BAD_REQUEST);
        }
        if !uplink && method != Method::GET {
            return Err(StatusCode::METHOD_NOT_ALLOWED);
        }
        if !sequence.bytes().all(|c| c.is_ascii_digit()) {
            return Err(StatusCode::BAD_REQUEST);
        }
        return Ok(Kind::Packet(
            session.into(),
            sequence.parse().map_err(|_| StatusCode::BAD_REQUEST)?,
        ));
    }
    if method == Method::GET && mode != XhttpMode::StreamOne {
        return Ok(Kind::Download(session.into()));
    }
    if uplink && (auto || mode == XhttpMode::StreamUp) {
        return Ok(Kind::Upload(session.into()));
    }
    Err(StatusCode::BAD_REQUEST)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn custom_uplink_methods_route_without_an_inbound_method_override() {
        let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(
            serde_json::json!({"path": "/t", "protocol": {"type": "socks"}}),
        )
        .unwrap();
        let path = Path::new(&config.path, true).unwrap();
        for (method, suffix, expected) in [
            ("PATCH", "session", Kind::Upload("session".into())),
            ("OPTIONS", "session/8", Kind::Packet("session".into(), 8)),
            ("PUT", "", Kind::One),
        ] {
            let request = Request::builder()
                .method(method)
                .uri(format!("/t/{suffix}?x_padding={}", "X".repeat(100)))
                .body(())
                .unwrap();
            assert_eq!(classify(&config, &path, &request), Ok(expected));
        }
    }

    fn request(
        config: &ResolvedXhttpClientConfig,
        path: &Path,
        authority: &str,
        secure: bool,
        session: &str,
        sequence: Option<u64>,
        upload: bool,
    ) -> io::Result<Request<()>> {
        let target = RequestTarget {
            path,
            authority,
            headers: &config.headers,
            metadata: config.metadata(),
            padding: &config.padding,
            padding_bytes: &config.x_padding_bytes,
        };
        super::request(config, target, secure, session, sequence, upload)
    }

    #[test]
    fn classification_uses_decoded_paths() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t", "host": "front.test", "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&config.path, true).unwrap();
        for (uri, matched) in [
            ("/wrong", false),
            ("/t", false),
            ("/tother/", false),
            ("/t/%FF", false),
            ("/t/", true),
            ("/t/session", true),
            ("/%74/session", true),
            ("/t/?next=/wrong", true),
        ] {
            let request = Request::builder()
                .method("OPTIONS")
                .uri(format!("http://front.test{uri}"))
                .body(())
                .unwrap();
            assert_eq!(classify(&config, &path, &request).is_ok(), matched);
        }
        for (uri, status) in [
            ("http://front.test/t/session", StatusCode::BAD_REQUEST),
            ("http://wrong.test/t/session", StatusCode::NOT_FOUND),
        ] {
            let request = Request::get(uri).body(()).unwrap();
            assert_eq!(classify(&config, &path, &request), Err(status));
        }
    }

    #[test]
    fn matching_headers_require_one_exact_value_per_name() {
        let mut config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        assert!(has_matching_headers(&config, &HeaderMap::new()));
        config
            .matching_headers
            .insert("X-Token".into(), "Secret".into());
        config.matching_headers.insert("X-Empty".into(), "".into());
        config.validate().unwrap();

        let mut headers = HeaderMap::new();
        headers.insert("x-token", "Secret".parse().unwrap());
        assert!(!has_matching_headers(&config, &headers));
        headers.insert("x-empty", "".parse().unwrap());
        headers.insert("x-extra", "allowed".parse().unwrap());
        assert!(has_matching_headers(&config, &headers));
        for values in [
            vec![],
            vec![""],
            vec!["secret"],
            vec!["Secret "],
            vec!["Secret, Secret"],
            vec!["Secret", "Secret"],
            vec!["Secret", "wrong"],
            vec!["wrong", "Secret"],
        ] {
            headers.remove("x-token");
            for value in values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert!(!has_matching_headers(&config, &headers));
        }
    }

    #[test]
    fn matching_headers_accept_one_of_the_configured_values() {
        let config: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "matching_headers": {"X-Token": ["old", "new"]}, "protocol": {"type": "socks"}
            }))
            .unwrap();
        config.validate().unwrap();
        for (values, matched) in [
            (vec!["old"], true),
            (vec!["new"], true),
            (vec![], false),
            (vec!["other"], false),
            (vec!["old, new"], false),
            (vec!["old", "new"], false),
            (vec!["new", "new"], false),
        ] {
            let mut headers = HeaderMap::new();
            for value in &values {
                headers.append("x-token", value.parse().unwrap());
            }
            assert_eq!(
                has_matching_headers(&config, &headers),
                matched,
                "{values:?}"
            );
        }
    }

    #[test]
    fn padding_acceptance_range_does_not_override_request_header_limit() {
        let mut server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "host": "front.test", "path": "/upload", "x_padding_bytes": "100-20000",
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        server.validate().unwrap();
        let path = Path::new(&server.path, true).unwrap();
        for padding in [100, 20000] {
            let client: ResolvedXhttpClientConfig =
                crate::config::test_support::from_json(serde_json::json!({
                    "x_padding_bytes": padding, "protocol": {"type": "socks"}
                }))
                .unwrap();
            let request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
            server.server_max_header_bytes = 0;
            assert_eq!(
                classify(&server, &path, &request),
                if padding == 100 {
                    Ok(Kind::Download("id".into()))
                } else {
                    Err(StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE)
                }
            );
            server.server_max_header_bytes = 32768;
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn default_wire_classification_and_rejections() {
        let config: ResolvedXhttpServerConfig = crate::config::test_support::from_json(serde_json::json!({"path":"/a%2Fb?q=x", "host":"front.test", "protocol":{"type":"socks"}})).unwrap();
        let path = Path::new(&config.path, true).unwrap();
        let make = |method: &str, suffix: &str, padding: usize| {
            Request::builder()
                .method(method)
                .uri(format!("http://FRONT.test:8443/a%252Fb/{suffix}"))
                .header(
                    "referer",
                    format!("https://front.test/?x_padding={}", "X".repeat(padding)),
                )
                .body(())
                .unwrap()
        };
        for (method, suffix, expected) in [
            ("GET", "id", Kind::Download("id".into())),
            ("POST", "id", Kind::Upload("id".into())),
            ("POST", "", Kind::One),
            ("POST", "id/0/ignored", Kind::Packet("id".into(), 0)),
            ("GET", "id/1", Kind::Packet("id".into(), 1)),
        ] {
            assert_eq!(
                classify(&config, &path, &make(method, suffix, 100)),
                Ok(expected)
            );
        }
        for size in [0, 99, 1001] {
            assert_eq!(
                classify(&config, &path, &make("GET", "id", size)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        for seq in ["-1", "18446744073709551616", "abc"] {
            assert_eq!(
                classify(&config, &path, &make("POST", &format!("id/{seq}"), 100)),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        let mut request = make("GET", "id", 100);
        *request.uri_mut() = "/a%252Fb/id?x_padding=short".parse().unwrap();
        request
            .headers_mut()
            .insert("host", "front.test:443".parse().unwrap());
        assert!(classify(&config, &path, &request).is_ok());
        request.headers_mut().remove("referer");
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::BAD_REQUEST)
        );
        *request.method_mut() = Method::OPTIONS;
        assert_eq!(classify(&config, &path, &request), Ok(Kind::Options));
        request
            .headers_mut()
            .insert("host", "wrong.test".parse().unwrap());
        assert_eq!(
            classify(&config, &path, &request),
            Err(StatusCode::NOT_FOUND)
        );
    }
    #[test]
    fn path_query_and_escaping_preserved() {
        assert_eq!(
            Path::new("a%2Fb?q=a%2Bb", true)
                .unwrap()
                .request("session", Some("12"), "q=a%2Bb"),
            "/a%252Fb/session/12?q=a%2Bb"
        );
    }

    #[test]
    fn sequence_metadata_round_trips_in_every_placement_pair() {
        use crate::config::test_support::from_json;
        use serde_json::json;

        let placements = ["path", "query", "header", "cookie"];
        for session_placement in placements {
            for sequence_placement in placements {
                let config = json!({
                    "path": "/upload.json?existing=a%2Bb",
                    "sessionIDPlacement": session_placement,
                    "seqPlacement": sequence_placement,
                    "protocol": {"type": "socks"}
                });
                let client: ResolvedXhttpClientConfig = from_json(config.clone()).unwrap();
                let server: ResolvedXhttpServerConfig = from_json(config).unwrap();
                client.validate().unwrap();
                server.validate().unwrap();
                let path = Path::new(&client.path, client.metadata().uses_path()).unwrap();
                for (sequence, upload, expected) in [
                    (None, false, Kind::Download("abc".into())),
                    (None, true, Kind::Upload("abc".into())),
                    (Some(0), true, Kind::Packet("abc".into(), 0)),
                    (Some(u64::MAX), true, Kind::Packet("abc".into(), u64::MAX)),
                ] {
                    let request =
                        request(&client, &path, "localhost", true, "abc", sequence, upload)
                            .unwrap();
                    assert_eq!(classify(&server, &path, &request), Ok(expected));
                    assert!(request.uri().query().unwrap().contains("existing=a%2Bb"));
                    if session_placement == "path" || sequence_placement == "path" {
                        assert!(request.uri().path().starts_with("/upload.json/"));
                    } else {
                        assert_eq!(request.uri().path(), "/upload.json");
                    }
                }
                let request = request(&client, &path, "localhost", true, "", None, true).unwrap();
                assert_eq!(classify(&server, &path, &request), Ok(Kind::One));
            }
        }
    }

    #[test]
    fn sequence_metadata_uses_configured_keys_and_rejects_invalid_sequence() {
        use crate::config::test_support::from_json;
        use serde_json::json;

        let config = json!({
            "path": "/upload?keep=yes",
            "session_id_placement": "cookie",
            "session_id_key": "test_session",
            "seq_placement": "header",
            "seq_key": "X-Test-Sequence",
            "protocol": {"type": "socks"}
        });
        let client: ResolvedXhttpClientConfig = from_json(config.clone()).unwrap();
        let server: ResolvedXhttpServerConfig = from_json(config).unwrap();
        let path = Path::new(&client.path, client.metadata().uses_path()).unwrap();
        let mut request =
            request(&client, &path, "localhost", false, "abc", Some(42), true).unwrap();
        assert_eq!(request.headers()["cookie"], "test_session=abc");
        assert_eq!(request.headers()["x-test-sequence"], "42");
        assert_eq!(request.uri().path_and_query().unwrap(), "/upload?keep=yes");
        for invalid in ["+42", "-1", "18446744073709551616", "1,2"] {
            request
                .headers_mut()
                .insert("x-test-sequence", invalid.parse().unwrap());
            assert_eq!(
                classify(&server, &path, &request),
                Err(StatusCode::BAD_REQUEST)
            );
        }
        request
            .headers_mut()
            .insert("x-test-sequence", "42".parse().unwrap());
        request.headers_mut().remove("cookie");
        assert_eq!(
            classify(&server, &path, &request),
            Err(StatusCode::BAD_REQUEST)
        );
    }
    #[test]
    fn referer_padding_replaces_query_and_accepts_relative_references() {
        let client: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": "/t?q=a%2Bb&x_padding=short",
                "x_padding_bytes": 100,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let server: ResolvedXhttpServerConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "path": client.path,
                "protocol": {"type": "socks"}
            }))
            .unwrap();
        let path = Path::new(&client.path, true).unwrap();
        let mut request = request(&client, &path, "front.test", true, "id", None, false).unwrap();
        assert_eq!(request.uri().query(), Some("q=a%2Bb&x_padding=short"));
        assert_eq!(
            request.headers()["referer"],
            format!("https://front.test/t/?x_padding={}", "X".repeat(100))
        );
        for referer in [
            format!("/t/?x_padding={}", "X".repeat(100)),
            format!("?x_padding={}", "X".repeat(100)),
        ] {
            request
                .headers_mut()
                .insert("referer", referer.parse().unwrap());
            assert_eq!(
                classify(&server, &path, &request),
                Ok(Kind::Download("id".into()))
            );
        }
    }

    #[test]
    fn streaming_content_type_overrides_custom_header_unless_disabled() {
        let mut config: ResolvedXhttpClientConfig =
            crate::config::test_support::from_json(serde_json::json!({
                "headers":{"Content-Type":"application/octet-stream"},
                "protocol":{"type":"socks"}
            }))
            .unwrap();
        let path = Path::new("", true).unwrap();
        for disabled in [false, true] {
            config.no_grpc_header = disabled;
            let request =
                request(&config, &path, "localhost", true, "session", None, true).unwrap();
            assert_eq!(request.headers().get_all("content-type").iter().count(), 1);
            assert_eq!(
                request.headers()["content-type"],
                if disabled {
                    "application/octet-stream"
                } else {
                    "application/grpc"
                }
            );
        }
    }
    #[test]
    fn default_payload_concatenates_header_and_cookie() {
        let mut headers = HeaderMap::new();
        headers.insert("x-data-0", "YWJj".parse().unwrap());
        headers.insert("cookie", "X-Data_0=ZGVm".parse().unwrap());
        let settings = crate::config::xhttp::XhttpUplink::default();
        assert_eq!(uplink::read(&settings, &headers).unwrap(), b"abcdef");
        headers.insert("x-data-0", "**".parse().unwrap());
        assert!(uplink::read(&settings, &headers).is_err());
    }
}
