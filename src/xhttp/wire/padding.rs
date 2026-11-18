use std::{borrow::Cow, io};

use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode};
use url::form_urlencoded;

use crate::config::xhttp::{PaddingMethod, PaddingPlacement, XhttpPadding, XhttpRange};

use super::{metadata, sample};

// RFC 7541 Appendix B, code lengths for printable ASCII (0x20 through 0x7e).
const HPACK_BITS: [u8; 95] = [
    6, 10, 10, 12, 13, 6, 8, 11, 10, 10, 8, 11, 8, 6, 6, 6, 5, 5, 5, 6, 6, 6, 6, 6, 6, 6, 7, 8, 15,
    6, 12, 10, 13, 6, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 7, 8, 7, 8,
    13, 19, 13, 14, 6, 15, 5, 6, 5, 6, 5, 6, 6, 6, 5, 7, 7, 6, 6, 6, 5, 6, 7, 6, 5, 5, 6, 7, 7, 7,
    7, 7, 15, 11, 14, 13,
];
const TOKEN_ALPHABET: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";

fn hpack_bits(byte: u8) -> Option<usize> {
    HPACK_BITS
        .get(usize::from(byte.checked_sub(b' ')?))
        .map(|&bits| bits as usize)
}

fn value(method: PaddingMethod, range: &XhttpRange) -> io::Result<String> {
    let target = sample(range.bounds((100, 1000), false)?) as usize;
    if method == PaddingMethod::RepeatX {
        return Ok("X".repeat(target));
    }
    let mut result = String::with_capacity(target * 8 / 6);
    let mut bits = target * 8;
    while bits >= 8 {
        let byte = TOKEN_ALPHABET[rand::random_range(0..TOKEN_ALPHABET.len())];
        result.push(char::from(byte));
        bits -= hpack_bits(byte).unwrap();
    }
    Ok(result)
}

fn put(headers: &mut HeaderMap, name: &str, value: &str) -> io::Result<()> {
    headers.insert(
        HeaderName::try_from(name).map_err(io::Error::other)?,
        HeaderValue::from_str(value).map_err(io::Error::other)?,
    );
    Ok(())
}

pub(super) fn write(
    settings: &XhttpPadding,
    range: &XhttpRange,
    request: &mut Request<()>,
    base_uri: &str,
) -> io::Result<()> {
    let custom = settings.x_padding_obfs_mode;
    let method = if custom {
        settings.x_padding_method
    } else {
        PaddingMethod::RepeatX
    };
    let padding = value(method, range)?;
    if !custom {
        return put(
            request.headers_mut(),
            "referer",
            &format!("{base_uri}?x_padding={padding}"),
        );
    }
    match settings.x_padding_placement {
        PaddingPlacement::QueryInHeader => put(
            request.headers_mut(),
            settings.header(),
            &format!("{base_uri}?{}", query(None, settings.key(), &padding)),
        ),
        PaddingPlacement::Header => put(request.headers_mut(), settings.header(), &padding),
        PaddingPlacement::Cookie => {
            metadata::append_cookie(request.headers_mut(), settings.key(), &padding)
        }
        PaddingPlacement::Query => {
            let mut parts = request.uri().clone().into_parts();
            let query = query(request.uri().query(), settings.key(), &padding);
            parts.path_and_query = Some(
                format!("{}?{query}", request.uri().path())
                    .parse()
                    .map_err(io::Error::other)?,
            );
            *request.uri_mut() = http::Uri::from_parts(parts).map_err(io::Error::other)?;
            Ok(())
        }
    }
}

fn query(original: Option<&str>, key: &str, value: &str) -> String {
    form_urlencoded::Serializer::new(String::new())
        .extend_pairs(
            form_urlencoded::parse(original.unwrap_or("").as_bytes())
                .filter(|(name, _)| name != key),
        )
        .append_pair(key, value)
        .finish()
}

fn query_value(query: Option<&str>, key: &str) -> Option<String> {
    form_urlencoded::parse(query?.as_bytes())
        .find_map(|(name, value)| (name == key).then(|| value.into_owned()))
}

fn header_query(value: &HeaderValue, key: &str) -> Option<String> {
    let raw = value.to_str().ok()?;
    let url = url::Url::parse("http://localhost/").ok()?.join(raw).ok()?;
    query_value(url.query(), key)
}

fn read<'a>(settings: &XhttpPadding, request: &'a Request<()>) -> Option<Cow<'a, str>> {
    let headers = request.headers();
    if !settings.x_padding_obfs_mode {
        return match headers.get("referer").filter(|value| !value.is_empty()) {
            Some(referer) => header_query(referer, "x_padding").map(Cow::Owned),
            None => query_value(request.uri().query(), "x_padding").map(Cow::Owned),
        };
    }
    let key = settings.key();
    if let Some(value) = metadata::cookie(headers, key).filter(|value| !value.is_empty()) {
        return Some(value.into());
    }
    if let Some(value) = headers
        .get(settings.header())
        .filter(|value| !value.is_empty())
    {
        return if settings.x_padding_placement == PaddingPlacement::Header {
            value.to_str().ok().map(Cow::Borrowed)
        } else {
            header_query(value, key).map(Cow::Owned)
        };
    }
    query_value(request.uri().query(), key).map(Cow::Owned)
}

pub(super) fn validate(
    settings: &XhttpPadding,
    range: &XhttpRange,
    request: &Request<()>,
) -> Result<(), StatusCode> {
    let padding = read(settings, request)
        .filter(|value| !value.is_empty())
        .ok_or(StatusCode::BAD_REQUEST)?;
    let (min, max) = range
        .bounds((100, 1000), false)
        .map_err(|_| StatusCode::BAD_REQUEST)?;
    let accepted = match settings.x_padding_method {
        PaddingMethod::RepeatX => (min as usize..=max as usize).contains(&padding.len()),
        PaddingMethod::Tokenish => {
            let bits = padding
                .bytes()
                .try_fold(0, |total, byte| Some(total + hpack_bits(byte)?));
            bits.is_some_and(|bits| {
                (min.saturating_sub(2) as usize..=max as usize + 2).contains(&bits.div_ceil(8))
            })
        }
    };
    accepted.then_some(()).ok_or(StatusCode::BAD_REQUEST)
}

pub(crate) fn response(
    settings: &XhttpPadding,
    range: &XhttpRange,
    headers: &mut HeaderMap,
) -> io::Result<()> {
    if !settings.x_padding_obfs_mode {
        return put(headers, "x-padding", &value(PaddingMethod::RepeatX, range)?);
    }
    let padding = value(settings.x_padding_method, range)?;
    match settings.x_padding_placement {
        PaddingPlacement::Header => put(headers, settings.header(), &padding),
        PaddingPlacement::QueryInHeader => put(
            headers,
            settings.header(),
            &format!("?{}", query(None, settings.key(), &padding)),
        ),
        PaddingPlacement::Cookie => {
            headers.append(
                http::header::SET_COOKIE,
                HeaderValue::from_str(&format!("{}={padding}; Path=/", settings.key()))
                    .map_err(io::Error::other)?,
            );
            Ok(())
        }
        PaddingPlacement::Query => Ok(()),
    }
}
