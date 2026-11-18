use std::{borrow::Cow, io};

use http::{HeaderMap, HeaderName, HeaderValue, Request, StatusCode, header::COOKIE};
use url::form_urlencoded;

use super::Path;
use crate::config::xhttp::{XhttpMetaField, XhttpMetadata, XhttpPlacement};

pub(super) struct Outgoing<'a> {
    fields: [(XhttpMetaField<'a>, Option<&'a str>); 2],
}

impl<'a> Outgoing<'a> {
    pub(super) fn new(
        metadata: XhttpMetadata<'a>,
        session: &'a str,
        sequence: Option<&'a str>,
    ) -> Self {
        Self {
            fields: [
                (metadata.session, (!session.is_empty()).then_some(session)),
                (metadata.sequence, sequence),
            ],
        }
    }

    pub(super) fn target(&self, path: &Path) -> String {
        let [(session, session_value), (sequence, sequence_value)] = self.fields;
        let path_session = session_value
            .filter(|_| session.placement == XhttpPlacement::Path)
            .unwrap_or_default();
        let path_sequence = sequence_value.filter(|_| sequence.placement == XhttpPlacement::Path);
        let query = self.query(&path.query);
        path.request(path_session, path_sequence, &query)
    }

    fn query<'q>(&self, original: &'q str) -> Cow<'q, str> {
        let fields = self.fields.into_iter().filter_map(|(field, value)| {
            value
                .filter(|_| field.placement == XhttpPlacement::Query)
                .map(|value| (field.key, value))
        });
        if fields.clone().next().is_none() {
            return original.into();
        }
        let retained = form_urlencoded::parse(original.as_bytes())
            .filter(|(key, _)| !fields.clone().any(|(replace, _)| key == replace));
        let mut query = form_urlencoded::Serializer::new(String::new());
        query.extend_pairs(retained);
        query.extend_pairs(fields);
        query.finish().into()
    }

    pub(super) fn apply_headers(&self, headers: &mut HeaderMap) -> io::Result<()> {
        for (field, value) in self.fields {
            let Some(value) = value else { continue };
            match field.placement {
                XhttpPlacement::Header => {
                    headers.insert(
                        HeaderName::try_from(field.key).map_err(io::Error::other)?,
                        HeaderValue::from_str(value).map_err(io::Error::other)?,
                    );
                }
                XhttpPlacement::Cookie => append_cookie(headers, field.key, value)?,
                _ => {}
            }
        }
        Ok(())
    }
}

pub(super) fn append_cookie(headers: &mut HeaderMap, name: &str, value: &str) -> io::Result<()> {
    let cookie = match headers.get(COOKIE) {
        Some(existing) if !existing.is_empty() => {
            let existing = existing.to_str().map_err(io::Error::other)?;
            format!("{existing}; {name}={value}")
        }
        _ => format!("{name}={value}"),
    };
    headers.insert(
        COOKIE,
        HeaderValue::from_str(&cookie).map_err(io::Error::other)?,
    );
    Ok(())
}

pub(super) fn read<'a>(
    field: XhttpMetaField<'_>,
    request: &'a Request<()>,
    path: &mut impl Iterator<Item = &'a str>,
) -> Result<Cow<'a, str>, StatusCode> {
    let headers = request.headers();
    let value = match field.placement {
        XhttpPlacement::Path => path.next(),
        XhttpPlacement::Query => {
            return Ok(
                form_urlencoded::parse(request.uri().query().unwrap_or("").as_bytes())
                    .find(|(key, _)| key == field.key)
                    .map(|(_, value)| value)
                    .unwrap_or_default(),
            );
        }
        XhttpPlacement::Header => headers
            .get(field.key)
            .map(HeaderValue::to_str)
            .transpose()
            .map_err(|_| StatusCode::BAD_REQUEST)?,
        XhttpPlacement::Cookie => cookie(headers, field.key),
    };
    Ok(value.unwrap_or_default().into())
}

pub(super) fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(COOKIE)
        .iter()
        .filter_map(|value| value.to_str().ok())
        .flat_map(|line| line.split(';'))
        .filter_map(|pair| pair.trim().split_once('='))
        .find_map(|(key, value)| (key == name).then(|| value.trim_matches('"')))
}
