use std::io;

use base64::{Engine, engine::general_purpose::URL_SAFE_NO_PAD};
use http::{HeaderMap, HeaderName, HeaderValue};

use crate::config::xhttp::{UplinkPlacement, XhttpUplink};

use super::{metadata, sample};

pub(crate) fn write(
    settings: &XhttpUplink,
    headers: &mut HeaderMap,
    data: &[u8],
) -> io::Result<()> {
    let encoded = URL_SAFE_NO_PAD.encode(data);
    let mut remaining = encoded.as_str();
    let bounds = settings.chunk_bounds()?;
    let key = settings.key();
    let mut index = 0;
    while !remaining.is_empty() {
        let length = remaining.len().min(sample(bounds) as usize);
        let (chunk, rest) = remaining.split_at(length);
        match settings.uplink_data_placement {
            UplinkPlacement::Header => {
                let header =
                    HeaderName::try_from(format!("{key}-{index}")).map_err(io::Error::other)?;
                headers.insert(
                    header,
                    HeaderValue::from_str(chunk).map_err(io::Error::other)?,
                );
            }
            UplinkPlacement::Cookie => {
                metadata::append_cookie(headers, &format!("{key}_{index}"), chunk)?;
            }
            _ => unreachable!("body uploads pass the bytes directly"),
        }
        index += 1;
        remaining = rest;
    }
    Ok(())
}

pub(crate) fn read(settings: &XhttpUplink, headers: &HeaderMap) -> io::Result<Vec<u8>> {
    let mut payload = Vec::new();
    let key = settings.key();
    let placement = settings.uplink_data_placement;
    if matches!(placement, UplinkPlacement::Auto | UplinkPlacement::Header) {
        let mut chunks = String::new();
        for index in 0..headers.len() {
            let Some(value) = headers.get(format!("{key}-{index}")) else {
                break;
            };
            if value.is_empty() {
                break;
            }
            chunks.push_str(value.to_str().map_err(io::Error::other)?);
        }
        URL_SAFE_NO_PAD
            .decode_vec(chunks, &mut payload)
            .map_err(io::Error::other)?;
    }
    if matches!(placement, UplinkPlacement::Auto | UplinkPlacement::Cookie) {
        let mut chunks = String::new();
        for index in 0.. {
            let Some(value) = metadata::cookie(headers, &format!("{key}_{index}")) else {
                break;
            };
            chunks.push_str(value);
        }
        URL_SAFE_NO_PAD
            .decode_vec(chunks, &mut payload)
            .map_err(io::Error::other)?;
    }
    Ok(payload)
}
