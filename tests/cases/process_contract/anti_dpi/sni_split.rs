use std::{net::SocketAddr, time::Duration};

use rustls::SupportedProtocolVersion;
use serde_json::{Value, json};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};

use super::{
    PROTECTED, Process, initial_config, request_https, serve_https, tls_pair_with_version,
};

const SERVER_NAME_LIST_PREFIX_LEN: isize = 5;
const TLS10_RECORD_MINOR: u8 = 1;
const TLS12_RECORD_MINOR: u8 = 3;
type ClientHelloCase = (bool, Option<usize>, &'static SupportedProtocolVersion);
const TLS13_CASES: [ClientHelloCase; 5] = [
    (true, None, &rustls::version::TLS13),
    (false, None, &rustls::version::TLS13),
    (true, Some(43), &rustls::version::TLS13),
    (true, Some(47), &rustls::version::TLS13),
    (false, Some(47), &rustls::version::TLS13),
];

#[derive(Clone, Copy)]
enum ExpectedCut {
    FromSni(isize),
    BeforeHelloEnd(usize),
    FromCipherSuitesStart(isize),
    FromExtensionsStart(isize),
    FromExtensionStart(u16, isize),
    AbsentExtension(u16),
    ClientHelloChunks { step: usize, first_omitted: usize },
}

fn sni_hostname_offset(hello: &[u8]) -> Option<usize> {
    let name = PROTECTED.as_bytes();
    let name_len = u16::try_from(name.len()).unwrap();
    let mut extension = vec![0, 0];
    extension.extend_from_slice(&(name_len + 5).to_be_bytes());
    extension.extend_from_slice(&(name_len + 3).to_be_bytes());
    extension.push(0);
    extension.extend_from_slice(&name_len.to_be_bytes());
    let hostname_offset = extension.len();
    extension.extend_from_slice(name);
    hello
        .windows(extension.len())
        .position(|field| field == extension)
        .map(|start| start + hostname_offset)
}

fn hello_length(hello: &[u8]) -> Option<usize> {
    let &[1, hi, mid, lo] = hello.get(..4)? else {
        panic!("expected TLS ClientHello");
    };
    Some(4 + u32::from_be_bytes([0, hi, mid, lo]) as usize)
}

fn client_hello_vector_starts(hello: &[u8]) -> (usize, usize) {
    const SESSION_ID_LENGTH: usize = 4 + 2 + 32;
    let suite_length = SESSION_ID_LENGTH + 1 + usize::from(hello[SESSION_ID_LENGTH]);
    let suites = suite_length + 2;
    let suites_bytes = u16::from_be_bytes(hello[suite_length..suites].try_into().unwrap());
    let compression_length = suites + usize::from(suites_bytes);
    let extension_length = compression_length + 1 + usize::from(hello[compression_length]);
    (suites, extension_length + 2)
}

fn client_hello_extension_start(hello: &[u8], id: u16) -> Option<usize> {
    let (_, extensions) = client_hello_vector_starts(hello);
    let length = u16::from_be_bytes(hello[extensions - 2..extensions].try_into().unwrap());
    let end = extensions + usize::from(length);
    let mut offset = extensions;
    while offset < end {
        let [kind_hi, kind_lo, len_hi, len_lo] = hello[offset..offset + 4].try_into().unwrap();
        if u16::from_be_bytes([kind_hi, kind_lo]) == id {
            return Some(offset);
        }
        offset += 4 + usize::from(u16::from_be_bytes([len_hi, len_lo]));
    }
    assert_eq!(offset, end, "ClientHello extension vector length");
    None
}

fn append_expected_chunk_cuts(
    boundaries: &mut Vec<usize>,
    hello_len: usize,
    record_size: usize,
    step: usize,
    first_omitted: usize,
) -> usize {
    const MAX_NEW_CUTS: usize = 8;
    let mut candidates = (step..hello_len)
        .step_by(step)
        .filter(|offset| !offset.is_multiple_of(record_size));
    let selected: Vec<_> = candidates.by_ref().take(MAX_NEW_CUTS).collect();
    assert_eq!(selected.len(), MAX_NEW_CUTS);
    assert_eq!(candidates.next(), Some(first_omitted));
    boundaries.extend_from_slice(&selected);
    selected
        .into_iter()
        .filter(|&offset| offset > record_size)
        .count()
}

async fn observe_hello(
    gateway: &TcpListener,
    origin: SocketAddr,
    enable_sni: bool,
    max_record_payload: Option<usize>,
    markers: &[ExpectedCut],
    first_record_offsets: &[usize],
    first_record_minor: Option<u8>,
) -> usize {
    let (mut client, _) = gateway.accept().await.unwrap();
    let mut server = TcpStream::connect(origin).await.unwrap();
    let mut hello = Vec::new();
    let mut lengths = Vec::new();
    loop {
        let mut header = [0; 5];
        client.read_exact(&mut header).await.unwrap();
        assert_eq!(&header[..2], &[22, 3]);
        if let Some(first_minor) = first_record_minor {
            // Every piece of the first input record shares its version,
            // including pieces after a newly inserted boundary.
            let minor = if max_record_payload.is_none_or(|size| hello.len() < size) {
                first_minor
            } else {
                TLS10_RECORD_MINOR
            };
            assert_eq!(header[2], minor, "ClientHello record {}", lengths.len());
        }
        let len = usize::from(u16::from_be_bytes([header[3], header[4]]));
        let start = hello.len();
        assert!(len > 0 && start + len <= 64 * 1024);
        hello.resize(start + len, 0);
        client.read_exact(&mut hello[start..]).await.unwrap();
        server.write_all(&header).await.unwrap();
        server.write_all(&hello[start..]).await.unwrap();
        lengths.push(len);
        if hello_length(&hello).is_some_and(|size| hello.len() >= size) {
            break;
        }
    }
    let split = check_hello(
        &hello,
        &lengths,
        enable_sni,
        max_record_payload,
        markers,
        first_record_offsets,
    );
    tokio::io::copy_bidirectional(&mut client, &mut server)
        .await
        .unwrap();
    split
}

fn check_hello(
    hello: &[u8],
    lengths: &[usize],
    enable_sni: bool,
    max_record_payload: Option<usize>,
    markers: &[ExpectedCut],
    first_record_offsets: &[usize],
) -> usize {
    let name_offset = sni_hostname_offset(hello);
    assert_eq!(name_offset.is_some(), enable_sni);
    let record_size = max_record_payload.unwrap_or(hello.len());
    let mut boundaries: Vec<_> = (record_size..hello.len()).step_by(record_size).collect();
    boundaries.extend(
        first_record_offsets
            .iter()
            .copied()
            .filter(|&n| n < record_size),
    );
    let mut added_later = 0;
    for &marker in markers {
        let position = match marker {
            ExpectedCut::FromSni(offset) => {
                name_offset.and_then(|start| start.checked_add_signed(offset))
            }
            ExpectedCut::BeforeHelloEnd(offset) => {
                hello_length(hello).and_then(|end| end.checked_sub(offset))
            }
            ExpectedCut::FromCipherSuitesStart(offset) => {
                let (suites, _) = client_hello_vector_starts(hello);
                suites.checked_add_signed(offset)
            }
            ExpectedCut::FromExtensionsStart(offset) => {
                let (_, extensions) = client_hello_vector_starts(hello);
                extensions.checked_add_signed(offset)
            }
            ExpectedCut::FromExtensionStart(id, offset) => client_hello_extension_start(hello, id)
                .unwrap_or_else(|| panic!("expected extension {id} in the ClientHello fixture"))
                .checked_add_signed(offset),
            ExpectedCut::AbsentExtension(id) => {
                assert!(
                    client_hello_extension_start(hello, id).is_none(),
                    "unexpected extension {id} in the ClientHello fixture"
                );
                None
            }
            ExpectedCut::ClientHelloChunks {
                step,
                first_omitted,
            } => {
                added_later += append_expected_chunk_cuts(
                    &mut boundaries,
                    hello.len(),
                    record_size,
                    step,
                    first_omitted,
                );
                continue;
            }
        };
        if let Some(position) = position.filter(|position| (1..hello.len()).contains(position))
            && !boundaries.contains(&position)
        {
            added_later += usize::from(position > record_size);
            boundaries.push(position);
        }
    }
    boundaries.push(hello.len());
    boundaries.sort_unstable();
    let actual: Vec<_> = lengths
        .iter()
        .scan(0, |total, length| {
            *total += length;
            Some(*total)
        })
        .collect();
    assert_eq!(actual, boundaries);
    added_later
}

async fn check_client_hello_profile(
    profile: Value,
    markers: &[ExpectedCut],
    first_record_offsets: &[usize],
    first_record_minor: Option<u8>,
    cases: impl IntoIterator<Item = ClientHelloCase>,
) -> usize {
    let gateway = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let placeholder = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_addr = placeholder.local_addr().unwrap();
    let mut config = initial_config(proxy_addr, gateway.local_addr().unwrap());
    config[0]["global_settings"]["anti_dpi_profiles"]["video"] = profile;
    config[1]["sniff"] = json!(false);
    config[1]["rules"][0]["conditions"] =
        json!({"all": [{"network": "tcp"}, {"domain": [PROTECTED]}]});
    let directory = tempfile::tempdir().unwrap();
    let path = directory.path().join("config.yaml");
    std::fs::write(&path, config.to_string()).unwrap();
    drop(placeholder);
    let mut proxy = Process::start(&path, &["--no-reload"]);
    proxy.wait_for("Servers ready").await;
    let mut most_later_cuts = 0;
    for (enable_sni, max_record_payload, version) in cases {
        let (connector, acceptor, _) =
            tls_pair_with_version(enable_sni, max_record_payload, version);
        let ((), split, ()) = tokio::time::timeout(Duration::from_secs(8), async {
            tokio::join!(
                request_https(proxy_addr, PROTECTED, &connector),
                observe_hello(
                    &gateway,
                    origin.local_addr().unwrap(),
                    enable_sni,
                    max_record_payload,
                    markers,
                    first_record_offsets,
                    first_record_minor,
                ),
                serve_https(&origin, &acceptor),
            )
        })
        .await
        .expect("HTTPS over the ClientHello profile timed out");
        most_later_cuts = most_later_cuts.max(split);
    }
    most_later_cuts
}

#[tokio::test]
async fn anti_dpi_sni_position_matches_the_actual_client_hello() {
    let cuts = check_client_hello_profile(
        json!({"strategy": "tls_record_split", "sni_split": "middle"}),
        &[ExpectedCut::FromSni(PROTECTED.len() as isize / 2)],
        &[],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(cuts > 0, "no later TLS record was split");
}

#[tokio::test]
async fn anti_dpi_signed_sni_positions_split_fragmented_client_hello() {
    let hostname_len = PROTECTED.len() as isize;
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "record_split_offsets": [4, 8],
            "sni_split": ["start+1", "middle-1", "end-2", "end"],
        }),
        &[
            ExpectedCut::FromSni(1),
            ExpectedCut::FromSni(hostname_len / 2 - 1),
            ExpectedCut::FromSni(hostname_len - 2),
            ExpectedCut::FromSni(hostname_len),
        ],
        &[4, 8],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(cuts >= 3, "multiple later TLS cuts were not exercised");
}

#[tokio::test]
async fn anti_dpi_sni_extension_data_start_splits_at_the_server_name_list_length() {
    let extension_data_start = -SERVER_NAME_LIST_PREFIX_LEN;
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "record_split_offsets": [4, 8],
            "sni_split": [
                "sni_extension_data_start-2",
                "sni_extension_data_start",
                "sni_extension_data_start+2",
            ],
        }),
        &[
            ExpectedCut::FromSni(extension_data_start - 2),
            ExpectedCut::FromSni(extension_data_start),
            ExpectedCut::FromSni(extension_data_start + 2),
        ],
        &[4, 8],
        None,
        TLS13_CASES,
    )
    .await;
    assert!(
        cuts >= 2,
        "multiple extension cuts in later records were not exercised"
    );
}

#[tokio::test]
async fn anti_dpi_client_hello_boundaries_split_fragmented_tls_without_sni() {
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tcp_pipeline",
            "prepare": {
                "strategy": "tls_record_split",
                "sni_split": ["tls_client_hello_start+2", "tls_client_hello_end-2", "tls_client_hello_end-1"],
            },
            "tcp_hostname_split": {"points": ["tls_client_hello_start", "tls_client_hello_end"]},
        }),
        &[ExpectedCut::BeforeHelloEnd(2), ExpectedCut::BeforeHelloEnd(1)],
        &[2],
        None,
        [(false, Some(47), &rustls::version::TLS13)],
    )
    .await;
    assert!(cuts > 0, "no continuation TLS record was split");
}

#[tokio::test]
async fn anti_dpi_client_hello_cipher_suites_and_extensions_split_tls_without_sni() {
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "sni_split": [
                "tls_cipher_suites_start", "tls_cipher_suites_start+1",
                "tls_extensions_start-1", "tls_extensions_start",
            ],
        }),
        &[
            ExpectedCut::FromCipherSuitesStart(0),
            ExpectedCut::FromCipherSuitesStart(1),
            ExpectedCut::FromExtensionsStart(-1),
            ExpectedCut::FromExtensionsStart(0),
        ],
        &[],
        None,
        [(false, Some(32), &rustls::version::TLS13)],
    )
    .await;
    assert_eq!(cuts, 4, "each marker must cut inside a continuation record");
}

#[tokio::test]
async fn anti_dpi_tls_extension_id_splits_fragmented_client_hello_without_sni() {
    const SUPPORTED_VERSIONS: u16 = 43;
    const SERVER_NAME: u16 = 0;
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "sni_split": [
                "tls_extension_start:43-1", "tls_extension_start:43", "tls_extension_start:43+1",
                "tls_extension_start:0",
            ],
        }),
        &[
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, -1),
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, 0),
            ExpectedCut::FromExtensionStart(SUPPORTED_VERSIONS, 1),
            ExpectedCut::AbsentExtension(SERVER_NAME),
        ],
        &[],
        None,
        [(false, Some(32), &rustls::version::TLS13)],
    )
    .await;
    assert!(
        cuts >= 2,
        "supported_versions must split continuation records"
    );
}

#[tokio::test]
async fn anti_dpi_sni_splits_at_right_indexed_dns_labels() {
    // The certificate and SNI fixture use "protected.test".
    let cuts = check_client_hello_profile(
        json!({
            "strategy": "tls_record_split",
            "sni_split": [
                "dns_label_start:2+1", "dns_label_end:2-1",
                "dns_label_middle:1", "dns_label_start:3",
            ],
        }),
        &[
            ExpectedCut::FromSni(1),
            ExpectedCut::FromSni(8),
            ExpectedCut::FromSni(12),
        ],
        &[],
        None,
        [
            (true, Some(47), &rustls::version::TLS13),
            (false, Some(47), &rustls::version::TLS13),
        ],
    )
    .await;
    assert!(cuts >= 2, "DNS labels must split continuation records");
}

#[tokio::test]
async fn anti_dpi_client_hello_chunking_skips_original_tls_seams_and_caps_new_cuts() {
    const STEP: usize = 12;
    const ORIGINAL_BYTES: usize = 32;
    let cuts = check_client_hello_profile(
        json!({"strategy": "tls_record_split", "client_hello_chunk_bytes": STEP}),
        &[ExpectedCut::ClientHelloChunks {
            step: STEP,
            first_omitted: 120,
        }],
        &[],
        None,
        [(false, Some(ORIGINAL_BYTES), &rustls::version::TLS13)],
    )
    .await;
    // Two new cuts precede the first seam. The cut at 108 still fits the
    // eight-cut budget because 96 was an existing seam.
    assert_eq!(cuts, 6);
}

#[tokio::test]
async fn anti_dpi_client_hello_record_version_changes_only_first_record() {
    let version = json!({
        "strategy": "tls_client_hello_record_version",
        "record_version": "tls12",
    });
    let pipeline = json!({
        "strategy": "tcp_pipeline",
        "prepare": version,
        "tcp_write_split": {"first_write_bytes": 5},
    });
    check_client_hello_profile(pipeline, &[], &[], Some(TLS12_RECORD_MINOR), TLS13_CASES).await;
    check_client_hello_profile(
        version,
        &[],
        &[],
        Some(TLS12_RECORD_MINOR),
        TLS13_CASES
            .into_iter()
            .chain([(false, None, &rustls::version::TLS12)]),
    )
    .await;
}

#[tokio::test]
async fn anti_dpi_pipeline_versions_split_client_hello_records_and_preserves_https() {
    let profile = json!({
        "strategy": "tcp_pipeline",
        "prepare": {
            "strategy": "tls_record_split",
            "record_version": "tls12",
            "record_split_offsets": [4],
        },
        "tcp_write_split": {"first_write_bytes": 5, "inter_write_delay_ms": 100},
    });
    // Rustls fragments this ClientHello into original 47-byte record payloads.
    // After splitting, the first two have lengths 4 and 43 and minor 3;
    // the original continuation records retain minor 1.
    check_client_hello_profile(
        profile,
        &[],
        &[4],
        Some(TLS12_RECORD_MINOR),
        [(true, Some(47), &rustls::version::TLS13)],
    )
    .await;
}
