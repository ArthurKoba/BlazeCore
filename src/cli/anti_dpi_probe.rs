use std::io::{self, Write};
use std::path::Path;
use std::{future::Future, net::SocketAddr, time::Duration};

use crate::anti_dpi_probe::{
    AttemptTimeout, DiscordDiscoveryProbeRequest, DiscordDiscoveryReport,
    DiscordGatewayProbeRequest, DiscordGatewayReport, HttpByteRange, ProbeRequest, Report,
    SingleDiscordDiscoveryProbeRequest, SingleDiscordDiscoveryReport,
    SingleDiscordGatewayProbeRequest, SingleDiscordGatewayReport, SingleProbeReport,
    SingleProbeRequest, Transport, http_body_sampling,
};

#[derive(Debug, serde::Serialize)]
#[serde(untagged)]
enum ProbeReport {
    Http(Report),
    DiscordDiscovery(DiscordDiscoveryReport),
    DiscordGateway(DiscordGatewayReport),
    SingleHttp(SingleProbeReport),
    SingleDiscordDiscovery(SingleDiscordDiscoveryReport),
    SingleDiscordGateway(SingleDiscordGatewayReport),
}

impl ProbeReport {
    fn reachable(&self) -> bool {
        match self {
            Self::Http(report) => report.baseline.reachable() || report.strategy.reachable(),
            Self::DiscordDiscovery(report) => {
                report.baseline.reachable || report.strategy.reachable
            }
            Self::DiscordGateway(report) => report.baseline.reachable || report.strategy.reachable,
            Self::SingleHttp(report) => report.sample.reachable(),
            Self::SingleDiscordDiscovery(report) => report.sample.reachable,
            Self::SingleDiscordGateway(report) => report.sample.reachable,
        }
    }
}

pub(super) fn command(args: &[String], dry_run: bool) -> Option<i32> {
    let (command, args) = args.split_first()?;
    if command != "probe-anti-dpi" {
        return None;
    }
    let result = if dry_run {
        Err(invalid("--dry-run can only validate a configuration"))
    } else {
        run(args)
    };
    Some(write_result(
        result,
        io::stdout().lock(),
        io::stderr().lock(),
    ))
}

fn write_result(
    result: io::Result<Option<ProbeReport>>,
    mut stdout: impl Write,
    mut stderr: impl Write,
) -> i32 {
    let (status, diagnostic) = match result {
        Ok(Some(report)) => {
            let written = serde_json::to_writer(&mut stdout, &report)
                .map_err(io::Error::other)
                .and_then(|()| writeln!(stdout))
                .and_then(|()| stdout.flush());
            if written.is_ok() {
                return i32::from(!report.reachable());
            }
            (2, "could not write report".to_owned())
        }
        Ok(None) => (130, "interrupted".to_owned()),
        Err(error) => (2, error.to_string()),
    };
    let _ = writeln!(stderr, "Anti-DPI probe: {diagnostic}").and_then(|()| stderr.flush());
    status
}

fn run(args: &[String]) -> io::Result<Option<ProbeReport>> {
    let (options, args) = options(args)?;
    if options.mode != ProbeMode::Http {
        if options.range.is_some() {
            return Err(invalid("--range is only valid for HTTP GET probes"));
        }
        if options.expected_body_prefix.is_some() {
            return Err(invalid(
                "--expect-body-prefix is only valid for HTTP GET probes",
            ));
        }
        if options.transport != Transport::Https || options.get_body {
            return Err(invalid(
                "--http2, --http3 and --get are only valid for HTTP probes",
            ));
        }
    }
    match options.mode {
        ProbeMode::Http => run_http(args, options),
        ProbeMode::DiscordDiscovery => run_discord_discovery(args, options),
        ProbeMode::DiscordGateway => run_discord_gateway(args, options),
    }
}

fn run_discord_discovery(
    args: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    let expected_routes = if options.single { 1 } else { 2 };
    let (target, ssrc, routes) = match (options.single, args) {
        (_, [target, ssrc, routes @ ..]) if routes.len() == expected_routes => {
            (target, ssrc, routes)
        }
        (true, _) => {
            return Err(invalid(
                "expected --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>",
            ));
        }
        (false, _) => {
            return Err(invalid(
                "expected [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>",
            ));
        }
    };
    let target = target.parse().map_err(|_| {
        invalid("expected a literal unicast Discord Discovery address and nonzero port")
    })?;
    let ssrc = ssrc
        .parse()
        .map_err(|_| invalid("expected an unsigned 32-bit decimal SSRC"))?;
    match routes {
        [socks] => {
            let request = SingleDiscordDiscoveryProbeRequest {
                target,
                ssrc,
                socks: parse_listener(socks)?,
            };
            run_until_interrupt(async {
                request
                    .probe(options.timeout)
                    .await
                    .map(ProbeReport::SingleDiscordDiscovery)
            })
        }
        [baseline, strategy] => {
            let request = DiscordDiscoveryProbeRequest {
                target,
                ssrc,
                baseline: parse_listener(baseline)?,
                strategy: parse_listener(strategy)?,
            };
            run_until_interrupt(async {
                request
                    .compare(options.timeout)
                    .await
                    .map(ProbeReport::DiscordDiscovery)
            })
        }
        _ => unreachable!("Discord Discovery arity was validated"),
    }
}

fn run_http(args: &[String], options: ProbeOptions<'_>) -> io::Result<Option<ProbeReport>> {
    let sampling = http_body_sampling(
        options.get_body,
        options.expected_body_prefix,
        options.range,
    )?;
    match (options.single, args) {
        (true, [target, socks, ca @ ..]) => {
            let request = SingleProbeRequest {
                target,
                socks: parse_listener(socks)?,
                transport: options.transport,
                get_body: options.get_body,
                ca_pem: None,
            }
            .validate()?;
            let ca = read_ca(ca)?;
            run_until_interrupt(async {
                request
                    .probe(ca.as_deref(), options.timeout, sampling)
                    .await
                    .map(ProbeReport::SingleHttp)
            })
        }
        (false, [target, baseline, strategy, ca @ ..]) => {
            let request = ProbeRequest {
                target,
                baseline: parse_listener(baseline)?,
                strategy: parse_listener(strategy)?,
                transport: options.transport,
                get_body: options.get_body,
                ca_pem: None,
            }
            .validate()?;
            let ca = read_ca(ca)?;
            run_until_interrupt(async {
                request
                    .compare(ca.as_deref(), options.timeout, sampling)
                    .await
                    .map(ProbeReport::Http)
            })
        }
        (true, _) => Err(invalid(
            "expected --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]",
        )),
        (false, _) => Err(invalid(
            "expected [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]",
        )),
    }
}

fn run_discord_gateway(
    args: &[String],
    options: ProbeOptions<'_>,
) -> io::Result<Option<ProbeReport>> {
    match (options.single, args) {
        (true, [target, socks, ca @ ..]) => {
            let request = SingleDiscordGatewayProbeRequest {
                target,
                socks: parse_listener(socks)?,
                ca_pem: None,
            }
            .validate()?;
            let ca = read_ca(ca)?;
            run_until_interrupt(async {
                request
                    .probe(ca.as_deref(), options.timeout)
                    .await
                    .map(ProbeReport::SingleDiscordGateway)
            })
        }
        (false, [target, baseline, strategy, ca @ ..]) => {
            let request = DiscordGatewayProbeRequest {
                target,
                baseline: parse_listener(baseline)?,
                strategy: parse_listener(strategy)?,
                ca_pem: None,
            }
            .validate()?;
            let ca = read_ca(ca)?;
            run_until_interrupt(async {
                request
                    .compare(ca.as_deref(), options.timeout)
                    .await
                    .map(ProbeReport::DiscordGateway)
            })
        }
        (true, _) => Err(invalid(
            "expected --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]",
        )),
        (false, _) => Err(invalid(
            "expected --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]",
        )),
    }
}

fn read_ca(paths: &[String]) -> io::Result<Option<Vec<u8>>> {
    match paths {
        [] => Ok(None),
        [path] => crate::config::read_pem_bytes(Path::new(path))
            .map(Some)
            .map_err(|error| {
                io::Error::new(error.kind(), format!("could not read CA PEM: {error}"))
            }),
        _ => Err(invalid("expected at most one CA PEM path")),
    }
}

fn run_until_interrupt<T>(probe: impl Future<Output = io::Result<T>>) -> io::Result<Option<T>> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()?;
    runtime.block_on(async {
        tokio::select! {
            biased;
            // Install the signal listener before polling the probe's first connection.
            _signal = tokio::signal::ctrl_c() => _signal.map(|()| None),
            _result = probe => _result.map(Some),
        }
    })
}

struct ProbeOptions<'a> {
    transport: Transport,
    get_body: bool,
    mode: ProbeMode,
    single: bool,
    timeout: AttemptTimeout,
    expected_body_prefix: Option<&'a [u8]>,
    range: Option<HttpByteRange>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum ProbeMode {
    Http,
    DiscordDiscovery,
    DiscordGateway,
}

fn options(mut args: &[String]) -> io::Result<(ProbeOptions<'_>, &[String])> {
    let mut transport = Transport::Https;
    let mut get_body = false;
    let mut mode = ProbeMode::Http;
    let mut single = false;
    let mut timeout = None;
    let mut expected_body_prefix = None;
    let mut range = None;
    while let Some((flag, rest)) = args.split_first() {
        match flag.as_str() {
            "--http2" if matches!(transport, Transport::Https) => transport = Transport::Http2,
            "--http3" if matches!(transport, Transport::Https) => transport = Transport::Http3,
            "--get" if !get_body => get_body = true,
            "--discord-discovery" if mode == ProbeMode::Http => mode = ProbeMode::DiscordDiscovery,
            "--discord-gateway" if mode == ProbeMode::Http => mode = ProbeMode::DiscordGateway,
            "--single" if !single => single = true,
            "--timeout-ms" if timeout.is_none() => {
                let (value, positional_or_flag) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--timeout-ms requires a decimal integer"))?;
                timeout = Some(parse_timeout(value)?);
                args = positional_or_flag;
                continue;
            }
            "--expect-body-prefix" if expected_body_prefix.is_none() => {
                let (value, positional_or_flag) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--expect-body-prefix requires text"))?;
                expected_body_prefix = Some(value.as_bytes());
                args = positional_or_flag;
                continue;
            }
            "--range" if range.is_none() => {
                let (value, positional_or_flag) = rest
                    .split_first()
                    .ok_or_else(|| invalid("--range requires start-end"))?;
                range = Some(value.parse()?);
                args = positional_or_flag;
                continue;
            }
            flag if flag.starts_with("--") => {
                return Err(invalid("unknown or repeated probe option"));
            }
            _ => break,
        }
        args = rest;
    }
    Ok((
        ProbeOptions {
            transport,
            get_body,
            mode,
            single,
            timeout: timeout.unwrap_or(AttemptTimeout::DEFAULT),
            expected_body_prefix,
            range,
        },
        args,
    ))
}

fn parse_timeout(value: &str) -> io::Result<AttemptTimeout> {
    let millis = value
        .parse::<u64>()
        .ok()
        .filter(|_| value.bytes().all(|byte| byte.is_ascii_digit()))
        .ok_or_else(|| invalid("--timeout-ms requires a decimal integer"))?;
    AttemptTimeout::new(Duration::from_millis(millis))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, message)
}

fn parse_listener(value: &str) -> io::Result<SocketAddr> {
    value
        .parse()
        .map_err(|_| invalid("expected a literal loopback SOCKS address and nonzero port"))
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BrokenOutput {
        fail_on_write: bool,
    }

    impl Write for BrokenOutput {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            if self.fail_on_write {
                Err(io::ErrorKind::BrokenPipe.into())
            } else {
                Ok(buf.len())
            }
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(io::ErrorKind::BrokenPipe.into())
        }
    }

    fn discovery_report(reachable: bool) -> ProbeReport {
        ProbeReport::SingleDiscordDiscovery(SingleDiscordDiscoveryReport {
            transport: "discord_discovery",
            sample: crate::anti_dpi_probe::DiscordDiscoverySample {
                reachable,
                elapsed_ms: 0,
                error: None,
                failed_phase: None,
                failure_reason: None,
                socks_traffic: Default::default(),
            },
        })
    }

    #[test]
    fn probe_report_write_and_flush_errors_use_error_status() {
        for fail_on_write in [true, false] {
            let mut diagnostic = Vec::new();
            let status = write_result(
                Ok(Some(discovery_report(true))),
                BrokenOutput { fail_on_write },
                &mut diagnostic,
            );
            assert_eq!(status, 2);
            assert_eq!(diagnostic, b"Anti-DPI probe: could not write report\n");
        }
    }

    #[test]
    fn probe_status_survives_diagnostic_io_errors() {
        let mut output = Vec::new();
        for fail_on_write in [true, false] {
            let interrupted = write_result(Ok(None), &mut output, BrokenOutput { fail_on_write });
            assert_eq!(interrupted, 130);
            let invalid = write_result(
                Err(invalid("invalid option")),
                &mut output,
                BrokenOutput { fail_on_write },
            );
            assert_eq!(invalid, 2);
        }
        assert!(output.is_empty());
    }

    #[test]
    fn probe_report_preserves_reachability_status_and_json_line() {
        for (reachable, expected_status) in [(true, 0), (false, 1)] {
            let mut output = Vec::new();
            let mut diagnostic = Vec::new();
            let status = write_result(
                Ok(Some(discovery_report(reachable))),
                &mut output,
                &mut diagnostic,
            );
            assert_eq!(status, expected_status);
            assert!(diagnostic.is_empty());
            let json_line = output.strip_suffix(b"\n").unwrap();
            assert!(!json_line.contains(&b'\n'));
            let report: serde_json::Value = serde_json::from_slice(json_line).unwrap();
            assert_eq!(report["sample"]["reachable"], reachable);
        }
    }

    #[test]
    fn probe_ca_rejects_an_oversized_file_without_exposing_its_path() {
        let directory = tempfile::tempdir().unwrap();
        let path = directory.path().join("private-ca.pem");
        std::fs::File::create(&path)
            .unwrap()
            .set_len(crate::config::input::MAX_PEM_BYTES + 1)
            .unwrap();

        let error = read_ca(&[path.into_os_string().into_string().unwrap()]).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "could not read CA PEM: PEM file exceeds 1 MiB"
        );
    }

    #[test]
    fn probe_timeout_and_mode_options_can_appear_in_either_prefix_order() {
        let http = [
            "--get",
            "--timeout-ms",
            "1",
            "--http3",
            "https://example.test",
        ];
        let args = http.map(str::to_owned);
        let (parsed, rest) = options(&args).unwrap();
        assert_eq!(parsed.transport, Transport::Http3);
        assert!(parsed.get_body);
        assert_eq!(rest, &args[4..]);

        for prefix in [
            ["--timeout-ms", "30000", "--discord-discovery"],
            ["--discord-discovery", "--timeout-ms", "30000"],
        ] {
            let args = prefix.map(str::to_owned);
            let (parsed, rest) = options(&args).unwrap();
            assert!(parsed.mode == ProbeMode::DiscordDiscovery);
            assert!(rest.is_empty());
        }
    }

    #[test]
    fn probe_preserves_a_positional_ca_path_starting_with_dashes() {
        let args = [
            "https://example.test",
            "127.0.0.1:1080",
            "127.0.0.1:1081",
            "--test-ca.pem",
        ]
        .map(str::to_owned);
        let (_, positional) = options(&args).unwrap();
        assert_eq!(positional, args.as_slice());
    }

    #[test]
    fn invalid_timeout_and_mode_options_are_rejected_before_io() {
        for case in [
            &["--timeout-ms"][..],
            &["--timeout-ms", "0"],
            &["--timeout-ms", "30001"],
            &["--timeout-ms", "1.5"],
            &["--timeout-ms", "+10"],
            &["--timeout-ms=10"],
            &["--timeout-ms", "1", "--timeout-ms", "2"],
            &["--get", "--discord-discovery"],
            &["--discord-discovery", "--http3"],
            &[
                "--discord-discovery",
                "--http2",
                "127.0.0.1:5000",
                "42",
                "127.0.0.1:1080",
                "127.0.0.1:1081",
            ],
            &["--http2", "--http3"],
            &["--http3", "--http2"],
            &["--http2", "--http2"],
            &["--discord-discovery", "--discord-discovery"],
            &["--expect-body-prefix"],
            &[
                "--get",
                "--expect-body-prefix",
                "x",
                "--expect-body-prefix",
                "y",
            ],
        ] {
            let args: Vec<_> = case.iter().map(|arg| (*arg).to_owned()).collect();
            assert_eq!(run(&args).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn range_option_is_validated_before_ca_io() {
        for flags in [
            &["--range", "0-1"][..],
            &["--get", "--range", "3-1"],
            &["--get", "--range", "0-4096"],
            &["--get", "--range", "0-1", "--range", "2-3"],
            &["--get", "--range", "0-1", "--expect-body-prefix", "long"],
            &["--discord-gateway", "--range", "0-1"],
            &["--discord-discovery", "--range", "0-1"],
        ] {
            let args: Vec<_> = flags
                .iter()
                .copied()
                .chain([
                    "https://example.test/gateway",
                    "127.0.0.1:1080",
                    "127.0.0.1:1081",
                    ".",
                ])
                .map(str::to_owned)
                .collect();
            let error = run(&args).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn discord_gateway_rejects_incompatible_flags_and_urls_before_ca_io() {
        for flags in [
            &["--discord-gateway", "--http2"][..],
            &["--http3", "--discord-gateway"],
            &["--discord-gateway", "--get"],
            &["--discord-gateway", "--expect-body-prefix", "x"],
            &["--discord-gateway", "--discord-discovery"],
            &["--discord-gateway", "--discord-gateway"],
        ] {
            let args: Vec<_> = flags
                .iter()
                .copied()
                .chain([
                    "wss://example.test/gateway",
                    "127.0.0.1:1080",
                    "127.0.0.1:1081",
                    ".",
                ])
                .map(str::to_owned)
                .collect();
            assert_eq!(run(&args).unwrap_err().kind(), io::ErrorKind::InvalidInput);
        }
        for url in [
            "ws://example.test/gateway",
            "wss://user:password@example.test/gateway",
            "wss://example.test/gateway#fragment",
            "wss://example.test:0/gateway",
        ] {
            let args =
                ["--discord-gateway", "--single", url, "127.0.0.1:1080", "."].map(str::to_owned);
            let error = run(&args).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert!(error.to_string().contains("expected a WSS URL"));
        }
    }

    #[test]
    fn body_prefix_option_requires_http_get_and_checks_byte_length_before_ca() {
        let oversized = "x".repeat(4097);
        for (prefix, expected) in [
            (
                &["--expect-body-prefix", "x"][..],
                "an expected HTTP body prefix requires GET",
            ),
            (
                &["--get", "--expect-body-prefix", ""],
                "expected HTTP body prefix must be 1 to 4096 bytes",
            ),
            (
                &["--get", "--expect-body-prefix", oversized.as_str()],
                "expected HTTP body prefix must be 1 to 4096 bytes",
            ),
        ] {
            let args: Vec<_> = prefix
                .iter()
                .copied()
                .chain([
                    "https://example.test",
                    "127.0.0.1:1080",
                    "127.0.0.1:1081",
                    ".",
                ])
                .map(str::to_owned)
                .collect();
            let error = run(&args).unwrap_err();
            assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
            assert_eq!(error.to_string(), expected);
        }

        let args = [
            "--expect-body-prefix",
            "x",
            "--discord-discovery",
            "127.0.0.1:5000",
            "42",
            "127.0.0.1:1080",
            "127.0.0.1:1081",
        ]
        .map(str::to_owned);
        let error = run(&args).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert_eq!(
            error.to_string(),
            "--expect-body-prefix is only valid for HTTP GET probes"
        );
    }

    #[test]
    fn invalid_probe_is_rejected_before_opening_ca_path() {
        let args = [
            "http://example.test",
            "127.0.0.1:1080",
            "127.0.0.1:1081",
            ".",
        ]
        .map(str::to_owned);
        let error = run(&args).unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidInput);
        assert!(
            error
                .to_string()
                .contains("expected an HTTPS URL without credentials or a fragment")
        );
    }
}
