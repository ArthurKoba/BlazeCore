use aws_lc_rs::rand::{SecureRandom, SystemRandom};
use base64::engine::{Engine as _, general_purpose::STANDARD};
use log::debug;
use std::sync::Arc;
use std::time::Instant;
use tokio::runtime::Builder;

use crate::reality::generate_keypair;
use crate::shadowsocks::ShadowsocksCipher;
use crate::thread_util::WorkerCount;
use crate::{logging, process, uuid_util};

mod anti_dpi_probe;
mod outbound_capabilities;
mod tendns_generator;

fn print_usage_and_exit(arg0: String) -> ! {
    eprintln!("{arg0} [OPTIONS] <config.yaml> [config.yaml...]");
    eprintln!();
    eprintln!("OPTIONS:");
    eprintln!("    -t, --threads NUM    Set the number of worker threads (default: CPU count)");
    eprintln!(
        "    -l, --log-file PATH  Log to file (repeatable; \"-\" means stderr; default: stderr)"
    );
    eprintln!(
        "    -d, --dry-run        Validate config and certificates without starting listeners"
    );
    eprintln!("    --no-reload          Disable automatic config reloading on file changes");
    #[cfg(unix)]
    eprintln!("    --inherit-tun-fd FD  Take an inherited TUN descriptor (standalone, repeatable)");
    eprintln!(
        "    global_settings.reload_grace_secs sets the TCP reload drain deadline (default: 300)"
    );
    eprintln!("    QUIC connections disconnect immediately on reload.");
    eprintln!("    -V                   Print the short version and exit");
    eprintln!("    --version            Print version, target, and compiler and exit");
    eprintln!();
    eprintln!("RESOURCE LIMITS:");
    eprintln!("    Optional YAML entry: - global_settings: {{ max_connections: 1024 }}");
    eprintln!(
        "    Admission is unlimited unless configured. Only one global_settings entry is allowed."
    );
    eprintln!();
    eprintln!("COMMANDS:");
    eprintln!("    check <config.yaml>                            Validate configuration and exit");
    eprintln!("    version                                        Print version information");
    eprintln!("    outbound-capabilities                          Print outbound support as JSON");
    eprintln!(
        "    probe-anti-dpi [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <baseline-socks> <strategy-socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <baseline-socks> <strategy-socks>"
    );
    eprintln!(
        "    probe-anti-dpi --single [--http2 | --http3] [--get [--expect-body-prefix <text>] [--range <start>-<end>]] [--timeout-ms <ms>] <https-url> <socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi --single [--timeout-ms <ms>] --discord-discovery <ip:port> <ssrc> <socks>"
    );
    eprintln!(
        "    probe-anti-dpi --discord-gateway [--timeout-ms <ms>] <wss-url> <baseline-socks> <strategy-socks> [ca-pem]"
    );
    eprintln!(
        "    probe-anti-dpi --discord-gateway --single [--timeout-ms <ms>] <wss-url> <socks> [ca-pem]"
    );
    #[cfg(windows)]
    eprintln!(
        "    windows-tun-service <operator SID>              Run the Windows TUN service under SCM"
    );
    #[cfg(target_os = "linux")]
    eprintln!(
        "    cleanup-tun                                    Recover owned managed-TUN state in this network namespace"
    );
    eprintln!("    SIGHUP reloads configuration even with --no-reload.");
    eprintln!("    SIGINT/SIGTERM stop listeners and exit without waiting for TCP reload drains.");
    eprintln!(
        "    generate-reality-keypair                       Generate a new Reality X25519 keypair"
    );
    eprintln!("    generate-shadowsocks-2022-password <cipher>    Generate a Shadowsocks password");
    eprintln!(
        "    generate-reality-mldsa65-keypair                Generate optional REALITY ML-DSA-65 keys"
    );
    eprintln!(
        "    generate-vless-user-id                         Generate a random VLESS/VMESS user ID (UUID v4)"
    );
    eprintln!(
        "    generate-vless-encryption [options]             Generate matched VLESS encryption credentials"
    );
    eprintln!("      --auth x25519|mlkem768 (repeatable), --mode native|xorpub|random");
    eprintln!("      --rtt 0rtt|1rtt, --lifetime 600s|N-Ms|0s");
    eprintln!(
        "    generate-tendns-txt [options]                  Generate an encrypted tendns TXT value"
    );
    eprintln!("      --name OWNER, --entry LABEL:TYPE:VALUE (repeatable), --valid-for-secs N");
    eprintln!("      Reads the discovery key from TENDNS_KEY; default validity: 86400 seconds");
    std::process::exit(1);
}

pub fn main() {
    #[cfg(windows)]
    if let Some(status) = windows_service_command() {
        std::process::exit(status);
    }
    std::process::exit(run(
        #[cfg(unix)]
        false,
    ));
}

/// Standalone Unix binary entry point.
///
/// # Safety
///
/// The launcher must transfer exclusive ownership of each descriptor named by
/// `--inherit-tun-fd`. Run at process entry before installing any owners or
/// creating other descriptors or threads.
#[cfg(unix)]
#[doc(hidden)]
pub unsafe fn standalone_main() {
    std::process::exit(run(true));
}

#[cfg(windows)]
fn windows_service_command() -> Option<i32> {
    let mut args = std::env::args().skip(1);
    let command = args.next()?;
    let runner = match command.as_str() {
        "windows-tun-service" => crate::desktop::run_tun_service,
        "windows-native-guard-service" => crate::desktop::run_native_guard_service,
        _ => return None,
    };
    let (Some(sid), None) = (args.next(), args.next()) else {
        eprintln!("{command} expects one Windows operator SID");
        return Some(1);
    };
    Some(match runner(&sid) {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("{command}: {error}");
            1
        }
    })
}

struct FileLogShutdownGuard {
    writers: Vec<Arc<logging::FileLogWriter>>,
}

impl Drop for FileLogShutdownGuard {
    fn drop(&mut self) {
        let deadline = Instant::now() + logging::FILE_LOG_FLUSH_TIMEOUT;
        for writer in &self.writers {
            let _ = writer.shutdown_timeout(deadline.saturating_duration_since(Instant::now()));
        }
    }
}

struct Options {
    arg0: String,
    args: Vec<String>,
    num_threads: usize,
    dry_run: bool,
    no_reload: bool,
    log_files: Vec<String>,
    #[cfg(unix)]
    inherited_tun_fds: Vec<std::os::fd::RawFd>,
}

fn parse_options(
    arg0: String,
    mut args: Vec<String>,
    #[cfg(unix)] standalone: bool,
) -> Option<Options> {
    if args.first().is_some_and(|arg| arg == "check") {
        args[0] = "--dry-run".into();
    } else if args.first().is_some_and(|arg| arg == "version") {
        args[0] = "--version".into();
    }
    let mut num_threads = 0usize;
    let mut dry_run = false;
    let mut no_reload = false;
    let mut log_files: Vec<String> = Vec::new();
    #[cfg(unix)]
    let mut inherited_tun_fds = Vec::new();

    while !args.is_empty() && args[0].starts_with("-") {
        match args.remove(0).as_str() {
            "--threads" | "-t" => {
                if args.is_empty() {
                    eprintln!("Missing threads argument.");
                    print_usage_and_exit(arg0);
                }
                num_threads = match args.remove(0).parse::<usize>() {
                    Ok(n) => n,
                    Err(e) => {
                        eprintln!("Invalid thread count: {e}");
                        print_usage_and_exit(arg0);
                    }
                };
            }
            "--log-file" | "-l" => {
                if args.is_empty() {
                    eprintln!("Missing log-file argument.");
                    print_usage_and_exit(arg0);
                }
                log_files.push(args.remove(0));
            }
            #[cfg(unix)]
            "--inherit-tun-fd" => {
                if let Err(error) =
                    take_inherit_tun_option(&mut args, &mut inherited_tun_fds, standalone)
                {
                    eprintln!("{error}");
                    print_usage_and_exit(arg0);
                }
            }
            "--dry-run" | "-d" => dry_run = true,
            "--no-reload" => no_reload = true,
            "-V" => {
                println!("BlazeCore {}", env!("BLAZECORE_VERSION"));
                return None;
            }
            "--version" => {
                println!("BlazeCore {}", env!("BLAZECORE_VERSION"));
                println!("target: {}", env!("BLAZECORE_TARGET"));
                println!("compiler: {}", env!("BLAZECORE_COMPILER"));
                return None;
            }
            other => {
                eprintln!("Invalid argument: {other}");
                print_usage_and_exit(arg0);
            }
        }
    }
    Some(Options {
        arg0,
        args,
        num_threads,
        dry_run,
        no_reload,
        log_files,
        #[cfg(unix)]
        inherited_tun_fds,
    })
}

#[cfg(unix)]
fn take_inherit_tun_option(
    args: &mut Vec<String>,
    declared: &mut Vec<std::os::fd::RawFd>,
    standalone: bool,
) -> Result<(), String> {
    if !standalone {
        return Err("--inherit-tun-fd is only available in the standalone executable".into());
    }
    let fd = args
        .first()
        .and_then(|arg| arg.parse::<std::os::fd::RawFd>().ok())
        .ok_or_else(|| "--inherit-tun-fd requires a nonnegative descriptor number".to_owned())?;
    if fd < 0 || matches!(fd, 1 | 2) {
        return Err(format!("Cannot take descriptor {fd} with --inherit-tun-fd"));
    }
    if declared.contains(&fd) {
        return Err(format!("Duplicate --inherit-tun-fd descriptor {fd}"));
    }
    args.remove(0);
    declared.push(fd);
    Ok(())
}

#[cfg(unix)]
fn claim_inherited_tun_fds(options: &Options) -> std::io::Result<process::InheritedTunFds> {
    use std::io;
    use std::os::fd::{FromRawFd, OwnedFd};
    let mut inherited = process::InheritedTunFds::default();
    if options.dry_run && !options.inherited_tun_fds.is_empty() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "--inherit-tun-fd requires a running configuration",
        ));
    }
    for &fd in &options.inherited_tun_fds {
        // F_GETFD checks availability. The standalone launch contract supplies ownership.
        let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
        if flags < 0 {
            return Err(io::Error::last_os_error());
        }
        if flags & libc::FD_CLOEXEC != 0 {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("TUN descriptor {fd} was not inherited"),
            ));
        }
        if unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
            return Err(io::Error::last_os_error());
        }
        inherited.insert(fd, unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Ok(inherited)
}

fn initialize_logging(log_files: &[String]) -> Result<FileLogShutdownGuard, ()> {
    let directives = logging::resolve_directives();
    let mut writers: Vec<Box<dyn logging::LogWriter>> = Vec::new();
    let mut file_log_guard = FileLogShutdownGuard {
        writers: Vec::new(),
    };
    writers.push(Box::new(crate::control::logs::Writer));

    if log_files.is_empty() || log_files.iter().any(|p| p == "-") {
        writers.push(Box::new(logging::StderrWriter));
    }
    for path in log_files {
        if path == "-" {
            continue;
        }
        match logging::FileLogWriter::new(path) {
            Ok(writer) => {
                let writer = Arc::new(writer);
                file_log_guard.writers.push(writer.clone());
                writers.push(Box::new(writer));
            }
            Err(e) => {
                eprintln!("Failed to open log file {path}: {e}");
                return Err(());
            }
        }
    }

    if let Err(error) = logging::init_multi_logger(writers, directives) {
        eprintln!("Failed to initialize logger: {error}");
        return Err(());
    }
    Ok(file_log_guard)
}

fn run_generator(args: &[String], arg0: &str) -> Option<i32> {
    if args.first().is_some_and(|s| s == "generate-tendns-txt") {
        match tendns_generator::generate(&args[1..]) {
            Ok(txt) => println!("{txt}"),
            Err(error) => {
                eprintln!("Tendns TXT generation failed: {error:#}");
                return Some(1);
            }
        }
        return Some(0);
    }

    if args
        .first()
        .is_some_and(|s| s == "generate-vless-encryption")
    {
        match crate::vless::encryption::generator::generate(&args[1..]) {
            Ok((encryption, decryption)) => {
                println!("encryption: {encryption}");
                println!("decryption: {}", *decryption);
            }
            Err(error) => {
                eprintln!("VLESS encryption generation failed: {error}");
                return Some(1);
            }
        }
        return Some(0);
    }

    if args.iter().any(|s| s == "generate-reality-mldsa65-keypair") {
        match crate::reality::generate_mldsa65_keypair() {
            Ok((seed, verify)) => {
                println!("mldsa65_seed: {seed}");
                println!("mldsa65_verify: {verify}");
            }
            Err(error) => {
                eprintln!("ML-DSA-65 key generation failed: {error}");
                return Some(1);
            }
        }
        return Some(0);
    }

    if args.iter().any(|s| s == "generate-reality-keypair") {
        let (private_key, public_key) = generate_keypair().unwrap();
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("REALITY private key: {}", private_key);
        println!("REALITY public key: {}", public_key);
        println!(
            "--------------------------------------------------------------------------------"
        );
        return Some(0);
    }

    if let Some(pos) = args
        .iter()
        .position(|s| s == "generate-shadowsocks-2022-password")
    {
        return Some(generate_shadowsocks_password(
            args.get(pos + 1).map(String::as_str),
            arg0,
        ));
    }

    if args.iter().any(|s| s == "generate-vless-user-id") {
        let uuid = uuid_util::generate_uuid();
        println!(
            "--------------------------------------------------------------------------------"
        );
        println!("VLESS/VMESS User ID: {}", uuid);
        println!(
            "--------------------------------------------------------------------------------"
        );
        return Some(0);
    }
    None
}

fn generate_shadowsocks_password(cipher: Option<&str>, arg0: &str) -> i32 {
    let Some(cipher) = cipher else {
        eprintln!("Usage: {arg0} generate-shadowsocks-2022-password <cipher>");
        print_shadowsocks_ciphers();
        return 1;
    };
    let Some(base_cipher) = cipher.strip_prefix("2022-blake3-") else {
        eprintln!("Password generation is only necessary for shadowsocks 2022 ciphers.");
        return 1;
    };
    let Ok(settings) = ShadowsocksCipher::try_from(base_cipher) else {
        eprintln!("Unknown cipher: {cipher}");
        print_shadowsocks_ciphers();
        return 1;
    };
    let rng = SystemRandom::new();
    let mut key_bytes = vec![0u8; settings.key_len()];
    rng.fill(&mut key_bytes).expect("RNG failed");
    let password = STANDARD.encode(&key_bytes);
    println!("--------------------------------------------------------------------------------");
    println!("Cipher: {cipher}");
    println!("Password: {password}");
    println!("--------------------------------------------------------------------------------");
    0
}

fn print_shadowsocks_ciphers() {
    eprintln!("Supported shadowsocks 2022 ciphers:");
    eprintln!("  2022-blake3-aes-128-gcm");
    eprintln!("  2022-blake3-aes-256-gcm");
    eprintln!("  2022-blake3-chacha20-poly1305");
}

fn run(#[cfg(unix)] standalone: bool) -> i32 {
    let mut argv = std::env::args();
    let arg0 = argv.next().unwrap();
    let args: Vec<_> = argv.collect();
    if let Some(status) = outbound_capabilities::command(&args) {
        return status;
    }
    let Some(options) = parse_options(
        arg0,
        args,
        #[cfg(unix)]
        standalone,
    ) else {
        return 0;
    };
    #[cfg(unix)]
    let inherited_tun_fds = match claim_inherited_tun_fds(&options) {
        Ok(fds) => fds,
        Err(error) => {
            eprintln!("Failed to take inherited TUN descriptors: {error}");
            return 1;
        }
    };
    #[cfg(not(unix))]
    let inherited_tun_fds = process::InheritedTunFds::default();
    let Ok(_file_logs) = initialize_logging(&options.log_files) else {
        return 1;
    };
    if let Some(status) = anti_dpi_probe::command(&options.args, options.dry_run) {
        return status;
    }
    if let Some(status) = run_generator(&options.args, &options.arg0) {
        return status;
    }
    run_process(
        options.args,
        options.num_threads,
        options.dry_run,
        options.no_reload,
        inherited_tun_fds,
    )
}

fn run_process(
    mut args: Vec<String>,
    mut num_threads: usize,
    dry_run: bool,
    no_reload: bool,
    inherited_tun_fds: process::InheritedTunFds,
) -> i32 {
    if args.is_empty() {
        println!("No config specified, assuming loading from file config.blazecore.yaml");
        args.push("config.blazecore.yaml".to_string())
    }

    if dry_run {
        println!("Starting dry run.");
    }

    if num_threads == 0 {
        num_threads = std::cmp::max(
            2,
            std::thread::available_parallelism()
                .map(|n| n.get())
                .unwrap_or(1),
        );
        debug!("Runtime threads: {num_threads}");
    } else {
        println!("Using custom thread count ({num_threads})");
    }

    let workers = WorkerCount::new(num_threads);
    let mut builder = if workers.get() == 1 {
        Builder::new_current_thread()
    } else {
        let mut mt = Builder::new_multi_thread();
        mt.worker_threads(workers.get());
        mt
    };

    let runtime = builder
        .enable_io()
        .enable_time()
        .build()
        .expect("Could not build tokio runtime");

    let result = runtime.block_on(async {
        #[cfg(target_os = "linux")]
        if !dry_run && args.len() == 1 && args[0] == "cleanup-tun" {
            return crate::desktop::cleanup().await;
        }
        let browser = crate::xhttp::browser::Dialer::from_environment(dry_run).await?;
        process::run_with_inherited_tun(
            args,
            dry_run,
            no_reload,
            workers,
            browser,
            inherited_tun_fds,
        )
        .await
    });
    let code = match result {
        Ok(()) => 0,
        Err(error) => {
            eprintln!("blazecore: {error}");
            1
        }
    };
    runtime.shutdown_timeout(std::time::Duration::from_secs(5));
    code
}
