use core::{
    pin::pin,
    task::{Context, Poll, Waker},
};
use std::sync::{Arc, Mutex};

use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Event {
    AcquireCacheLease,
    ConvertCertificatePaths,
    BootstrapRules,
    WireGuard,
    Listeners,
    TunEndpoints,
    Catalog,
    Interception,
    Dns,
    MemoryLimits,
    Advisory,
    Certificates,
    Configure,
    Reporter,
    ReleaseWireGuard,
    ReleaseCertificates,
    ReleaseReporter,
}

#[derive(Debug, PartialEq, Eq)]
enum Error {
    Dns,
    Advisory(DnsMemoryLimits),
}

#[derive(Default)]
struct Candidate {
    listener_pinned: bool,
    quic_cap: Option<usize>,
}

type Trace = Arc<Mutex<Vec<Event>>>;

struct Lease(Trace, Event);

impl Drop for Lease {
    fn drop(&mut self) {
        self.0.lock().unwrap().push(self.1);
    }
}

#[derive(Default)]
struct Effects {
    trace: Trace,
    live_cap: Option<usize>,
    dns_fails: bool,
}

impl Effects {
    fn log(&self, event: Event) {
        self.trace.lock().unwrap().push(event);
    }

    fn lease(&self, acquire: Event, release: Event) -> Lease {
        self.log(acquire);
        Lease(self.trace.clone(), release)
    }

    fn dns(&self) -> Result<u8, Error> {
        self.log(Event::Dns);
        if self.dns_fails {
            Err(Error::Dns)
        } else {
            Ok(7)
        }
    }
}

impl Resources for Effects {
    type Config = Candidate;
    type WireGuard = Lease;
    type Certificates = Lease;
    type Dns = u8;
    type Error = Error;

    async fn prepare_wireguard(&mut self, _: &mut Candidate) -> Result<Lease, Error> {
        Ok(self.lease(Event::WireGuard, Event::ReleaseWireGuard))
    }

    async fn prepare_certificates(&mut self, _: &mut Candidate) -> Result<Lease, Error> {
        Ok(self.lease(Event::Certificates, Event::ReleaseCertificates))
    }
}

impl ProcessCandidate for Effects {
    type TunEndpoints = u8;

    async fn resolve_listener_bindings(&mut self, config: &mut Candidate) -> Result<(), Error> {
        self.log(Event::Listeners);
        config.listener_pinned = true;
        Ok(())
    }

    fn collect_tun_endpoints(&mut self, config: &Candidate) -> u8 {
        self.log(Event::TunEndpoints);
        assert!(config.listener_pinned);
        3
    }

    fn refresh_catalog(&mut self, _: &mut Candidate) -> Result<(), Error> {
        self.log(Event::Catalog);
        Ok(())
    }

    async fn check_interception(&mut self, _: &Candidate) -> Result<(), Error> {
        self.log(Event::Interception);
        Ok(())
    }

    async fn prepare_candidate_dns(
        &mut self,
        _: &mut Candidate,
        endpoints: u8,
    ) -> Result<u8, Error> {
        assert_eq!(endpoints, 3);
        self.dns()
    }

    fn dns_memory_limits(&mut self, config: &Candidate) -> DnsMemoryLimits {
        self.log(Event::MemoryLimits);
        DnsMemoryLimits {
            live: self.live_cap,
            candidate: config.quic_cap,
        }
    }

    fn with_dns_limit_advisory(&mut self, error: Error, limits: DnsMemoryLimits) -> Error {
        self.log(Event::Advisory);
        assert_eq!(error, Error::Dns);
        Error::Advisory(limits)
    }
}

impl MobileInitial for Effects {
    type Reporter = Lease;

    fn configure_own_scope(&mut self, config: &Candidate) -> Result<(), Error> {
        self.log(Event::Configure);
        self.live_cap = config.quic_cap;
        Ok(())
    }

    fn start_reporter(&mut self) -> Lease {
        self.lease(Event::Reporter, Event::ReleaseReporter)
    }

    async fn prepare_mobile_dns(&mut self, config: &mut Candidate) -> Result<u8, Error> {
        assert_eq!(self.live_cap, config.quic_cap);
        self.dns()
    }
}

fn run<F: Future>(future: F) -> F::Output {
    let mut future = pin!(future);
    match future
        .as_mut()
        .poll(&mut Context::from_waker(Waker::noop()))
    {
        Poll::Ready(result) => result,
        Poll::Pending => panic!("all fixture effects complete immediately"),
    }
}

struct SourceEffects {
    events: Vec<Event>,
    retained_lease: bool,
    memory: Vec<u8>,
}

impl CandidateSources for SourceEffects {
    type Configs = Vec<u8>;
    type Memory = Vec<u8>;
    type CacheDirectory = u8;
    type Error = Error;

    fn has_cache_lease(&self) -> bool {
        self.retained_lease
    }

    async fn acquire_cache_lease(&mut self, directory: u8) -> Result<(), Error> {
        assert_eq!(directory, 1);
        self.events.push(Event::AcquireCacheLease);
        Ok(())
    }

    async fn convert_certificate_paths(&mut self, mut configs: Vec<u8>) -> Result<Vec<u8>, Error> {
        self.events.push(Event::ConvertCertificatePaths);
        configs.push(2);
        Ok(configs)
    }

    async fn bootstrap_rules(&mut self, mut configs: Vec<u8>) -> Result<(Vec<u8>, Vec<u8>), Error> {
        self.events.push(Event::BootstrapRules);
        configs.push(3);
        Ok((configs, self.memory.clone()))
    }

    fn has_memory_sources(&self, memory: &Vec<u8>) -> bool {
        !memory.is_empty()
    }
}

#[test]
fn check_embeds_certificates_without_acquiring_cache_or_bootstrapping() {
    let mut effects = SourceEffects {
        events: Vec::new(),
        retained_lease: false,
        memory: vec![4],
    };
    let prepared = run(prepare_candidate_sources(
        &mut effects,
        CandidateMode::Check,
        vec![1],
        Some(1),
    ))
    .unwrap();
    assert_eq!(effects.events, [Event::ConvertCertificatePaths]);
    assert_eq!(prepared.configs, [1, 2]);
    assert!(prepared.snapshot.is_none());
    assert!(prepared.memory.is_empty());
    assert!(prepared.compiler_memory.is_none());
}

#[test]
fn runtime_leases_then_embeds_then_bootstraps_and_supplies_memory_to_compiler() {
    let mut effects = SourceEffects {
        events: Vec::new(),
        retained_lease: false,
        memory: vec![4],
    };
    let prepared = run(prepare_candidate_sources(
        &mut effects,
        CandidateMode::Runtime,
        vec![1],
        Some(1),
    ))
    .unwrap();
    assert_eq!(prepared.configs, [1, 2, 3]);
    assert_eq!(prepared.snapshot, Some(vec![1, 2, 3]));
    assert_eq!(prepared.memory, [4]);
    assert_eq!(prepared.compiler_memory, Some(vec![4]));
    assert_eq!(
        effects.events,
        [
            Event::AcquireCacheLease,
            Event::ConvertCertificatePaths,
            Event::BootstrapRules,
        ]
    );
}

#[test]
fn runtime_keeps_retained_cache_lease_and_passes_even_empty_memory_to_compiler() {
    let mut effects = SourceEffects {
        events: Vec::new(),
        retained_lease: true,
        memory: Vec::new(),
    };
    let prepared = run(prepare_candidate_sources(
        &mut effects,
        CandidateMode::Runtime,
        vec![1],
        Some(1),
    ))
    .unwrap();
    assert_eq!(
        effects.events,
        [Event::ConvertCertificatePaths, Event::BootstrapRules]
    );
    assert!(prepared.snapshot.is_none());
    assert_eq!(prepared.compiler_memory, Some(Vec::new()));
}

const PROCESS_DNS_PREFIX: [Event; 6] = [
    Event::WireGuard,
    Event::Listeners,
    Event::TunEndpoints,
    Event::Catalog,
    Event::Interception,
    Event::Dns,
];

#[test]
fn process_prepares_candidate_without_changing_live_admission() {
    let mut effects = Effects {
        live_cap: Some(32),
        ..Effects::default()
    };
    let mut config = Candidate {
        quic_cap: Some(64),
        ..Candidate::default()
    };
    let prepared = run(prepare_process(&mut effects, &mut config)).unwrap();
    assert_eq!(prepared.dns, 7);
    assert_eq!(effects.live_cap, Some(32));
    let trace = effects.trace.lock().unwrap();
    assert_eq!(
        trace.as_slice(),
        &[PROCESS_DNS_PREFIX.as_slice(), &[Event::Certificates]].concat()
    );
}

#[test]
fn process_dns_failure_releases_wireguard_and_adds_only_a_live_cap_advisory() {
    let cases = [
        (
            None,
            Error::Dns,
            &[Event::MemoryLimits, Event::ReleaseWireGuard][..],
        ),
        (
            Some(64),
            Error::Advisory(DnsMemoryLimits {
                live: None,
                candidate: Some(64),
            }),
            &[
                Event::MemoryLimits,
                Event::Advisory,
                Event::ReleaseWireGuard,
            ][..],
        ),
    ];
    for (quic_cap, expected, tail) in cases {
        let mut effects = Effects {
            dns_fails: true,
            ..Effects::default()
        };
        let mut config = Candidate {
            quic_cap,
            ..Candidate::default()
        };
        assert_eq!(
            run(prepare_process(&mut effects, &mut config)).err(),
            Some(expected)
        );
        assert_eq!(
            effects.trace.lock().unwrap().as_slice(),
            &[PROCESS_DNS_PREFIX.as_slice(), tail].concat()
        );
    }
}

#[test]
fn mobile_dns_failure_drops_reporter_before_wireguard_and_certificates() {
    let mut effects = Effects {
        dns_fails: true,
        ..Effects::default()
    };
    let mut config = Candidate {
        quic_cap: Some(64),
        ..Candidate::default()
    };
    assert_eq!(
        run(prepare_mobile(&mut effects, &mut config)).err(),
        Some(Error::Dns)
    );
    assert_eq!(
        effects.trace.lock().unwrap().as_slice(),
        [
            Event::Certificates,
            Event::WireGuard,
            Event::Configure,
            Event::Reporter,
            Event::Dns,
            Event::ReleaseReporter,
            Event::ReleaseWireGuard,
            Event::ReleaseCertificates,
        ]
    );
}
