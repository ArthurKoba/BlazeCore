use core::num::{NonZeroU8, NonZeroU16, NonZeroU32};
use core::ops::Range;

/// The strategy fixed for an outbound connection.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Strategy {
    Stream(StreamStrategy),
    HttpHostCase(HttpHostCase),
    TcpPipeline {
        prepare: TcpPreparation,
        write: TcpWritePlan,
    },
    Datagram(DatagramStrategy),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DatagramStrategy {
    QuicInitialRepeat(QuicRepeatBudget),
    QuicInitialReorder(QuicReorderBudget),
    DiscordDiscoveryRepeat(OneShotRepeatBudget),
    DtlsClientHelloRepeat(DtlsRepeatBudget),
    StunBindingRepeat(OneShotRepeatBudget),
    UdpInitialRepeat(QuicRepeatBudget),
    WireguardInitiationRepeat(OneShotRepeatBudget),
}

impl DatagramStrategy {
    pub fn quic_repeat_budget(self) -> Option<QuicRepeatBudget> {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => Some(budget),
            Self::DiscordDiscoveryRepeat(_)
            | Self::DtlsClientHelloRepeat(_)
            | Self::StunBindingRepeat(_)
            | Self::WireguardInitiationRepeat(_)
            | Self::QuicInitialReorder(_) => None,
        }
    }

    /// Copy budget for repeat strategies. Reordering has no copy budget and does not use this value.
    pub fn repeat_copies(self) -> RepeatCopies {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => budget.copies,
            Self::DtlsClientHelloRepeat(budget) => budget.one_shot().copies,
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => budget.copies,
            Self::QuicInitialReorder(_) => RepeatCopies::One,
        }
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        match self {
            Self::QuicInitialRepeat(budget) | Self::UdpInitialRepeat(budget) => {
                budget.repeat_delay()
            }
            Self::DtlsClientHelloRepeat(budget) => budget.one_shot().repeat_delay(),
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => budget.repeat_delay(),
            Self::QuicInitialReorder(_) => None,
        }
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.quic_repeat_budget()
            .and_then(QuicRepeatBudget::repeat_hop_limit)
            .or_else(|| {
                self.one_shot_budget()
                    .and_then(OneShotRepeatBudget::repeat_hop_limit)
            })
    }

    pub fn one_shot_budget(self) -> Option<OneShotRepeatBudget> {
        match self {
            Self::DtlsClientHelloRepeat(budget) => Some(budget.one_shot()),
            Self::DiscordDiscoveryRepeat(budget)
            | Self::StunBindingRepeat(budget)
            | Self::WireguardInitiationRepeat(budget) => Some(budget),
            Self::QuicInitialRepeat(_)
            | Self::UdpInitialRepeat(_)
            | Self::QuicInitialReorder(_) => None,
        }
    }
}

/// Limits on holding the original datagrams of a QUIC Initial flight.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicReorderBudget {
    hold_ms: u8,
    max_initial_datagrams: u8,
    initial_order: Option<[u8; QuicReorderBudget::MAX_INITIAL_DATAGRAMS as usize]>,
    inter_send_delay_ms: Option<NonZeroU8>,
}

impl QuicReorderBudget {
    pub const MIN_HOLD_MS: u8 = 1;
    pub const MAX_HOLD_MS: u8 = 100;
    pub const DEFAULT_HOLD_MS: u8 = 20;
    pub const MIN_INITIAL_DATAGRAMS: u8 = 2;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const DEFAULT_INITIAL_DATAGRAMS: u8 = 2;
    pub const MIN_INTER_SEND_DELAY_MS: u8 = 1;
    pub const MAX_INTER_SEND_DELAY_MS: u8 = 50;

    pub fn new(hold_ms: u8) -> Option<Self> {
        (Self::MIN_HOLD_MS..=Self::MAX_HOLD_MS)
            .contains(&hold_ms)
            .then_some(Self {
                hold_ms,
                ..Self::default()
            })
    }

    pub fn with_max_initial_datagrams(self, max_initial_datagrams: u8) -> Option<Self> {
        let valid_count = (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams);
        let valid_order =
            self.initial_order.is_none() || self.max_initial_datagrams == max_initial_datagrams;
        (valid_count && valid_order).then_some(Self {
            max_initial_datagrams,
            ..self
        })
    }

    pub fn with_initial_order(self, positions: &[u8]) -> Option<Self> {
        let count = self.max_initial_datagrams;
        if positions.len() != usize::from(count)
            || !(1..=count).all(|position| positions.contains(&position))
        {
            return None;
        }
        let mut order = [0; Self::MAX_INITIAL_DATAGRAMS as usize];
        order[..positions.len()].copy_from_slice(positions);
        Some(Self {
            initial_order: Some(order),
            ..self
        })
    }

    pub fn initial_order(&self) -> Option<&[u8]> {
        self.initial_order
            .as_ref()
            .map(|order| &order[..usize::from(self.max_initial_datagrams)])
    }

    pub fn with_inter_send_delay_ms(self, delay_ms: u8) -> Option<Self> {
        let delay = NonZeroU8::new(delay_ms)
            .filter(|delay| delay.get() <= Self::MAX_INTER_SEND_DELAY_MS)?;
        Some(Self {
            inter_send_delay_ms: Some(delay),
            ..self
        })
    }

    pub fn inter_send_delay_ms(self) -> Option<u8> {
        self.inter_send_delay_ms.map(NonZeroU8::get)
    }

    pub const fn hold_ms(self) -> u8 {
        self.hold_ms
    }

    pub const fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }
}

impl Default for QuicReorderBudget {
    fn default() -> Self {
        Self {
            hold_ms: Self::DEFAULT_HOLD_MS,
            max_initial_datagrams: Self::DEFAULT_INITIAL_DATAGRAMS,
            initial_order: None,
            inter_send_delay_ms: None,
        }
    }
}

/// Copy count and optional pacing for an eligible first datagram.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct OneShotRepeatBudget {
    copies: RepeatCopies,
    delay: Option<RepeatDelay>,
    window_ms: Option<NonZeroU16>,
    payload_limit: Option<RepeatPayloadLimit>,
    hop_limit: Option<NonZeroU8>,
}

impl OneShotRepeatBudget {
    pub fn new(copies: RepeatCopies) -> Self {
        Self {
            copies,
            delay: None,
            window_ms: None,
            payload_limit: None,
            hop_limit: None,
        }
    }

    pub fn with_repeat_delay(mut self, delay: RepeatDelay) -> Self {
        self.delay = Some(delay);
        self
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        self.delay
    }

    pub fn with_repeat_hop_limit(mut self, hop_limit: NonZeroU8) -> Self {
        self.hop_limit = Some(hop_limit);
        self
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.hop_limit
    }

    pub fn with_repeat_window_ms(mut self, ms: u16) -> Option<Self> {
        self.window_ms = Some(repeat_window_limit(ms)?);
        Some(self)
    }

    pub fn repeat_window_ms(self) -> Option<u16> {
        self.window_ms.map(NonZeroU16::get)
    }

    pub fn effective_window_ms(self) -> Option<u16> {
        self.repeat_window_ms()
            .or_else(|| self.delay.map(|_| QuicRepeatBudget::MAX_REPEAT_WINDOW_MS))
    }

    pub fn with_max_repeat_payload_bytes(mut self, limit: RepeatPayloadLimit) -> Self {
        self.payload_limit = Some(limit);
        self
    }

    pub fn max_repeat_payload_bytes(self) -> Option<RepeatPayloadLimit> {
        self.payload_limit
    }
}

impl From<RepeatCopies> for OneShotRepeatBudget {
    fn from(copies: RepeatCopies) -> Self {
        Self::new(copies)
    }
}

/// Copy limits for the first DTLS ClientHello and its optional response to HelloVerifyRequest.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DtlsRepeatBudget {
    repeat: OneShotRepeatBudget,
    max_initial_datagrams: u8,
    repeat_after_cookie: bool,
}

impl DtlsRepeatBudget {
    pub const MIN_INITIAL_DATAGRAMS: u8 = 1;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const DEFAULT_INITIAL_DATAGRAMS: u8 = 1;
    pub const DEFAULT_FLIGHT_WINDOW_MS: u16 = QuicRepeatBudget::MAX_REPEAT_WINDOW_MS;

    pub fn new(repeat: OneShotRepeatBudget, max_initial_datagrams: u8) -> Option<Self> {
        (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams)
            .then_some(Self {
                repeat,
                max_initial_datagrams,
                repeat_after_cookie: false,
            })
    }

    pub fn single(repeat: OneShotRepeatBudget) -> Self {
        Self {
            repeat,
            max_initial_datagrams: Self::DEFAULT_INITIAL_DATAGRAMS,
            repeat_after_cookie: false,
        }
    }

    pub fn one_shot(self) -> OneShotRepeatBudget {
        self.repeat
    }

    pub fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }

    pub fn with_repeat_after_cookie(mut self, enabled: bool) -> Self {
        self.repeat_after_cookie = enabled;
        self
    }

    pub fn repeat_after_cookie(self) -> bool {
        self.repeat_after_cookie
    }

    pub fn tracks_flight(self) -> bool {
        self.repeat_after_cookie || self.max_initial_datagrams > Self::DEFAULT_INITIAL_DATAGRAMS
    }

    pub fn effective_window_ms(self) -> Option<u16> {
        self.repeat.effective_window_ms().or_else(|| {
            self.tracks_flight()
                .then_some(Self::DEFAULT_FLIGHT_WINDOW_MS)
        })
    }
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
#[repr(u8)]
pub enum RepeatCopies {
    #[default]
    One = 1,
    Two = 2,
}

impl RepeatCopies {
    pub const MIN: u8 = Self::One as u8;
    pub const MAX: u8 = Self::Two as u8;

    pub fn new(copies: u8) -> Option<Self> {
        match copies {
            Self::MIN => Some(Self::One),
            Self::MAX => Some(Self::Two),
            _ => None,
        }
    }

    pub fn get(self) -> u8 {
        self as u8
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct QuicRepeatBudget {
    max_initial_datagrams: u8,
    repeat_window_ms: u16,
    copies: RepeatCopies,
    repeat_delay: Option<RepeatDelay>,
    max_repeat_payload_bytes: Option<RepeatPayloadLimit>,
    repeat_hop_limit: Option<NonZeroU8>,
}

impl QuicRepeatBudget {
    pub const MIN_INITIAL_DATAGRAMS: u8 = 1;
    pub const MAX_INITIAL_DATAGRAMS: u8 = 4;
    pub const MIN_REPEAT_WINDOW_MS: u16 = 1;
    pub const MAX_REPEAT_WINDOW_MS: u16 = 300;

    pub fn new(max_initial_datagrams: u8, repeat_window_ms: u16) -> Option<Self> {
        let repeat_window_ms = repeat_window_limit(repeat_window_ms)?.get();
        (Self::MIN_INITIAL_DATAGRAMS..=Self::MAX_INITIAL_DATAGRAMS)
            .contains(&max_initial_datagrams)
            .then_some(Self {
                max_initial_datagrams,
                repeat_window_ms,
                copies: RepeatCopies::default(),
                repeat_delay: None,
                max_repeat_payload_bytes: None,
                repeat_hop_limit: None,
            })
    }

    pub fn with_copies(mut self, copies: RepeatCopies) -> Self {
        self.copies = copies;
        self
    }

    pub fn with_repeat_delay(mut self, delay: RepeatDelay) -> Self {
        self.repeat_delay = Some(delay);
        self
    }

    pub fn repeat_delay(self) -> Option<RepeatDelay> {
        self.repeat_delay
    }

    pub fn with_repeat_hop_limit(mut self, hop_limit: NonZeroU8) -> Self {
        self.repeat_hop_limit = Some(hop_limit);
        self
    }

    pub fn repeat_hop_limit(self) -> Option<NonZeroU8> {
        self.repeat_hop_limit
    }

    pub fn with_max_repeat_payload_bytes(mut self, limit: RepeatPayloadLimit) -> Self {
        self.max_repeat_payload_bytes = Some(limit);
        self
    }

    pub fn max_repeat_payload_bytes(self) -> Option<RepeatPayloadLimit> {
        self.max_repeat_payload_bytes
    }

    pub fn max_initial_datagrams(self) -> u8 {
        self.max_initial_datagrams
    }

    pub fn repeat_window_ms(self) -> u16 {
        self.repeat_window_ms
    }
}

fn repeat_window_limit(ms: u16) -> Option<NonZeroU16> {
    NonZeroU16::new(ms).filter(|ms| ms.get() <= QuicRepeatBudget::MAX_REPEAT_WINDOW_MS)
}

impl Default for QuicRepeatBudget {
    fn default() -> Self {
        Self {
            max_initial_datagrams: Self::MAX_INITIAL_DATAGRAMS,
            repeat_window_ms: Self::MAX_REPEAT_WINDOW_MS,
            copies: RepeatCopies::default(),
            repeat_delay: None,
            max_repeat_payload_bytes: None,
            repeat_hop_limit: None,
        }
    }
}

/// Minimum delay between an original or optional repeat and the next copy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatDelay(NonZeroU8);

impl RepeatDelay {
    pub const MIN_MS: u8 = NonZeroU8::MIN.get();
    pub const MAX_MS: u8 = 100;

    pub fn from_millis(ms: u8) -> Option<Self> {
        NonZeroU8::new(ms)
            .filter(|ms| ms.get() <= Self::MAX_MS)
            .map(Self)
    }

    pub const fn as_millis(self) -> u8 {
        self.0.get()
    }
}

/// Byte budget for optional copies accepted by the socket.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RepeatPayloadLimit(NonZeroU32);

impl RepeatPayloadLimit {
    pub const MIN_BYTES: u32 = NonZeroU32::MIN.get();
    // At most four 4096-byte Initial datagrams can be copied twice.
    pub const MAX_BYTES: u32 = 32 * 1024;

    pub fn from_bytes(bytes: u32) -> Option<Self> {
        NonZeroU32::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub const fn as_bytes(self) -> u32 {
        self.0.get()
    }
}

/// Canonical strategy identifier shared by configuration discovery and diagnostics.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StrategyKind {
    HttpHostCase,
    TcpClientHelloChunk,
    TcpHostnameSplit,
    TcpPipeline,
    TcpWriteSplit,
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion,
    TlsRecordSplit,
    DiscordDiscoveryRepeat,
    DtlsClientHelloRepeat,
    QuicInitialReorder,
    QuicInitialRepeat,
    StunBindingRepeat,
    UdpInitialRepeat,
    WireguardInitiationRepeat,
}

impl StrategyKind {
    pub const TCP: &[Self] = &[
        Self::HttpHostCase,
        Self::TcpClientHelloChunk,
        Self::TcpHostnameSplit,
        Self::TcpPipeline,
        Self::TcpWriteSplit,
        Self::TlsClientHelloCoalesce,
        Self::TlsClientHelloRecordVersion,
        Self::TlsRecordSplit,
    ];
    pub const UDP: &[Self] = &[
        Self::DiscordDiscoveryRepeat,
        Self::DtlsClientHelloRepeat,
        Self::QuicInitialReorder,
        Self::QuicInitialRepeat,
        Self::StunBindingRepeat,
        Self::UdpInitialRepeat,
        Self::WireguardInitiationRepeat,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::HttpHostCase => "http_host_case",
            Self::TcpClientHelloChunk => "tcp_client_hello_chunk",
            Self::TcpHostnameSplit => "tcp_hostname_split",
            Self::TcpPipeline => "tcp_pipeline",
            Self::TcpWriteSplit => "tcp_write_split",
            Self::TlsClientHelloCoalesce => "tls_client_hello_coalesce",
            Self::TlsClientHelloRecordVersion => "tls_client_hello_record_version",
            Self::TlsRecordSplit => "tls_record_split",
            Self::DiscordDiscoveryRepeat => "discord_discovery_repeat",
            Self::DtlsClientHelloRepeat => "dtls_client_hello_repeat",
            Self::QuicInitialReorder => "quic_initial_reorder",
            Self::QuicInitialRepeat => "quic_initial_repeat",
            Self::StunBindingRepeat => "stun_binding_repeat",
            Self::UdpInitialRepeat => "udp_initial_repeat",
            Self::WireguardInitiationRepeat => "wireguard_initiation_repeat",
        }
    }
}

/// Strategies bound to one route, optionally with a separate profile for UDP.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProfileStrategies {
    selected: Option<Strategy>,
    tcp: Option<TcpProtocolMap>,
    udp_override: Option<UdpProfiles>,
    tcp_inspection_budget: Option<TcpInspectionBudget>,
    tcp_inspection_limit: Option<TcpInspectionLimit>,
}

/// Maximum time spent waiting for a TCP prefix after a profile route is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionBudget(u16);

impl TcpInspectionBudget {
    pub const MIN_MS: u16 = 1;
    pub const MAX_MS: u16 = 300;

    pub fn from_millis(milliseconds: u16) -> Option<Self> {
        (Self::MIN_MS..=Self::MAX_MS)
            .contains(&milliseconds)
            .then_some(Self(milliseconds))
    }

    pub fn as_millis(self) -> u16 {
        self.0
    }

    pub fn as_duration(self) -> std::time::Duration {
        std::time::Duration::from_millis(u64::from(self.as_millis()))
    }
}

impl Default for TcpInspectionBudget {
    fn default() -> Self {
        Self(Self::MAX_MS)
    }
}

/// Maximum bytes visible to TCP protocol inspection after a profile route is selected.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionLimit(NonZeroU32);

impl TcpInspectionLimit {
    pub const MIN_BYTES: u32 = NonZeroU32::MIN.get();
    pub const MAX_BYTES: u32 = 64 * 1024;

    pub fn from_bytes(bytes: u32) -> Option<Self> {
        NonZeroU32::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub const fn as_bytes(self) -> u32 {
        self.0.get()
    }
}

impl Default for TcpInspectionLimit {
    fn default() -> Self {
        Self(NonZeroU32::new(Self::MAX_BYTES).unwrap())
    }
}

/// Resolved limits for protocol inspection scoped to one selected TCP profile.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TcpInspectionSettings {
    pub timeout: TcpInspectionBudget,
    pub limit: TcpInspectionLimit,
    pub reject_before_dial: bool,
}

impl TcpInspectionSettings {
    pub const DEFAULT_REJECT_BEFORE_DIAL: bool = false;
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpProtocol {
    Tls,
    Http,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UnmatchedProtocol {
    Pass,
    Reject,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProtocolBranch<T> {
    Profile(T),
    Pass,
    Reject,
}

impl<T> ProtocolBranch<T> {
    fn profile(self) -> Option<T> {
        match self {
            Self::Profile(profile) => Some(profile),
            Self::Pass | Self::Reject => None,
        }
    }

    fn map<U>(self, resolve: impl FnOnce(T) -> U) -> ProtocolBranch<U> {
        match self {
            Self::Profile(profile) => ProtocolBranch::Profile(resolve(profile)),
            Self::Pass => ProtocolBranch::Pass,
            Self::Reject => ProtocolBranch::Reject,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct TcpProtocolMap {
    // The primary strategy is stored inline in `ProfileStrategies::selected`.
    primary: TcpProtocol,
    secondary: Option<Box<Strategy>>,
    explicit_pass: Option<TcpProtocol>,
    explicit_reject: Option<TcpProtocol>,
    unmatched: UnmatchedProtocol,
    reject_before_dial: bool,
}

impl TcpProtocolMap {
    fn can_reject(&self) -> bool {
        self.unmatched == UnmatchedProtocol::Reject || self.explicit_reject.is_some()
    }
}

pub struct TcpProtocolProfiles<'a> {
    pub tls: Option<&'a Strategy>,
    pub http: Option<&'a Strategy>,
    pub explicit_pass: Option<TcpProtocol>,
    pub explicit_reject: Option<TcpProtocol>,
    pub unmatched: UnmatchedProtocol,
}

pub enum TcpProfileDecision<'a> {
    Apply(&'a Strategy),
    Pass,
    Reject(TcpRejectReason),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpRejectReason {
    Explicit(TcpProtocol),
    Unmatched,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UdpProfiles {
    Fixed(DatagramStrategy),
    ByProtocol(UdpProtocolProfiles),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum QuicUdpProfile {
    Repeat(QuicRepeatBudget),
    Reorder(QuicReorderBudget),
}

impl From<QuicUdpProfile> for DatagramStrategy {
    fn from(value: QuicUdpProfile) -> Self {
        match value {
            QuicUdpProfile::Repeat(budget) => Self::QuicInitialRepeat(budget),
            QuicUdpProfile::Reorder(budget) => Self::QuicInitialReorder(budget),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UdpProtocolProfiles {
    quic: Option<ProtocolBranch<QuicUdpProfile>>,
    discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
    stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
    wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
    dtls: Option<ProtocolBranch<DtlsRepeatBudget>>,
    unmatched: UnmatchedProtocol,
}

impl UdpProtocolProfiles {
    pub fn new(
        quic: Option<QuicRepeatBudget>,
        discord: Option<RepeatCopies>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_branches(
            quic.map(ProtocolBranch::Profile),
            discord.map(ProtocolBranch::Profile),
            unmatched,
        )
    }

    pub fn with_branches(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<RepeatCopies>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_stun_branch(quic, discord, None, unmatched)
    }

    pub fn with_stun_branch(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<RepeatCopies>>,
        stun: Option<ProtocolBranch<RepeatCopies>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_budgets(
            quic,
            discord.map(|branch| branch.map(OneShotRepeatBudget::from)),
            stun.map(|branch| branch.map(OneShotRepeatBudget::from)),
            unmatched,
        )
    }

    pub fn with_budgets(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_wireguard_budget(quic, discord, stun, None, unmatched)
    }

    pub fn with_wireguard_budget(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_dtls_budget(quic, discord, stun, wireguard, None, unmatched)
    }

    pub fn with_dtls_budget(
        quic: Option<ProtocolBranch<QuicRepeatBudget>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
        dtls: Option<ProtocolBranch<OneShotRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::with_quic_profile(
            quic.map(|branch| branch.map(QuicUdpProfile::Repeat)),
            discord,
            stun,
            wireguard,
            dtls.map(|branch| branch.map(DtlsRepeatBudget::single)),
            unmatched,
        )
    }

    pub fn with_quic_profile(
        quic: Option<ProtocolBranch<QuicUdpProfile>>,
        discord: Option<ProtocolBranch<OneShotRepeatBudget>>,
        stun: Option<ProtocolBranch<OneShotRepeatBudget>>,
        wireguard: Option<ProtocolBranch<OneShotRepeatBudget>>,
        dtls: Option<ProtocolBranch<DtlsRepeatBudget>>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        (matches!(quic, Some(ProtocolBranch::Profile(_)))
            || matches!(discord, Some(ProtocolBranch::Profile(_)))
            || matches!(stun, Some(ProtocolBranch::Profile(_)))
            || matches!(wireguard, Some(ProtocolBranch::Profile(_)))
            || matches!(dtls, Some(ProtocolBranch::Profile(_))))
        .then_some(Self {
            quic,
            discord,
            stun,
            wireguard,
            dtls,
            unmatched,
        })
    }

    pub fn quic(self) -> Option<DatagramStrategy> {
        self.quic_branch().and_then(ProtocolBranch::profile)
    }

    pub fn discord(self) -> Option<DatagramStrategy> {
        self.discord_branch().and_then(ProtocolBranch::profile)
    }

    pub fn stun(self) -> Option<DatagramStrategy> {
        self.stun_branch().and_then(ProtocolBranch::profile)
    }

    pub fn wireguard(self) -> Option<DatagramStrategy> {
        self.wireguard_branch().and_then(ProtocolBranch::profile)
    }

    pub fn dtls(self) -> Option<DatagramStrategy> {
        self.dtls_branch().and_then(ProtocolBranch::profile)
    }

    pub fn quic_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.quic.map(|branch| branch.map(DatagramStrategy::from))
    }

    pub fn discord_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.discord
            .map(|branch| branch.map(DatagramStrategy::DiscordDiscoveryRepeat))
    }

    pub fn stun_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.stun
            .map(|branch| branch.map(DatagramStrategy::StunBindingRepeat))
    }

    pub fn wireguard_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.wireguard
            .map(|branch| branch.map(DatagramStrategy::WireguardInitiationRepeat))
    }

    pub fn dtls_branch(self) -> Option<ProtocolBranch<DatagramStrategy>> {
        self.dtls
            .map(|branch| branch.map(DatagramStrategy::DtlsClientHelloRepeat))
    }

    pub fn unmatched(self) -> UnmatchedProtocol {
        self.unmatched
    }

    pub fn can_reject(self) -> bool {
        self.unmatched == UnmatchedProtocol::Reject
            || matches!(self.quic, Some(ProtocolBranch::Reject))
            || matches!(self.discord, Some(ProtocolBranch::Reject))
            || matches!(self.stun, Some(ProtocolBranch::Reject))
            || matches!(self.wireguard, Some(ProtocolBranch::Reject))
            || matches!(self.dtls, Some(ProtocolBranch::Reject))
    }
}

impl ProfileStrategies {
    pub fn single(strategy: Strategy) -> Self {
        Self {
            selected: Some(strategy),
            tcp: None,
            udp_override: None,
            tcp_inspection_budget: None,
            tcp_inspection_limit: None,
        }
    }

    pub fn tcp_and_udp(tcp: Strategy, udp: DatagramStrategy) -> Option<Self> {
        (!tcp.is_udp()).then_some(Self {
            selected: Some(tcp),
            tcp: None,
            udp_override: Some(UdpProfiles::Fixed(udp)),
            tcp_inspection_budget: None,
            tcp_inspection_limit: None,
        })
    }

    pub fn tcp_by_protocol(
        tls: Option<Strategy>,
        http: Option<Strategy>,
        udp: Option<DatagramStrategy>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        Self::tcp_by_protocol_branches(
            tls.map(ProtocolBranch::Profile),
            http.map(ProtocolBranch::Profile),
            udp,
            unmatched,
        )
    }

    pub fn tcp_by_protocol_branches(
        tls: Option<ProtocolBranch<Strategy>>,
        http: Option<ProtocolBranch<Strategy>>,
        udp: Option<DatagramStrategy>,
        unmatched: UnmatchedProtocol,
    ) -> Option<Self> {
        let explicit_pass = match (tls, http) {
            (Some(ProtocolBranch::Pass), _) => Some(TcpProtocol::Tls),
            (_, Some(ProtocolBranch::Pass)) => Some(TcpProtocol::Http),
            _ => None,
        };
        let explicit_reject = match (tls, http) {
            (Some(ProtocolBranch::Reject), _) => Some(TcpProtocol::Tls),
            (_, Some(ProtocolBranch::Reject)) => Some(TcpProtocol::Http),
            _ => None,
        };
        let tls = tls.and_then(ProtocolBranch::profile);
        let http = http.and_then(ProtocolBranch::profile);
        if [tls, http].iter().flatten().any(Strategy::is_udp) {
            return None;
        }
        let (selected, primary, secondary) = match tls {
            Some(tls) => (tls, TcpProtocol::Tls, http.map(Box::new)),
            None => (http?, TcpProtocol::Http, None),
        };
        Some(Self {
            selected: Some(selected),
            tcp: Some(TcpProtocolMap {
                primary,
                secondary,
                explicit_pass,
                explicit_reject,
                unmatched,
                reject_before_dial: TcpInspectionSettings::DEFAULT_REJECT_BEFORE_DIAL,
            }),
            udp_override: udp.map(UdpProfiles::Fixed),
            tcp_inspection_budget: None,
            tcp_inspection_limit: None,
        })
    }

    pub fn udp_by_protocol(tcp: Option<Self>, udp: UdpProtocolProfiles) -> Option<Self> {
        let mut profiles = tcp.unwrap_or(Self {
            selected: None,
            tcp: None,
            udp_override: None,
            tcp_inspection_budget: None,
            tcp_inspection_limit: None,
        });
        if profiles.udp().is_some() {
            return None;
        }
        profiles.udp_override = Some(UdpProfiles::ByProtocol(udp));
        Some(profiles)
    }

    pub fn supports_tcp(&self) -> bool {
        self.selected
            .as_ref()
            .is_some_and(|strategy| !strategy.is_udp())
    }

    pub fn needs_tcp_inspection(&self) -> bool {
        self.tcp.is_some()
            || self
                .fixed()
                .is_some_and(|strategy| strategy.needs_tcp_inspection())
    }

    pub fn set_tcp_inspection_budget(&mut self, budget: TcpInspectionBudget) -> bool {
        if !self.needs_tcp_inspection() {
            return false;
        }
        self.tcp_inspection_budget = Some(budget);
        true
    }

    pub fn configured_tcp_inspection_budget(&self) -> Option<TcpInspectionBudget> {
        self.tcp_inspection_budget
    }

    pub fn set_tcp_inspection_limit(&mut self, limit: TcpInspectionLimit) -> bool {
        if !self.needs_tcp_inspection() {
            return false;
        }
        self.tcp_inspection_limit = Some(limit);
        true
    }

    pub fn configured_tcp_inspection_limit(&self) -> Option<TcpInspectionLimit> {
        self.tcp_inspection_limit
    }

    pub fn tcp_inspection_settings(&self) -> Option<TcpInspectionSettings> {
        self.needs_tcp_inspection().then(|| TcpInspectionSettings {
            timeout: self.tcp_inspection_budget.unwrap_or_default(),
            limit: self.tcp_inspection_limit.unwrap_or_default(),
            reject_before_dial: self.tcp_reject_before_dial(),
        })
    }

    pub fn can_reject_tcp(&self) -> bool {
        self.tcp.as_ref().is_some_and(TcpProtocolMap::can_reject)
    }

    pub fn set_tcp_reject_before_dial(&mut self) -> bool {
        let Some(map) = self.tcp.as_mut().filter(|map| map.can_reject()) else {
            return false;
        };
        map.reject_before_dial = true;
        true
    }

    pub fn tcp_reject_before_dial(&self) -> bool {
        self.tcp.as_ref().is_some_and(|map| map.reject_before_dial)
    }

    pub fn fixed(&self) -> Option<&Strategy> {
        self.tcp
            .is_none()
            .then_some(self.selected.as_ref())
            .flatten()
    }

    pub fn tcp_protocols(&self) -> Option<TcpProtocolProfiles<'_>> {
        let map = self.tcp.as_ref()?;
        let selected = self.selected.as_ref()?;
        let (tls, http) = match map.primary {
            TcpProtocol::Tls => (Some(selected), map.secondary.as_deref()),
            TcpProtocol::Http => (None, Some(selected)),
        };
        Some(TcpProtocolProfiles {
            tls,
            http,
            explicit_pass: map.explicit_pass,
            explicit_reject: map.explicit_reject,
            unmatched: map.unmatched,
        })
    }

    pub fn for_tcp(&self, protocol: Option<TcpProtocol>) -> TcpProfileDecision<'_> {
        let Some(profiles) = self.tcp_protocols() else {
            return self
                .fixed()
                .filter(|strategy| !strategy.is_udp())
                .map_or(TcpProfileDecision::Pass, TcpProfileDecision::Apply);
        };
        if protocol.is_some() && protocol == profiles.explicit_pass {
            return TcpProfileDecision::Pass;
        }
        if let Some(rejected) = profiles.explicit_reject
            && protocol == Some(rejected)
        {
            return TcpProfileDecision::Reject(TcpRejectReason::Explicit(rejected));
        }
        let selected = match protocol {
            Some(TcpProtocol::Tls) => profiles.tls,
            Some(TcpProtocol::Http) => profiles.http,
            None => None,
        };
        match (selected, profiles.unmatched) {
            (Some(strategy), _) => TcpProfileDecision::Apply(strategy),
            (None, UnmatchedProtocol::Pass) => TcpProfileDecision::Pass,
            (None, UnmatchedProtocol::Reject) => {
                TcpProfileDecision::Reject(TcpRejectReason::Unmatched)
            }
        }
    }

    pub fn udp(&self) -> Option<UdpProfiles> {
        self.udp_override.or_else(|| {
            self.fixed()
                .and_then(Strategy::datagram)
                .map(UdpProfiles::Fixed)
        })
    }
}

impl Strategy {
    fn needs_tcp_inspection(self) -> bool {
        self.http_host_case().is_some()
            || self.needs_tls_split_markers()
            || self.needs_tls_chunk_inspection()
            || self.client_hello_record_version().is_some()
            || self.coalesces_client_hello()
            || self.hostname_write_plan().is_some()
            || self.client_hello_chunk().is_some()
    }
    pub fn kind(&self) -> StrategyKind {
        match self {
            Self::HttpHostCase(_) => StrategyKind::HttpHostCase,
            Self::Stream(StreamStrategy::TcpClientHelloChunk(_)) => {
                StrategyKind::TcpClientHelloChunk
            }
            Self::Stream(StreamStrategy::TcpHostnameSplit(_)) => StrategyKind::TcpHostnameSplit,
            Self::TcpPipeline { .. } => StrategyKind::TcpPipeline,
            Self::Stream(StreamStrategy::TcpWriteSplit(_)) => StrategyKind::TcpWriteSplit,
            Self::Stream(StreamStrategy::TlsClientHelloCoalesce) => {
                StrategyKind::TlsClientHelloCoalesce
            }
            Self::Stream(StreamStrategy::TlsClientHelloRecordVersion(_)) => {
                StrategyKind::TlsClientHelloRecordVersion
            }
            Self::Stream(StreamStrategy::TlsRecordSplit(_)) => StrategyKind::TlsRecordSplit,
            Self::Datagram(DatagramStrategy::DiscordDiscoveryRepeat(_)) => {
                StrategyKind::DiscordDiscoveryRepeat
            }
            Self::Datagram(DatagramStrategy::DtlsClientHelloRepeat(_)) => {
                StrategyKind::DtlsClientHelloRepeat
            }
            Self::Datagram(DatagramStrategy::QuicInitialRepeat(_)) => {
                StrategyKind::QuicInitialRepeat
            }
            Self::Datagram(DatagramStrategy::QuicInitialReorder(_)) => {
                StrategyKind::QuicInitialReorder
            }
            Self::Datagram(DatagramStrategy::StunBindingRepeat(_)) => {
                StrategyKind::StunBindingRepeat
            }
            Self::Datagram(DatagramStrategy::UdpInitialRepeat(_)) => StrategyKind::UdpInitialRepeat,
            Self::Datagram(DatagramStrategy::WireguardInitiationRepeat(_)) => {
                StrategyKind::WireguardInitiationRepeat
            }
        }
    }

    pub fn is_udp(&self) -> bool {
        self.datagram().is_some()
    }

    pub fn datagram(&self) -> Option<DatagramStrategy> {
        match self {
            Self::Stream(_) | Self::HttpHostCase(_) | Self::TcpPipeline { .. } => None,
            Self::Datagram(strategy) => Some(*strategy),
        }
    }

    pub fn http_host_case(self) -> Option<HttpHostCase> {
        match self {
            Self::HttpHostCase(settings)
            | Self::TcpPipeline {
                prepare: TcpPreparation::HttpHostCase(settings),
                ..
            } => Some(settings),
            _ => None,
        }
    }

    pub fn needs_tls_split_markers(self) -> bool {
        self.tls_record_plan()
            .is_some_and(TlsRecordPlan::uses_tls_markers)
    }

    fn needs_tls_chunk_inspection(self) -> bool {
        self.tls_record_plan()
            .and_then(TlsRecordPlan::client_hello_chunk_bytes)
            .is_some()
    }

    pub fn tls_record_plan(self) -> Option<TlsRecordPlan> {
        match self {
            Self::Stream(StreamStrategy::TlsRecordSplit(plan))
            | Self::TcpPipeline {
                prepare: TcpPreparation::TlsRecordSplit(plan),
                ..
            } => Some(plan),
            _ => None,
        }
    }

    pub fn coalesces_client_hello(&self) -> bool {
        matches!(
            self,
            Self::Stream(StreamStrategy::TlsClientHelloCoalesce)
                | Self::TcpPipeline {
                    prepare: TcpPreparation::TlsClientHelloCoalesce,
                    ..
                }
        )
    }

    pub fn client_hello_record_version(self) -> Option<TlsRecordVersion> {
        match self {
            Self::Stream(StreamStrategy::TlsClientHelloRecordVersion(version))
            | Self::TcpPipeline {
                prepare: TcpPreparation::TlsClientHelloRecordVersion(version),
                ..
            } => Some(version),
            _ => self
                .tls_record_plan()
                .and_then(TlsRecordPlan::record_version),
        }
    }

    pub fn hostname_write_plan(self) -> Option<HostnameWritePlan> {
        match self {
            Self::Stream(StreamStrategy::TcpHostnameSplit(plan))
            | Self::TcpPipeline {
                write: TcpWritePlan::Hostname(plan),
                ..
            } => Some(plan),
            _ => None,
        }
    }

    pub fn client_hello_chunk(self) -> Option<NonZeroU16> {
        match self {
            Self::Stream(StreamStrategy::TcpClientHelloChunk(plan))
            | Self::TcpPipeline {
                write: TcpWritePlan::ClientHelloChunk(plan),
                ..
            } => Some(plan.chunk_bytes()),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpPreparation {
    TlsRecordSplit(TlsRecordPlan),
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion(TlsRecordVersion),
    HttpHostCase(HttpHostCase),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TcpWritePlan {
    Absolute(AbsoluteWritePlan),
    Hostname(HostnameWritePlan),
    ClientHelloChunk(ClientHelloChunkPlan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StreamStrategy {
    TlsRecordSplit(TlsRecordPlan),
    TlsClientHelloCoalesce,
    TlsClientHelloRecordVersion(TlsRecordVersion),
    TcpWriteSplit(AbsoluteWritePlan),
    TcpHostnameSplit(HostnameWritePlan),
    TcpClientHelloChunk(ClientHelloChunkPlan),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TlsRecordVersion {
    Tls10,
    Tls12,
}

pub const MAX_TLS_PLAINTEXT_BYTES: u16 = 16_384;
pub const MAX_SPLIT_BOUNDARIES: usize = 8;
pub const MAX_INTER_WRITE_DELAY_MS: u16 = 100;
pub const TLS_EXTENSION_MARKER_PREFIX: &str = "tls_extension_start:";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct InterWriteDelay([u8; MAX_SPLIT_BOUNDARIES]);

impl InterWriteDelay {
    pub fn from_millis(milliseconds: u16) -> Option<Self> {
        (milliseconds <= MAX_INTER_WRITE_DELAY_MS)
            .then_some(Self([milliseconds as u8; MAX_SPLIT_BOUNDARIES]))
    }

    pub fn from_sequence(milliseconds: &[u16]) -> Option<Self> {
        if !(1..=MAX_SPLIT_BOUNDARIES).contains(&milliseconds.len()) {
            return None;
        }
        let mut delays = Self::default();
        for (delay, &value) in delays.0.iter_mut().zip(milliseconds) {
            if value > MAX_INTER_WRITE_DELAY_MS {
                return None;
            }
            *delay = value as u8;
        }
        Some(delays)
    }

    pub fn at_boundary(self, index: usize) -> u8 {
        self.0[index]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AbsoluteWritePlan {
    boundaries: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
}

impl AbsoluteWritePlan {
    pub fn new(boundaries: WriteBoundaries, inter_write_delay_ms: u16) -> Option<Self> {
        InterWriteDelay::from_millis(inter_write_delay_ms)
            .map(|delay| Self::with_delays(boundaries, delay))
    }

    pub fn with_delays(boundaries: WriteBoundaries, inter_write_delay: InterWriteDelay) -> Self {
        Self {
            boundaries,
            inter_write_delay,
        }
    }

    pub fn boundaries(self) -> WriteBoundaries {
        self.boundaries
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientHelloChunkPlan {
    chunk_bytes: NonZeroU16,
    inter_write_delay: InterWriteDelay,
}

impl ClientHelloChunkPlan {
    pub fn new(chunk_bytes: NonZeroU16, inter_write_delay: InterWriteDelay) -> Self {
        Self {
            chunk_bytes,
            inter_write_delay,
        }
    }

    pub fn chunk_bytes(self) -> NonZeroU16 {
        self.chunk_bytes
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }
}

/// A reference point in a validated HTTP request head or TLS ClientHello.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostnameSplitPoint {
    Start,
    Middle,
    End,
    DnsLabel(DnsLabelBoundary, DnsLabelIndex),
    SniExtensionDataStart,
    TlsClientHelloStart,
    TlsClientHelloEnd,
    TlsCipherSuitesStart,
    TlsExtensionsStart,
    TlsExtensionStart(u16),
    HttpMethodEnd,
    HttpRequestTargetStart,
    HttpRequestTargetEnd,
    HttpHostHeaderStart,
}

/// A DNS label numbered from the right, with the rightmost label numbered one.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DnsLabelIndex(NonZeroU8);

impl DnsLabelIndex {
    pub const MIN: u8 = 1;
    pub const MAX: u8 = 127;

    pub fn new(index: u8) -> Option<Self> {
        NonZeroU8::new(index)
            .filter(|index| index.get() <= Self::MAX)
            .map(Self)
    }

    pub fn get(self) -> u8 {
        self.0.get()
    }

    /// Returns byte offsets within an already validated DNS hostname.
    pub fn range(self, hostname: &[u8]) -> Option<Range<usize>> {
        let name = hostname.strip_suffix(b".").unwrap_or(hostname);
        if name.is_empty()
            || name.len() > 253
            || name.first() == Some(&b'.')
            || name.last() == Some(&b'.')
            || name.windows(2).any(|pair| pair == b"..")
        {
            return None;
        }
        let mut end = name.len();
        for (index, label) in name.rsplit(|&byte| byte == b'.').enumerate() {
            let start = end - label.len();
            if index + 1 == usize::from(self.get()) {
                return Some(start..end);
            }
            end = start.checked_sub(1)?;
        }
        None
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DnsLabelBoundary {
    Start,
    Middle,
    End,
}

impl DnsLabelBoundary {
    pub const PREFIXES: [&'static str; 3] =
        ["dns_label_start:", "dns_label_middle:", "dns_label_end:"];

    fn anchor(self, label: Range<usize>) -> usize {
        match self {
            Self::Start => label.start,
            Self::Middle => label.start + ((label.end - label.start) / 2).max(1),
            Self::End => label.end,
        }
    }
}

/// A fixed split-marker name accepted by the configuration codec.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NamedSplitMarker {
    pub name: &'static str,
    pub point: HostnameSplitPoint,
}

impl NamedSplitMarker {
    const fn new(name: &'static str, point: HostnameSplitPoint) -> Self {
        Self { name, point }
    }
}

/// Logical handshake offsets for the start of validated ClientHello fields.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct TlsHelloFields {
    pub cipher_suites_start: Option<usize>,
    pub extensions_start: Option<usize>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordPlan {
    absolute: Option<TlsRecordBoundaries>,
    sni_split: HostnameMarkers,
    record_version: Option<TlsRecordVersion>,
    client_hello_chunk_bytes: Option<NonZeroU16>,
}

impl TlsRecordPlan {
    pub const MAX_CLIENT_HELLO_CHUNK_BYTES: u16 = MAX_TLS_PLAINTEXT_BYTES - 1;

    pub fn new(absolute: Option<TlsRecordBoundaries>, markers: &[HostnameMarker]) -> Option<Self> {
        if markers.iter().any(|marker| marker.is_http_only()) {
            return None;
        }
        let count = absolute.map_or(0, |boundaries| boundaries.offsets().len());
        let sni_split = HostnameMarkers::new(markers, count)?;
        let absolute = if markers.is_empty() {
            Some(absolute.unwrap_or_default())
        } else {
            absolute
        };
        Some(Self {
            absolute,
            sni_split,
            record_version: None,
            client_hello_chunk_bytes: None,
        })
    }

    pub fn for_client_hello_chunks(chunk_bytes: NonZeroU16) -> Option<Self> {
        (chunk_bytes.get() <= Self::MAX_CLIENT_HELLO_CHUNK_BYTES).then_some(Self {
            absolute: None,
            sni_split: HostnameMarkers::new(&[], 0).unwrap(),
            record_version: None,
            client_hello_chunk_bytes: Some(chunk_bytes),
        })
    }

    pub fn client_hello_chunk_bytes(self) -> Option<NonZeroU16> {
        self.client_hello_chunk_bytes
    }

    pub fn with_record_version(mut self, record_version: Option<TlsRecordVersion>) -> Self {
        self.record_version = record_version;
        self
    }

    pub fn record_version(self) -> Option<TlsRecordVersion> {
        self.record_version
    }

    pub fn uses_tls_markers(self) -> bool {
        !self.sni_split.as_slice().is_empty()
    }

    pub fn needs_sni_fields(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.needs_sni_fields())
    }

    pub fn uses_client_hello_boundaries(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.is_client_hello_boundary())
    }

    pub fn needs_client_hello_fields(self) -> bool {
        self.sni_split
            .as_slice()
            .iter()
            .any(|marker| marker.needs_client_hello_fields())
    }

    pub fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.sni_split.tls_extension_ids()
    }

    pub fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.sni_split.dns_label_indices()
    }

    pub fn markers(&self) -> impl Iterator<Item = HostnameMarker> + '_ {
        self.sni_split.as_slice().iter().copied()
    }

    pub fn sni_positions(
        &self,
        range: Range<usize>,
        extension_data_start: usize,
        hello_end: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions(Some((range, extension_data_start)), hello_end)
    }

    pub fn tls_positions(
        &self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions_with_fields(sni, hello_end, TlsHelloFields::default())
    }

    pub fn tls_positions_with_fields(
        &self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
    ) -> impl Iterator<Item = usize> + '_ {
        self.tls_positions_with_extensions(sni, hello_end, fields, |_| None)
    }

    pub fn tls_positions_with_extensions<'a>(
        &'a self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
        extension_offset: impl Fn(u16) -> Option<usize> + 'a,
    ) -> impl Iterator<Item = usize> + 'a {
        self.sni_split.as_slice().iter().filter_map(move |marker| {
            marker.tls_offset_with_extensions(sni.clone(), hello_end, fields, &extension_offset)
        })
    }

    pub fn resolve(self, first_record_offsets: &[u16]) -> Option<TlsRecordBoundaries> {
        let mut boundaries = self
            .absolute
            .map_or(WriteBoundaries::EMPTY, |boundaries| boundaries.0);
        let max_count = if self.client_hello_chunk_bytes.is_some() {
            MAX_SPLIT_BOUNDARIES
        } else {
            boundaries.offsets().len() + self.sni_split.as_slice().len()
        };
        for &offset in first_record_offsets {
            if boundaries.offsets().len() == max_count {
                break;
            }
            if (1..MAX_TLS_PLAINTEXT_BYTES).contains(&offset) {
                boundaries.insert(u32::from(offset));
            }
        }
        (boundaries.count != 0).then_some(TlsRecordBoundaries(boundaries))
    }
}

impl HostnameSplitPoint {
    pub const NAMED: &'static [NamedSplitMarker] = &[
        NamedSplitMarker::new("start", Self::Start),
        NamedSplitMarker::new("middle", Self::Middle),
        NamedSplitMarker::new("end", Self::End),
        NamedSplitMarker::new("sni_extension_data_start", Self::SniExtensionDataStart),
        NamedSplitMarker::new("tls_client_hello_start", Self::TlsClientHelloStart),
        NamedSplitMarker::new("tls_client_hello_end", Self::TlsClientHelloEnd),
        NamedSplitMarker::new("tls_cipher_suites_start", Self::TlsCipherSuitesStart),
        NamedSplitMarker::new("tls_extensions_start", Self::TlsExtensionsStart),
        NamedSplitMarker::new("http_method_end", Self::HttpMethodEnd),
        NamedSplitMarker::new("http_request_target_start", Self::HttpRequestTargetStart),
        NamedSplitMarker::new("http_request_target_end", Self::HttpRequestTargetEnd),
        NamedSplitMarker::new("http_host_header_start", Self::HttpHostHeaderStart),
    ];

    pub const fn is_http_only(self) -> bool {
        matches!(
            self,
            Self::HttpMethodEnd
                | Self::HttpRequestTargetStart
                | Self::HttpRequestTargetEnd
                | Self::HttpHostHeaderStart
        )
    }

    fn anchor(self, range: Range<usize>, sni_extension_data_start: Option<usize>) -> Option<usize> {
        if range.is_empty() {
            return None;
        }
        match self {
            Self::Start => Some(range.start),
            Self::Middle => Some(range.start.midpoint(range.end)),
            Self::End => Some(range.end),
            Self::SniExtensionDataStart => sni_extension_data_start,
            Self::HttpMethodEnd
            | Self::HttpRequestTargetStart
            | Self::HttpRequestTargetEnd
            | Self::HttpHostHeaderStart
            | Self::TlsClientHelloStart
            | Self::TlsClientHelloEnd
            | Self::TlsCipherSuitesStart
            | Self::TlsExtensionsStart
            | Self::TlsExtensionStart(_)
            | Self::DnsLabel(_, _) => None,
        }
    }
}

/// A reference point with a signed byte displacement.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostnameMarker {
    point: HostnameSplitPoint,
    delta: i32,
}

impl HostnameMarker {
    pub const fn new(point: HostnameSplitPoint, delta: i32) -> Self {
        Self { point, delta }
    }

    pub fn is_http_only(self) -> bool {
        self.point.is_http_only()
    }

    fn is_client_hello_boundary(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::TlsClientHelloStart | HostnameSplitPoint::TlsClientHelloEnd
        )
    }

    fn needs_sni_fields(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::Start
                | HostnameSplitPoint::Middle
                | HostnameSplitPoint::End
                | HostnameSplitPoint::SniExtensionDataStart
                | HostnameSplitPoint::DnsLabel(_, _)
        )
    }

    fn needs_client_hello_fields(self) -> bool {
        matches!(
            self.point,
            HostnameSplitPoint::TlsCipherSuitesStart
                | HostnameSplitPoint::TlsExtensionsStart
                | HostnameSplitPoint::TlsExtensionStart(_)
        )
    }

    pub fn offset(self, range: Range<usize>, payload_end: usize) -> Option<usize> {
        self.offset_from(self.point.anchor(range, None)?, payload_end)
    }

    pub fn dns_label_index(self) -> Option<DnsLabelIndex> {
        match self.point {
            HostnameSplitPoint::DnsLabel(_, index) => Some(index),
            _ => None,
        }
    }

    pub fn dns_label_offset(self, label: Range<usize>, payload_end: usize) -> Option<usize> {
        let HostnameSplitPoint::DnsLabel(boundary, _) = self.point else {
            return None;
        };
        if label.is_empty() {
            return None;
        }
        self.offset_from(boundary.anchor(label), payload_end)
    }

    pub fn sni_offset(
        self,
        range: Range<usize>,
        extension_data_start: usize,
        hello_end: usize,
    ) -> Option<usize> {
        self.tls_offset(Some((range, extension_data_start)), hello_end)
    }

    pub fn tls_offset(self, sni: Option<(Range<usize>, usize)>, hello_end: usize) -> Option<usize> {
        self.tls_offset_with_fields(sni, hello_end, TlsHelloFields::default())
    }

    pub fn tls_offset_with_fields(
        self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
    ) -> Option<usize> {
        self.tls_offset_with_extensions(sni, hello_end, fields, |_| None)
    }

    pub fn tls_offset_with_extensions(
        self,
        sni: Option<(Range<usize>, usize)>,
        hello_end: usize,
        fields: TlsHelloFields,
        extension_offset: impl Fn(u16) -> Option<usize>,
    ) -> Option<usize> {
        let minimum = usize::from(!self.is_client_hello_boundary());
        let anchor = match self.point {
            HostnameSplitPoint::TlsClientHelloStart => 0,
            HostnameSplitPoint::TlsClientHelloEnd => hello_end,
            HostnameSplitPoint::TlsCipherSuitesStart => fields.cipher_suites_start?,
            HostnameSplitPoint::TlsExtensionsStart => fields.extensions_start?,
            HostnameSplitPoint::TlsExtensionStart(id) => extension_offset(id)?,
            point => {
                let (range, extension_data_start) = sni?;
                point.anchor(range, Some(extension_data_start))?
            }
        };
        self.offset_in(anchor, minimum..=hello_end)
    }

    pub fn http_offset(
        self,
        method_end: usize,
        request_target: Range<usize>,
        host: Option<(Range<usize>, usize)>,
        head_end: usize,
    ) -> Option<usize> {
        let anchor = match self.point {
            HostnameSplitPoint::HttpMethodEnd => method_end,
            HostnameSplitPoint::HttpRequestTargetStart => request_target.start,
            HostnameSplitPoint::HttpRequestTargetEnd => request_target.end,
            HostnameSplitPoint::HttpHostHeaderStart => host?.1,
            point => point.anchor(host?.0, None)?,
        };
        self.offset_from(anchor, head_end)
    }

    fn offset_from(self, anchor: usize, payload_end: usize) -> Option<usize> {
        self.offset_in(anchor, 1..=payload_end)
    }

    fn offset_in(self, anchor: usize, bounds: core::ops::RangeInclusive<usize>) -> Option<usize> {
        let delta = isize::try_from(self.delta).ok()?;
        let offset = anchor.checked_add_signed(delta)?;
        bounds.contains(&offset).then_some(offset)
    }
}

impl From<HostnameSplitPoint> for HostnameMarker {
    fn from(point: HostnameSplitPoint) -> Self {
        Self::new(point, 0)
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct HostnameMarkers {
    points: [HostnameMarker; MAX_SPLIT_BOUNDARIES],
    count: u8,
}

impl HostnameMarkers {
    fn new(points: &[HostnameMarker], absolute_count: usize) -> Option<Self> {
        if points.len().checked_add(absolute_count)? > MAX_SPLIT_BOUNDARIES
            || points
                .iter()
                .enumerate()
                .any(|(index, point)| points[..index].contains(point))
        {
            return None;
        }
        let mut configured =
            [HostnameMarker::new(HostnameSplitPoint::Start, 0); MAX_SPLIT_BOUNDARIES];
        configured[..points.len()].copy_from_slice(points);
        Some(Self {
            points: configured,
            count: points.len() as u8,
        })
    }

    fn as_slice(&self) -> &[HostnameMarker] {
        &self.points[..usize::from(self.count)]
    }

    fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.as_slice()
            .iter()
            .filter_map(|marker| match marker.point {
                HostnameSplitPoint::TlsExtensionStart(id) => Some(id),
                _ => None,
            })
    }

    fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.as_slice()
            .iter()
            .filter_map(|marker| marker.dns_label_index())
    }
}

/// TCP write boundaries specified relative to a hostname or as absolute offsets.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostnameWritePlan {
    points: HostnameMarkers,
    absolute: WriteBoundaries,
    inter_write_delay: InterWriteDelay,
}

impl HostnameWritePlan {
    pub fn new(points: &[HostnameMarker], write_offsets: &[NonZeroU16]) -> Option<Self> {
        if points.is_empty() {
            return None;
        }
        let points = HostnameMarkers::new(points, write_offsets.len())?;
        let absolute = match write_offsets.split_first() {
            Some((&first, additional)) => WriteBoundaries::new(first, additional)?,
            None => WriteBoundaries::EMPTY,
        };
        Some(Self {
            points,
            absolute,
            inter_write_delay: InterWriteDelay::default(),
        })
    }

    pub fn with_inter_write_delay(mut self, delay: InterWriteDelay) -> Self {
        self.inter_write_delay = delay;
        self
    }

    pub fn inter_write_delay(self) -> InterWriteDelay {
        self.inter_write_delay
    }

    pub fn uses_client_hello_boundaries(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.is_client_hello_boundary())
    }

    pub fn needs_sni_fields(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.needs_sni_fields())
    }

    pub fn needs_client_hello_fields(self) -> bool {
        self.points
            .as_slice()
            .iter()
            .any(|marker| marker.needs_client_hello_fields())
    }

    pub fn tls_extension_ids(&self) -> impl Iterator<Item = u16> + '_ {
        self.points.tls_extension_ids()
    }

    pub fn dns_label_indices(&self) -> impl Iterator<Item = DnsLabelIndex> + '_ {
        self.points.dns_label_indices()
    }

    pub fn resolve(
        self,
        mut position: impl FnMut(HostnameMarker) -> Option<NonZeroU32>,
    ) -> Option<WriteBoundaries> {
        let mut boundaries = self.absolute;
        for &point in self.points.as_slice() {
            if let Some(offset) = position(point) {
                boundaries.insert(offset.get());
            }
        }
        (boundaries.count != 0).then_some(boundaries)
    }
}

/// Increasing offsets within the payload of the first plaintext TLS record.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TlsRecordBoundaries(WriteBoundaries);

impl TlsRecordBoundaries {
    pub fn new(offsets: &[NonZeroU16]) -> Option<Self> {
        let (&first, additional) = offsets.split_first()?;
        if offsets.last()?.get() >= MAX_TLS_PLAINTEXT_BYTES {
            return None;
        }
        WriteBoundaries::new(first, additional).map(Self)
    }

    pub fn offsets(&self) -> &[u32] {
        self.0.offsets()
    }
}

impl Default for TlsRecordBoundaries {
    fn default() -> Self {
        let mut offsets = [0; MAX_SPLIT_BOUNDARIES];
        offsets[0] = 4;
        Self(WriteBoundaries { offsets, count: 1 })
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHostCase {
    spelling: Option<[u8; 4]>,
    options: HttpHostOptions,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct HttpHostOptions {
    pub mix_domain_case: bool,
    pub trim_host_ows: bool,
    pub move_host_space_to_user_agent: bool,
    pub host_trailing_dot: bool,
    pub host_trailing_tab: bool,
    pub host_padding: Option<HttpHostPadding>,
}

impl HttpHostCase {
    pub fn new(spelling: Option<&str>, mix_domain_case: bool, trim_host_ows: bool) -> Option<Self> {
        Self::with_padding(spelling, mix_domain_case, trim_host_ows, None)
    }

    pub fn with_padding(
        spelling: Option<&str>,
        mix_domain_case: bool,
        trim_host_ows: bool,
        host_padding: Option<HttpHostPadding>,
    ) -> Option<Self> {
        Self::with_formatting(
            spelling,
            mix_domain_case,
            trim_host_ows,
            false,
            host_padding,
        )
    }

    pub fn with_formatting(
        spelling: Option<&str>,
        mix_domain_case: bool,
        trim_host_ows: bool,
        host_trailing_tab: bool,
        host_padding: Option<HttpHostPadding>,
    ) -> Option<Self> {
        Self::with_host_options(
            spelling,
            HttpHostOptions {
                mix_domain_case,
                trim_host_ows,
                host_trailing_tab,
                host_padding,
                ..HttpHostOptions::default()
            },
        )
    }

    pub fn with_host_options(spelling: Option<&str>, options: HttpHostOptions) -> Option<Self> {
        if options.trim_host_ows && options.move_host_space_to_user_agent {
            return None;
        }
        let spelling = match spelling {
            Some(name) if name.eq_ignore_ascii_case("host") => {
                Some(name.as_bytes().try_into().ok()?)
            }
            Some(_) => return None,
            None => None,
        };
        (spelling.is_some() || options != HttpHostOptions::default())
            .then_some(Self { spelling, options })
    }

    pub fn spelling(&self) -> Option<[u8; 4]> {
        self.spelling
    }

    pub fn mix_domain_case(&self) -> bool {
        self.options.mix_domain_case
    }

    pub fn trim_host_ows(&self) -> bool {
        self.options.trim_host_ows
    }

    pub fn move_host_space_to_user_agent(&self) -> bool {
        self.options.move_host_space_to_user_agent
    }

    pub fn host_padding(&self) -> Option<HttpHostPadding> {
        self.options.host_padding
    }

    pub fn host_trailing_tab(&self) -> bool {
        self.options.host_trailing_tab
    }

    pub fn host_trailing_dot(&self) -> bool {
        self.options.host_trailing_dot
    }
}

/// Byte length of the value of the optional HTTP X-Padding field.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HttpHostPadding(NonZeroU16);

impl HttpHostPadding {
    pub const MIN_BYTES: u16 = NonZeroU16::MIN.get();
    pub const MAX_BYTES: u16 = 2048;

    pub fn new(bytes: u16) -> Option<Self> {
        NonZeroU16::new(bytes)
            .filter(|bytes| bytes.get() <= Self::MAX_BYTES)
            .map(Self)
    }

    pub fn bytes(self) -> u16 {
        self.0.get()
    }
}

/// Increasing offsets from the start of the outbound byte stream.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WriteBoundaries {
    offsets: [u32; MAX_SPLIT_BOUNDARIES],
    count: u8,
}

impl WriteBoundaries {
    const EMPTY: Self = Self {
        offsets: [0; MAX_SPLIT_BOUNDARIES],
        count: 0,
    };

    pub fn new(first: NonZeroU16, additional: &[NonZeroU16]) -> Option<Self> {
        if additional.len() >= MAX_SPLIT_BOUNDARIES {
            return None;
        }
        let mut offsets = [0; MAX_SPLIT_BOUNDARIES];
        offsets[0] = u32::from(first.get());
        for (index, offset) in additional.iter().enumerate() {
            let offset = u32::from(offset.get());
            if offset <= offsets[index] {
                return None;
            }
            offsets[index + 1] = offset;
        }
        Some(Self {
            offsets,
            count: (additional.len() + 1) as u8,
        })
    }

    pub fn chunked_before(chunk_bytes: NonZeroU16, end: usize) -> Option<Self> {
        let chunk = usize::from(chunk_bytes.get());
        let mut boundaries = Self::EMPTY;
        for (index, boundary) in boundaries.offsets.iter_mut().enumerate() {
            let offset = (index + 1) * chunk;
            if offset >= end {
                break;
            }
            *boundary = offset as u32;
            boundaries.count += 1;
        }
        (boundaries.count != 0).then_some(boundaries)
    }

    pub fn offsets(&self) -> &[u32] {
        &self.offsets[..usize::from(self.count)]
    }

    fn insert(&mut self, offset: u32) {
        if let Err(index) = self.offsets().binary_search(&offset) {
            self.offsets
                .copy_within(index..usize::from(self.count), index + 1);
            self.offsets[index] = offset;
            self.count += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dns_label_markers_number_from_right_and_exclude_root_dot() {
        let names = b"www.alpha.co.uk.";
        for (index, expected) in [(1, 13..15), (2, 10..12), (3, 4..9), (4, 0..3)] {
            assert_eq!(
                DnsLabelIndex::new(index).unwrap().range(names),
                Some(expected)
            );
        }
        let rightmost = DnsLabelIndex::new(1).unwrap();
        assert_eq!(DnsLabelIndex::new(5).unwrap().range(names), None);
        assert_eq!(
            DnsLabelIndex::new(2).unwrap().range(b"_edge.example.com"),
            Some(6..13)
        );
        assert_eq!(rightmost.range(b"bad..example"), None);
        assert!(DnsLabelIndex::new(0).is_none());
        assert!(DnsLabelIndex::new(128).is_none());
        let middle: HostnameMarker =
            HostnameSplitPoint::DnsLabel(DnsLabelBoundary::Middle, rightmost).into();
        assert_eq!(
            middle.dns_label_offset(rightmost.range(b"alpha.b.").unwrap(), 9),
            Some(7)
        );
    }

    #[test]
    fn tls_record_plan_merges_signed_sni_markers_with_record_offsets() {
        use HostnameSplitPoint::{End, Middle, Start};
        let absolute = [4, 12, 16, 24].map(|offset| NonZeroU16::new(offset).unwrap());
        let markers = [
            HostnameMarker::new(Middle, -3),
            HostnameMarker::new(End, -2),
            HostnameMarker::new(End, 8),
            HostnameMarker::new(Start, 1),
        ];
        let plan = TlsRecordPlan::new(TlsRecordBoundaries::new(&absolute), &markers).unwrap();
        assert!(plan.sni_positions(10..20, 5, 22).eq([12, 18, 11]));
        assert_eq!(
            plan.resolve(&[18, 0, MAX_TLS_PLAINTEXT_BYTES, 12, 11, 18])
                .unwrap()
                .offsets(),
            &[4, 11, 12, 16, 18, 24]
        );
        assert_eq!(
            plan.resolve(&[1, 2, 3, 5, 6]).unwrap().offsets(),
            &[1, 2, 3, 4, 5, 12, 16, 24]
        );
    }

    #[test]
    fn tls_record_plan_preserves_only_configured_fallbacks() {
        let markers = [HostnameSplitPoint::Middle.into()];
        let marker_only = TlsRecordPlan::new(None, &markers).unwrap();
        assert_eq!(marker_only.resolve(&[]), None);
        assert_eq!(marker_only.resolve(&[0, MAX_TLS_PLAINTEXT_BYTES]), None);
        assert_eq!(
            TlsRecordPlan::new(None, &[]).unwrap().resolve(&[8]),
            Some(TlsRecordBoundaries::default())
        );
    }

    #[test]
    fn hostname_write_points_merge_with_static_fallback() {
        let points = [
            HostnameSplitPoint::End,
            HostnameSplitPoint::Start,
            HostnameSplitPoint::Middle,
        ]
        .map(HostnameMarker::from);
        let absolute = [2, 4, 8, 15, 20].map(|offset| NonZeroU16::new(offset).unwrap());
        let plan = HostnameWritePlan::new(&points, &absolute).unwrap();
        let resolved = plan.resolve(|point| NonZeroU32::new(point.offset(4..18, 20)? as u32));
        assert_eq!(resolved.unwrap().offsets(), &[2, 4, 8, 11, 15, 18, 20]);
        assert_eq!(
            plan.resolve(|_| None).unwrap().offsets(),
            &[2, 4, 8, 15, 20]
        );
        assert_eq!(
            HostnameWritePlan::new(&points, &[])
                .unwrap()
                .resolve(|_| None),
            None
        );
    }

    #[test]
    fn signed_hostname_markers_compact_overlapping_and_out_of_bounds_offsets() {
        use HostnameSplitPoint::{End, Middle, Start};
        let markers = [
            HostnameMarker::new(End, 2),
            HostnameMarker::new(Start, 2),
            HostnameMarker::new(Middle, -6),
            HostnameMarker::new(End, 1),
            HostnameMarker::new(Start, -4),
            HostnameMarker::new(Start, -5),
            HostnameMarker::new(Start, 1),
        ];
        let plan = HostnameWritePlan::new(&markers, &[NonZeroU16::new(6).unwrap()]).unwrap();
        let resolved = plan.resolve(|point| NonZeroU32::new(point.offset(4..18, 19)? as u32));
        assert_eq!(resolved.unwrap().offsets(), &[5, 6, 19]);
    }

    #[test]
    fn hostname_write_plan_keeps_dynamic_offset_above_u16_max() {
        let marker = HostnameMarker::new(HostnameSplitPoint::End, 2);
        let plan = HostnameWritePlan::new(&[marker], &[NonZeroU16::MAX]).unwrap();
        let resolved = plan.resolve(|point| {
            let offset = point.offset(65_530..65_537, 65_540)?;
            NonZeroU32::new(u32::try_from(offset).ok()?)
        });
        assert_eq!(resolved.unwrap().offsets(), &[65_535, 65_539]);
    }

    #[test]
    fn signed_hostname_marker_checks_payload_limit_and_overflow() {
        use HostnameSplitPoint::{End, Start};
        let after_start = HostnameMarker::new(Start, 1);
        assert_eq!(after_start.offset(0..1, 1), Some(1));
        assert_eq!(after_start.offset(0..1, 0), None);
        assert_eq!(after_start.offset(0..0, 1), None);
        assert_eq!(HostnameMarker::new(Start, i32::MIN).offset(0..1, 1), None);
        assert_eq!(
            HostnameMarker::new(End, 1).offset(0..usize::MAX, usize::MAX),
            None
        );
    }
}
