//! napi-rs binding of the Warren engine's non-root proxy datapath.
//!
//! The connect/shutdown race is delegated to [`lifecycle`], kept generic
//! and unit-tested without a live tunnel. This module wires the engine
//! (`warren-sdk`) to it and exposes the napi surface consumed by the TS
//! facade.

mod lifecycle;

use std::net::{Ipv4Addr, SocketAddr};
use std::sync::Arc;

use napi::threadsafe_function::{ErrorStrategy, ThreadsafeFunction, ThreadsafeFunctionCallMode};
use napi::JsFunction;
use napi_derive::napi;

use warren_sdk::api::{ClientError, DevicePlatform};
use warren_sdk::discovery::{CircuitPolicy, VerifiedExit};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::{ForwardedPort, MapProto, ProxyConfig};
use warren_sdk::transport::{FatalCause, MultihopMetricsSnapshot};
use warren_sdk::{
    BuildError, Circuit, ConnectionState, ExitPlace, FileGenerationStore, FileServerKeyStore,
    FirstSessionError, PinState, ProxyHandle, SdkError, SupervisedForwardedPort,
    SupervisedProxyHandle, TunnelState, WarrenClient,
};

use lifecycle::{BeginConnectError, FinishConnect, SessionSlot};

type Client = WarrenClient<warren_sdk::api::ReqwestTransport>;

// ---------------------------------------------------------------------------
// Errors: every engine failure crosses the boundary as `"<kind>: message"`,
// never a raw engine `Display` that could embed an endpoint/IP/pubkey the
// engine has not already redacted. `kind` is a stable JS-dispatchable
// prefix mirroring the sibling SDKs' sealed `WarrenError` hierarchy (identity,
// api, discovery, tunnel, config, unsupported): split the reason on the first
// `": "` to get `(kind, message)` on the JS side.
// ---------------------------------------------------------------------------

fn err(kind: &str, message: impl std::fmt::Display) -> napi::Error {
    napi::Error::from_reason(format!("{kind}: {message}"))
}

/// Maps a [`ClientError`] to a redacted napi error. The server-status body is
/// never surfaced (server-controlled, may echo identity material); only the
/// status code and the engine's own redaction-safe `Display` cross over.
fn map_client_error(e: ClientError) -> napi::Error {
    match e {
        ClientError::ServerStatus { status, .. } => {
            err("api", format_args!("server returned status {status}"))
        }
        // The device registry's verdicts (warren-core doc 115) cross as their
        // own kinds: a revoked device stops and forgets its identity, a
        // capped account opens its device list. No retry heals either.
        e @ ClientError::DeviceRevoked { .. } => err("device_revoked", e),
        e @ ClientError::DeviceLimitReached => err("device_limit", e),
        // The token issuer refused the account: the helper's code and words
        // for an exit refusing it.
        ClientError::NotSubscribed => err(
            "not_authorized",
            "the exit refused the account: it has no active subscription",
        ),
        // The account signs in under authentication /v2 only, and this build
        // cannot: only an update ends it.
        ClientError::UpdateRequired => err(
            "update_required",
            "this account needs a newer version of the SDK",
        ),
        // The account moved to another recovery phrase: closed for good, no
        // retry heals it.
        ClientError::AccountClosed => err(
            "account_closed",
            "this account moved to another recovery phrase",
        ),
        // A `/v3` route that served this proxy a verified document answered
        // 404: only a party able to break the transport does that, so the
        // engine keeps what it holds and never reads the legacy route. A
        // withdrawn or refused document crosses as `discovery`, the kind of a
        // list that does not verify.
        ClientError::DocumentWithdrawn { .. } => err(
            "discovery",
            "the API withdrew a signed document it served before",
        ),
        ClientError::DocumentRefused { .. } => err(
            "discovery",
            "a signed document the API served did not verify",
        ),
        // `ResponseTooLarge` among them: its text names only the byte limit.
        other => err("api", other),
    }
}

/// Maps a supervised datapath whose first session did not come up to the
/// kind the extension's native host answers a connect with (the helper's
/// codes, `packages/extension/native-host/src/engine.rs`): a refusal by its
/// cause, a bound that passed by where the datapath stood. Fixed strings.
fn map_first_session_error(e: &FirstSessionError) -> napi::Error {
    match e {
        FirstSessionError::Refused(cause) => match cause {
            FatalCause::NotAuthorized => err(
                "not_authorized",
                "the exit refused the account: it has no active subscription",
            ),
            FatalCause::DeviceLimit => err(
                "device_limit",
                "the account already has as many devices as it may",
            ),
            FatalCause::Banned => err("banned", "the account is suspended"),
            FatalCause::NoReachableEntry => err(
                "no_reachable_entry",
                "this network reaches none of the entry relays",
            ),
            FatalCause::ClockSkew => err(
                "clock_skew",
                "the device clock is too far from the exits' clock",
            ),
            FatalCause::UpdateRequired => err(
                "update_required",
                "this exit needs a newer version of the SDK",
            ),
            // `PolicyRefused`, and a cause this build does not know yet: a
            // refusal all the same, never a retry.
            _ => err("policy_refused", "the exit refused the session"),
        },
        FirstSessionError::NotWithin {
            within,
            pin: PinState::PinnedLocationUnavailable,
        } => err(
            "location_unavailable",
            format_args!(
                "the chosen location is under maintenance and no other exit took the session within {} s",
                within.as_secs()
            ),
        ),
        FirstSessionError::NotWithin { within, .. } => err(
            "exit_unreachable",
            format_args!("no exit answered within {} s", within.as_secs()),
        ),
        _ => err("tunnel", "the tunnel stopped before its first session"),
    }
}

/// [`map_first_session_error`], with the one refusal the cause alone cannot
/// name: a device revoked from another device of the account stops the
/// datapath as `NotAuthorized`, as a missing subscription does, and the
/// client tells the two apart (`WarrenClient::device_revoked`). The helper
/// answers the same (`first_session_refusal` in its `engine.rs`).
fn first_session_refusal(e: &FirstSessionError, device_revoked: bool) -> napi::Error {
    match e {
        FirstSessionError::Refused(FatalCause::NotAuthorized) if device_revoked => err(
            "device_revoked",
            "this device was disconnected from another device of the account",
        ),
        _ => map_first_session_error(e),
    }
}

/// Reads the platform a device registers as. `other` and anything outside
/// the registry's closed set are refused: the server would answer 400.
fn device_platform(name: &str) -> napi::Result<DevicePlatform> {
    match name {
        "android" => Ok(DevicePlatform::Android),
        "ios" => Ok(DevicePlatform::Ios),
        "macos" => Ok(DevicePlatform::Macos),
        "windows" => Ok(DevicePlatform::Windows),
        "linux" => Ok(DevicePlatform::Linux),
        "cli" => Ok(DevicePlatform::Cli),
        "browser" => Ok(DevicePlatform::Browser),
        _ => Err(err(
            "config",
            "a device registers on a platform the registry knows",
        )),
    }
}

/// Maps an [`SdkError`] to a redacted napi error, picking `kind` from the
/// variant's category. Every arm's message is the engine's own `Display`,
/// documented no-log-safe on `SdkError` (fixed strings or transparent wraps of
/// equally-safe errors); the API case defers to [`map_client_error`] so a
/// server status stays structured instead of stringified twice.
fn map_sdk_error(e: SdkError) -> napi::Error {
    match e {
        SdkError::Api(inner) => map_client_error(inner),
        SdkError::Discovery(_)
        | SdkError::MultihopDirectory(_)
        | SdkError::Selector(_)
        | SdkError::NoMultihopDirectory
        | SdkError::StaleMultihopDirectory
        | SdkError::RolledBackMultihopDirectory { .. }
        | SdkError::NoMultihopExit
        | SdkError::StaleRelayList
        | SdkError::RolledBackRelayList { .. } => err("discovery", e),
        SdkError::ExitDnsDisabled => err("unsupported", e),
        SdkError::UnknownDaitaMachine { .. }
        | SdkError::EmptyDaitaPool
        | SdkError::DaitaConfig(_) => err("config", e),
        SdkError::Build(inner) => map_build_error(inner),
        // Tunnel/transport/datapath failures (handshake, multihop, listener
        // bind, TUN setup, NAT-PMP): no identity material in their Display.
        SdkError::Tunnel(_)
        | SdkError::Multihop(_)
        | SdkError::Proxy(_)
        | SdkError::Tun(_)
        | SdkError::PortForward(_) => err("tunnel", e),
        // `SdkError` is `#[non_exhaustive]`: an engine-added variant we do not
        // yet special-case still crosses over, generically categorized.
        _ => err("tunnel", e),
    }
}

fn map_build_error(e: BuildError) -> napi::Error {
    err("config", e)
}

/// Parses a 64-hex-char Ed25519 pubkey; a redacted `config` error on failure
/// (the offending string is not echoed back, only its length category).
fn hex32(s: &str) -> napi::Result<[u8; 32]> {
    let bytes = hex::decode(s).map_err(|_| err("config", "invalid hex pubkey"))?;
    <[u8; 32]>::try_from(bytes).map_err(|_| err("config", "pubkey must be 32 bytes"))
}

// ---------------------------------------------------------------------------
// Constructor options
// ---------------------------------------------------------------------------

/// Optional client knobs beyond the required mnemonic/apiBase/serverPubkeyPin,
/// mirroring [`warren_sdk::WarrenClientBuilder`] and the sibling SDKs'
/// `WarrenClientConfig`.
#[napi(object)]
#[derive(Default)]
pub struct WarrenProxyOptions {
    /// Anti-censorship fallback hostnames tried when the primary `apiBase` is
    /// unreachable.
    pub alternative_hosts: Option<Vec<String>>,
    /// Offline multihop-directory ROOT Ed25519 pubkey pin (64-hex). Anchors the
    /// operational certificate to a pinned root instead of trust-on-first-use.
    pub multihop_root_pin_hex: Option<String>,
    /// More roots the operational certificate may chain to (a rotation), on
    /// top of `multihopRootPinHex`.
    pub multihop_root_pins_hex: Option<Vec<String>>,
    /// More server keys the list and the directory may be signed by (a
    /// rotation), on top of the constructor's `serverPubkeyPin`.
    pub server_pubkey_pins: Option<Vec<String>>,
    /// Trusts whatever root the directory's operational certificate names
    /// when none is pinned: a test or a private deployment only. The `/v3`
    /// documents are still read under the composite anchors of the
    /// environment the server keys name, when they name one.
    pub allow_any_multihop_root: Option<bool>,
    /// Enables the DAITA uplink traffic-analysis defense on multihop tunnels.
    pub daita: Option<bool>,
    /// Pins DAITA to a named curated-pool machine; implies `daita`.
    pub daita_machine: Option<String>,
    /// Requests a dual-stack IPv6 allocation from exits that grant one.
    pub request_ipv6: Option<bool>,
    /// Directory to persist the anti-rollback floors, the TOFU server pin,
    /// and the anchor generation reached with the `/v3` routes a verified
    /// document came from, across restarts
    /// (`FileGenerationStore`/`FileServerKeyStore`/`FileAnchorStore`).
    /// Without it they live in memory only.
    pub state_dir: Option<String>,
    /// Registers this install as a device of the account (warren-core doc
    /// 115), through `WarrenClientBuilder::device`.
    pub device: Option<DeviceOptions>,
}

/// How the install registers as a device of the account.
#[napi(object)]
pub struct DeviceOptions {
    /// The file its identity is kept in (the SDK's format), drawn there on
    /// first use. Its directory is created.
    pub identity_path: String,
    /// `android`, `ios`, `macos`, `windows`, `linux`, `cli` or `browser`.
    pub platform: String,
    /// The app version it registers with.
    pub app_version: String,
}

// ---------------------------------------------------------------------------
// Connect-time options
// ---------------------------------------------------------------------------

/// Exit selection for `connect()`. All fields optional; an all-`None` query
/// picks the first cross-checked multihop exit.
#[napi(object)]
#[derive(Default, Clone, Debug)]
pub struct ExitQuery {
    /// Exact exit Ed25519 pubkey (64-hex), matching the warrend IPC connect
    /// message. Takes priority; combine with `country`/`city` to also require
    /// they match (normally redundant with an exact pubkey).
    pub exit_pubkey_hex: Option<String>,
    /// ISO 3166-1 alpha-2 country filter.
    pub country: Option<String>,
    /// City filter.
    pub city: Option<String>,
}

/// Multihop **entry** hop selection for `connect()`: which country/city the
/// circuit enters the Warren fleet through. The entry is always a node
/// distinct from the exit (unlinkability rule); a query only matching the
/// exit's own node fails the connect rather than silently degrading.
#[napi(object)]
#[derive(Default)]
pub struct EntryQuery {
    /// ISO 3166-1 alpha-2 country filter.
    pub country: Option<String>,
    /// City filter.
    pub city: Option<String>,
}

/// Per-connect knobs.
#[napi(object)]
#[derive(Default)]
pub struct ConnectOptions {
    /// Exit selection; `None` picks the first cross-checked exit.
    pub selector: Option<ExitQuery>,
    /// Multihop entry selection. `None` keeps the default circuit (the
    /// exit's own co-located relay). Ignored when failover candidates are
    /// set (failover rotation manages its own dialing).
    pub entry_selector: Option<EntryQuery>,
    /// Prioritized exit pubkey candidates (64-hex each) for failover: the
    /// datapath sticks with the first that connects and rotates past a broken
    /// one, wrapping around the list. When non-empty, `selector` is ignored and
    /// the self-healing datapath is always used (failover needs it).
    pub failover_exit_pubkey_hexes: Option<Vec<String>>,
    /// Also bind a local HTTP proxy (CONNECT, and plain `http://` forwarding)
    /// alongside SOCKS5.
    pub http_proxy: Option<bool>,
    /// Resolve DNS over the tunnel at this IPv4 address instead of the exit
    /// gateway forwarder. Needed for an exit that runs no DNS forwarder.
    pub dns_server: Option<String>,
    /// Self-healing datapath that keeps the local listeners stable across
    /// reconnects (default `true`, the recommended path). `false` uses the
    /// one-shot datapath instead, which additionally exposes live
    /// [`WarrenProxy::metrics`] and an async, grant-awaiting
    /// [`WarrenProxy::forward_port`] (the self-healing datapath tracks no
    /// per-session metrics upstream, and its forwarded ports establish in the
    /// background instead of awaiting the grant).
    pub supervised: Option<bool>,
    /// How a self-healing connect holds the exit or country it names (else
    /// the exit it lands on) through the signed exit list: `"prefer"`, the
    /// default, yields to a withdrawal the operator signed and comes back
    /// after the engine's hold; `"strict"` never leaves it, for a stable
    /// egress address. Read `pinState()` and `exitInUse()` for where it is.
    pub pin_policy: Option<String>,
}

/// The bound proxy listener addresses returned by `connect()`, and the
/// credentials every client of them must present (RFC 1929 on SOCKS5,
/// `Proxy-Authorization: Basic` on HTTP): the listeners refuse any client
/// without them. The password is a per-session secret; keep it out of logs,
/// argv and anything another local account can read.
#[napi(object)]
pub struct ConnectEndpoints {
    /// The SOCKS5 listener address (`ip:port`).
    pub socks5: String,
    /// The HTTP proxy listener address, if `httpProxy` was requested.
    pub http: Option<String>,
    /// The username clients present.
    pub username: String,
    /// The password clients present.
    pub password: String,
    /// The exit the tunnel lands on. With an entry selector this is still the
    /// circuit's exit, never the entry it enters by. Absent on the failover
    /// datapath, where the exit rotates among the candidates.
    pub exit: Option<TunnelExit>,
}

/// Where a tunnel's traffic leaves the Warren fleet, as the relay list names it.
#[napi(object)]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TunnelExit {
    /// ISO 3166-1 alpha-2 country code, upper-case.
    pub country: String,
    /// City name.
    pub city: String,
}

/// Names `exit` as `connect()` reports it: its country code upper-cased, and
/// its city.
fn tunnel_exit(exit: &VerifiedExit) -> TunnelExit {
    TunnelExit {
        country: exit.country.to_ascii_uppercase(),
        city: exit.city.clone(),
    }
}

/// The roots the directory's operational certificate must chain to: the ones
/// named, else the product's (the bench's in a bench build), unless the caller
/// allows any root (the SDK trusts the first root it meets when none is
/// pinned).
fn root_pins(
    single: Option<String>,
    more: Option<Vec<String>>,
    allow_any: bool,
) -> napi::Result<Vec<String>> {
    let named: Vec<String> = single.into_iter().chain(more.unwrap_or_default()).collect();
    if named.is_empty() && !allow_any {
        return default_root_pins().map_err(|_| {
            err(
                "config",
                "this build pins no multi-hop root for its channel",
            )
        });
    }
    Ok(named)
}

/// The roots pinned when the caller names none: the build channel's in the
/// contract's table, replaced (not joined) by the bench's in a bench build.
fn default_root_pins() -> Result<Vec<String>, warren_sdk::product::UnprovisionedAnchor> {
    #[cfg(feature = "bench")]
    {
        Ok(env!("WARREN_BENCH_ROOT_PINS")
            .split(',')
            .map(str::to_owned)
            .collect())
    }
    #[cfg(not(feature = "bench"))]
    {
        warren_sdk::product::TrustAnchors::resolve(warren_sdk::product::CHANNEL, None, None)
            .map(|anchors| anchors.multihop_root_pubkeys_hex)
    }
}

/// Says this addon is a bench build and names its bench: the package's loader
/// (`index.cjs`) refuses an addon exporting it, and the prebuild packaging
/// refuses the marker it carries. A product build has no such export.
#[cfg(feature = "bench")]
#[napi]
pub fn bench_build() -> String {
    format!(
        "warren-napi {} (BENCH, not for release: {})",
        env!("CARGO_PKG_VERSION"),
        env!("WARREN_BENCH_API_BASE")
    )
}

/// Names the place a pinned session leaves through as `exitInUse()` reports
/// it: its country code upper-cased, and its city.
fn place_exit(place: &ExitPlace) -> TunnelExit {
    TunnelExit {
        country: place.country.to_ascii_uppercase(),
        city: place.city.clone(),
    }
}

/// The name `pinState()` gives a pinned datapath's state, the spelling of the
/// extension protocol's `pin`.
fn pin_state_name(state: PinState) -> &'static str {
    match state {
        PinState::OnPin => "on_pin",
        PinState::Connecting => "connecting",
        PinState::PinnedLocationUnavailable => "unavailable",
        PinState::OutsidePin => "outside",
    }
}

/// A point-in-time snapshot of the multihop session counters. Only available
/// on the one-shot datapath (`connect({ supervised: false })`); `null` on the
/// self-healing datapath, which the engine does not currently instrument with
/// live counters.
#[napi(object)]
pub struct MetricsSnapshot {
    /// Total inner IP bytes sealed and sent (approximate: widened to `f64`).
    pub bytes_sent: f64,
    /// Total inner IP bytes received and opened.
    pub bytes_recv: f64,
    /// Total IP packets sent.
    pub packets_sent: f64,
    /// Total IP packets received.
    pub packets_recv: f64,
    /// Total DAITA cover-traffic frames sent.
    pub cover_packets_sent: f64,
    /// Current HPKE epoch (rotates on rekey).
    pub epoch: u32,
    /// Seconds since the session was established.
    pub uptime_secs: f64,
}

impl From<MultihopMetricsSnapshot> for MetricsSnapshot {
    fn from(s: MultihopMetricsSnapshot) -> Self {
        // widened to f64 for the JS side; a session would need to move
        // exabytes for this to lose precision.
        Self {
            bytes_sent: s.bytes_sent as f64,
            bytes_recv: s.bytes_recv as f64,
            packets_sent: s.packets_sent as f64,
            packets_recv: s.packets_recv as f64,
            cover_packets_sent: s.cover_packets_sent as f64,
            epoch: s.epoch,
            uptime_secs: s.uptime_secs as f64,
        }
    }
}

/// Transport selector for a forwarded port.
#[napi(string_enum)]
pub enum MapProtoJs {
    Tcp,
    Udp,
}

impl From<MapProtoJs> for MapProto {
    fn from(p: MapProtoJs) -> Self {
        match p {
            MapProtoJs::Tcp => MapProto::Tcp,
            MapProtoJs::Udp => MapProto::Udp,
        }
    }
}

/// Why the self-healing supervisor gave up (state `"failed"` with a definitive
/// cause), mirroring [`warren_sdk::transport::FatalCause`] across the boundary so
/// the JS side can distinguish an unauthorized account, a device-limit rejection,
/// an opaque policy refusal, a network that routes no entry relay and a device
/// clock two exits refused instead of collapsing them to one "tunnel failed"
/// kind and retrying a fatal forever. The engine owns this classification; this
/// binding maps, it never re-decides.
///
/// Read via [`WarrenProxy::fatal_cause`]. A `"failed"` reached by mere retry
/// exhaustion (a transient failure that never resolved) carries NO fatal cause,
/// so the accessor returns `null` there: a present cause is precisely the "no
/// redial or other exit will help, tell the user" signal.
#[napi(string_enum)]
pub enum FatalCauseJs {
    /// The identity has no active subscription, or is not in the exit allowlist.
    /// The user must provision or renew; retrying reproduces it.
    NotAuthorized,
    /// The account already holds its maximum simultaneous devices.
    DeviceLimit,
    /// The exit closed with the opaque policy-rejection code and no sealed cause
    /// arrived: definitive, but the specific reason is unknown to the client.
    PolicyRefused,
    /// No entry relay is reachable on this network's address families (an
    /// IPv6-only network against IPv4-only entries). Neither the account nor
    /// the fleet is at fault: the user changes network, or unpins an entry
    /// country the network cannot reach.
    NoReachableEntry,
    /// Two different exits refused this device's time for the session setup:
    /// the device clock is wrong. The user sets the date and time to
    /// automatic; renewing does not help.
    ClockSkew,
}

impl From<FatalCause> for FatalCauseJs {
    fn from(cause: FatalCause) -> Self {
        match cause {
            FatalCause::NotAuthorized => FatalCauseJs::NotAuthorized,
            FatalCause::DeviceLimit => FatalCauseJs::DeviceLimit,
            FatalCause::PolicyRefused => FatalCauseJs::PolicyRefused,
            FatalCause::NoReachableEntry => FatalCauseJs::NoReachableEntry,
            FatalCause::ClockSkew => FatalCauseJs::ClockSkew,
            // `FatalCause` is `#[non_exhaustive]`: an engine-added fatal we do not
            // yet name still crosses as a definitive refusal (never a false
            // "retryable"), matching the FFI's mapping.
            _ => FatalCauseJs::PolicyRefused,
        }
    }
}

// ---------------------------------------------------------------------------
// The live proxy session and its napi wrappers
// ---------------------------------------------------------------------------

/// The running datapath, whichever backend `connect()` chose.
enum ProxySession {
    /// One-shot multihop datapath: exposes metrics, no self-healing.
    Plain(ProxyHandle),
    /// Self-healing datapath: stable address across reconnects, no metrics.
    Supervised(SupervisedProxyHandle),
}

impl ProxySession {
    fn socks5_addr(&self) -> SocketAddr {
        match self {
            Self::Plain(h) => h.local_addr(),
            Self::Supervised(h) => h.local_addr(),
        }
    }

    fn http_addr(&self) -> Option<SocketAddr> {
        match self {
            Self::Plain(h) => h.http_addr(),
            Self::Supervised(h) => h.http_addr(),
        }
    }

    fn credentials(&self) -> &warren_sdk::net::ProxyCredentials {
        match self {
            Self::Plain(h) => h.credentials(),
            Self::Supervised(h) => h.credentials(),
        }
    }

    fn metrics(&self) -> Option<MetricsSnapshot> {
        match self {
            Self::Plain(h) => h.metrics().map(Into::into),
            Self::Supervised(_) => None,
        }
    }

    fn shutdown(self) {
        match self {
            Self::Plain(h) => h.shutdown(),
            Self::Supervised(h) => h.shutdown(),
        }
    }

    /// Spawns the state-forwarding task feeding `on_state`. The caller tracks
    /// the returned join handle and aborts it on teardown: an un-aborted
    /// forwarder could otherwise call into JS describing a session that no
    /// longer exists.
    fn spawn_state_forwarder(&self, on_state: StateFn) -> tokio::task::JoinHandle<()> {
        match self {
            Self::Plain(h) => {
                let mut rx = h.watch_state();
                tokio::spawn(async move {
                    loop {
                        let state = *rx.borrow_and_update();
                        on_state.call(
                            map_tunnel_state(state),
                            ThreadsafeFunctionCallMode::NonBlocking,
                        );
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
            }
            Self::Supervised(h) => {
                let mut rx = h.watch_state();
                tokio::spawn(async move {
                    loop {
                        let state = *rx.borrow_and_update();
                        on_state.call(
                            map_connection_state(state).to_owned(),
                            ThreadsafeFunctionCallMode::NonBlocking,
                        );
                        if rx.changed().await.is_err() {
                            break;
                        }
                    }
                })
            }
        }
    }
}

fn map_tunnel_state(state: TunnelState) -> String {
    match state {
        TunnelState::Connected => "connected",
        TunnelState::Disconnected => "disconnected",
        // `TunnelState` is `#[non_exhaustive]`.
        _ => "unknown",
    }
    .to_owned()
}

fn map_connection_state(state: ConnectionState) -> &'static str {
    match state {
        ConnectionState::Connecting => "connecting",
        ConnectionState::Connected => "connected",
        ConnectionState::Reconnecting => "reconnecting",
        ConnectionState::Draining => "draining",
        ConnectionState::Failed => "failed",
        _ => "unknown",
    }
}

/// The state-callback shape: a plain string, fatal on a JS-side throw (mirrors
/// how the FFI observer callback is fire-and-forget).
type StateFn = ThreadsafeFunction<String, ErrorStrategy::Fatal>;

/// What lives in the session slot: the datapath plus its state-forwarding
/// task, torn down together.
struct ConnectedSession {
    proxy: ProxySession,
    state_forwarder: Option<tokio::task::JoinHandle<()>>,
    /// The exit the session was built to, `None` on the failover datapath.
    exit: Option<TunnelExit>,
    /// Whether the session is held through the signed exit list, which then
    /// says where it stands and where it leaves.
    pinned: bool,
}

impl ConnectedSession {
    fn endpoints(&self) -> ConnectEndpoints {
        let credentials = self.proxy.credentials();
        ConnectEndpoints {
            socks5: self.proxy.socks5_addr().to_string(),
            http: self.proxy.http_addr().map(|a| a.to_string()),
            username: credentials.username().to_owned(),
            password: credentials.password().to_owned(),
            exit: self.exit.clone(),
        }
    }

    fn shutdown(self) {
        if let Some(task) = self.state_forwarder {
            task.abort();
        }
        self.proxy.shutdown();
    }

    /// Waits for the first session of a self-healing datapath, which dials in
    /// the background, so a connect resolves once a request sent next is
    /// carried, or rejects with why it cannot be. A `shutdown()` of `slot`
    /// ends the wait at once. The one-shot datapath is up when it returns.
    async fn first_session(
        self,
        slot: &SessionSlot<ConnectedSession>,
        client: &Client,
    ) -> napi::Result<Self> {
        let settled = match &self.proxy {
            ProxySession::Supervised(handle) => tokio::select! {
                settled = handle.first_session(warren_sdk::FIRST_SESSION_WITHIN) => {
                    settled.map_err(|e| first_session_refusal(&e, client.device_revoked()))
                }
                () = slot.shut_down() => Err(err("tunnel", "shut down while connecting")),
            },
            ProxySession::Plain(_) => Ok(()),
        };
        match settled {
            Ok(()) => Ok(self),
            Err(e) => {
                self.shutdown();
                Err(e)
            }
        }
    }
}

/// The shape of this binding's JS surface, which the TS facade checks before it
/// builds a tunnel on it (`NATIVE_BINDING_ABI` in `src/proxy/tunnel.ts`). The
/// addon is built outside `pnpm build`, so a checkout can carry one from an
/// older SDK. Bump both together whenever a field the facade reads changes.
pub const BINDING_ABI: u32 = 2;

/// Reports [`BINDING_ABI`]. An addon without this export predates it.
#[napi]
pub fn binding_abi() -> u32 {
    BINDING_ABI
}

/// A forwarded tunnel-side port (see [`WarrenProxy::forward_port`]).
#[napi]
pub struct WarrenForwardedPort {
    internal_port: u16,
    inner: tokio::sync::Mutex<Option<ForwardedPortKind>>,
}

enum ForwardedPortKind {
    /// One-shot datapath: the grant already happened (awaited inside
    /// `forward_port`), so `external_port` is fixed for this handle's life.
    Plain(ForwardedPort),
    /// Self-healing datapath: the mapping re-establishes across reconnects, so
    /// `external_port` can change and starts `None` until first granted.
    Supervised(SupervisedForwardedPort),
}

#[napi]
impl WarrenForwardedPort {
    /// The local internal port being forwarded.
    #[napi(getter)]
    pub fn internal_port(&self) -> u32 {
        u32::from(self.internal_port)
    }

    /// The external port remote peers reach the app on, or `null` if not yet
    /// granted (self-healing datapath) or after `release()`.
    #[napi]
    pub async fn external_port(&self) -> Option<u32> {
        let guard = self.inner.lock().await;
        match guard.as_ref() {
            Some(ForwardedPortKind::Plain(p)) => Some(u32::from(p.external_port())),
            Some(ForwardedPortKind::Supervised(p)) => p.external_port().map(u32::from),
            None => None,
        }
    }

    /// Releases the forward. Idempotent: a second call is a no-op.
    #[napi]
    pub async fn release(&self) {
        let taken = self.inner.lock().await.take();
        match taken {
            Some(ForwardedPortKind::Plain(p)) => p.shutdown().await,
            Some(ForwardedPortKind::Supervised(p)) => p.shutdown(),
            None => {}
        }
    }
}

// ---------------------------------------------------------------------------
// The client
// ---------------------------------------------------------------------------

/// napi-rs binding of the Warren engine's non-root proxy datapath.
#[napi]
pub struct WarrenProxy {
    client: Arc<Client>,
    address: String,
    slot: SessionSlot<ConnectedSession>,
    // Set via `onState` (a plain, non-async setter): building a
    // `ThreadsafeFunction` from a `JsFunction` must happen synchronously, on
    // the JS thread, before any `.await` (a raw `JsFunction` is not `Send` and
    // cannot be a parameter of an async napi method). The built callback itself
    // is `Send + Sync + Clone`, so it is cheap to read here and hand to
    // whichever connect attempt is next.
    on_state: std::sync::Mutex<Option<StateFn>>,
}

#[napi]
impl WarrenProxy {
    #[napi(constructor)]
    pub fn new(
        mnemonic: String,
        api_base: String,
        server_pubkey_pin: String,
        options: Option<WarrenProxyOptions>,
    ) -> napi::Result<Self> {
        let identity = WarrenIdentity::from_mnemonic(mnemonic.trim())
            .map_err(|_| err("identity", "invalid mnemonic"))?;
        let address = identity.address();
        let client = proxy_builder(
            identity,
            api_base,
            server_pubkey_pin,
            options.unwrap_or_default(),
        )?
        .build()
        .map_err(map_build_error)?;
        Ok(Self {
            client: Arc::new(client),
            address,
            slot: SessionSlot::new(),
            on_state: std::sync::Mutex::new(None),
        })
    }

    /// The signer's SS58 `wb...` address (sanity check).
    #[napi(getter)]
    pub fn address(&self) -> String {
        self.address.clone()
    }

    /// Whether this install's device was revoked from another device of the
    /// account, as the last credential refresh learned. Sticky.
    #[napi]
    pub fn device_revoked(&self) -> bool {
        self.client.device_revoked()
    }

    /// Whether the last credential refresh found the account's device cap
    /// reached. Not sticky.
    #[napi]
    pub fn device_limit_reached(&self) -> bool {
        self.client.device_limit_reached()
    }

    /// Erases the kept device identity, once revoked or logged out.
    #[napi]
    pub fn forget_device(&self) -> napi::Result<()> {
        self.client
            .forget_device()
            .map_err(|_| err("config", "the device identity could not be erased"))
    }

    /// Registers (or replaces) the state-change callback for future
    /// `connect()` calls: called with a lifecycle state string on every
    /// transition: `"connecting"`, `"connected"`, `"reconnecting"`,
    /// `"draining"`, `"failed"` on the self-healing datapath (the default), or
    /// `"connected"` / `"disconnected"` on the one-shot datapath
    /// (`supervised: false`). Call before `connect()`; it has no effect on an
    /// already-running session. Pass `null`/`undefined` to stop reporting.
    #[napi]
    pub fn on_state(&self, callback: Option<JsFunction>) -> napi::Result<()> {
        let tsfn = callback
            .map(|f| f.create_threadsafe_function(0, |ctx| Ok(vec![ctx.value])))
            .transpose()?;
        *self
            .on_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner) = tsfn;
        Ok(())
    }

    /// Brings up a real multihop tunnel and local proxy listener(s); resolves
    /// with the bound address(es). Rejects if a connect is already in flight or
    /// a session is already live (never silently orphans the first one), and
    /// after `shutdown()` (no reconnecting a shut-down client). A `shutdown()`
    /// racing an in-flight connect is honoured fail-closed: the tunnel this
    /// call would have returned is torn down instead of ever being handed back
    /// (see `lifecycle::SessionSlot`). See [`Self::on_state`] for state
    /// reporting.
    #[napi]
    pub async fn connect(&self, options: Option<ConnectOptions>) -> napi::Result<ConnectEndpoints> {
        // Snapshot the registered callback (if any) synchronously: `StateFn` is
        // `Send + Sync + Clone`, unlike the raw `JsFunction` it was built from.
        let state_fn: Option<StateFn> = self
            .on_state
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .clone();

        match self.slot.begin_connect().await {
            Ok(()) => {}
            Err(BeginConnectError::AlreadyConnecting) => {
                return Err(err("tunnel", "a connect is already in progress"))
            }
            Err(BeginConnectError::AlreadyConnected) => {
                return Err(err("tunnel", "already connected"))
            }
            Err(BeginConnectError::ShutDown) => return Err(err("tunnel", "client is shut down")),
        }

        let result = match self.build_session(options, state_fn).await {
            Ok(session) => session.first_session(&self.slot, &self.client).await,
            Err(e) => Err(e),
        };

        match self
            .slot
            .finish_connect(result, ConnectedSession::endpoints)
            .await
        {
            FinishConnect::Stored(endpoints) => Ok(endpoints),
            FinishConnect::TornDown(session) => {
                session.shutdown();
                Err(err("tunnel", "shut down while connecting"))
            }
            FinishConnect::Failed(e) => Err(e),
        }
    }

    /// Tears the tunnel down (fail-closed). Idempotent: a second call, or one
    /// racing an in-flight `connect()`, never leaves a live tunnel behind.
    #[napi]
    pub async fn shutdown(&self) {
        if let Some(session) = self.slot.shutdown().await {
            session.shutdown();
        }
    }

    /// A snapshot of the datapath's live counters, or `null` on the
    /// self-healing datapath (see [`MetricsSnapshot`]) or while not connected.
    #[napi]
    pub async fn metrics(&self) -> Option<MetricsSnapshot> {
        self.slot
            .with_connected(|s| s.proxy.metrics())
            .await
            .flatten()
    }

    /// The definitive cause the self-healing supervisor stopped on, or `null`
    /// when it is still healing, exhausted a merely-transient failure, or the
    /// session runs the one-shot datapath (no supervisor). Read it when the
    /// state callback reports `"failed"`: a present cause means no redial or
    /// other exit will help (an expired subscription, a device-limit rejection,
    /// an opaque policy refusal), so the caller must stop retrying and tell the
    /// user instead of looping "reconnecting" forever.
    #[napi]
    pub async fn fatal_cause(&self) -> Option<FatalCauseJs> {
        self.slot
            .with_connected(|s| match &s.proxy {
                ProxySession::Supervised(h) => h.last_fatal().map(FatalCauseJs::from),
                ProxySession::Plain(_) => None,
            })
            .await
            .flatten()
    }

    /// Where a session held through the signed exit list stands against the
    /// location its connect chose: `"on_pin"`, `"connecting"`,
    /// `"unavailable"` (the list withdraws it) or `"outside"` (withdrawn, and
    /// a session through another location is up until it is back). `null`
    /// for a session whose exit is fixed at connect, or while not connected.
    #[napi]
    pub async fn pin_state(&self) -> Option<String> {
        self.slot
            .with_connected(|s| match &s.proxy {
                ProxySession::Supervised(h) if s.pinned => {
                    Some(pin_state_name(h.pin_state()).to_owned())
                }
                _ => None,
            })
            .await
            .flatten()
    }

    /// Where the live session of a session held through the signed exit list
    /// leaves: after a move, the location it moved to, never the one
    /// `connect()` named. `null` with no session up, for a session whose exit
    /// is fixed at connect, or while not connected.
    #[napi]
    pub async fn exit_in_use(&self) -> Option<TunnelExit> {
        self.slot
            .with_connected(|s| match &s.proxy {
                ProxySession::Supervised(h) if s.pinned => h.exit_in_use().as_ref().map(place_exit),
                _ => None,
            })
            .await
            .flatten()
    }

    /// Proves live egress THROUGH the tunnel: runs the engine's SOCKS5
    /// egress-proof, the doc-62 contract in `warren_sdk::socks_egress` (the
    /// listener first proves it holds the session's credentials, then a bounded
    /// authenticated CONNECT to `1.1.1.1:443` goes through it). Resolves when
    /// egress is proven; rejects (`egress: ...`) when it is not, so a caller can
    /// fail closed instead of handing traffic to a tunnel that silently drops
    /// it. Rejects with `egress: not connected` before `connect()`.
    #[napi]
    pub async fn verify_egress(&self) -> napi::Result<()> {
        // Read the listener address and credentials under the lock, then probe
        // OUTSIDE it: the proof does real network I/O and must not hold the
        // session lock.
        let (socks, credentials) = self
            .slot
            .with_connected(|s| (s.proxy.socks5_addr(), s.proxy.credentials().clone()))
            .await
            .ok_or_else(|| err("egress", "not connected"))?;
        warren_sdk::socks_egress::verify_first_egress(
            socks,
            &credentials,
            warren_sdk::socks_egress::FIRST_EGRESS_VERIFY,
        )
        .await
        // Surface only the safe attempt count: the underlying probe error can
        // carry addresses (no-log), so it never crosses the boundary.
        .map_err(|e| match e {
            warren_sdk::socks_egress::FirstEgressError::Dead(dead) => err(
                "egress",
                format_args!("egress not proven after {} probe attempts", dead.attempts),
            ),
            _ => err(
                "egress",
                "the local listener did not prove it holds this session's credentials",
            ),
        })
    }

    /// Forwards a tunnel-side port: asks the exit to map `internalPort` via
    /// NAT-PMP and relays inbound connections to `localTarget` (`ip:port`).
    /// On the one-shot datapath this resolves once the exit grants the
    /// mapping; on the self-healing datapath it resolves immediately and the
    /// grant (and every re-grant across reconnects) is observed via
    /// [`WarrenForwardedPort::external_port`].
    ///
    /// Needs an exit that runs a NAT-PMP gateway; not every exit does.
    #[napi]
    pub async fn forward_port(
        &self,
        proto: MapProtoJs,
        internal_port: u32,
        local_target: String,
    ) -> napi::Result<WarrenForwardedPort> {
        let internal_port =
            u16::try_from(internal_port).map_err(|_| err("config", "invalid internal port"))?;
        let target: SocketAddr = local_target
            .parse()
            .map_err(|_| err("config", "invalid local target address"))?;
        let proto: MapProto = proto.into();

        // One-shot datapath: detach a cheap forwarder and await the grant
        // outside any lock (the engine's own doc'd pattern for this).
        let plain_forwarder = self
            .slot
            .with_connected(|s| match &s.proxy {
                ProxySession::Plain(h) => Some(h.forwarder()),
                ProxySession::Supervised(_) => None,
            })
            .await
            .flatten();
        if let Some(forwarder) = plain_forwarder {
            let forwarded = forwarder
                .forward_port(proto, internal_port, target)
                .await
                .map_err(map_sdk_error)?;
            return Ok(WarrenForwardedPort {
                internal_port: forwarded.internal_port(),
                inner: tokio::sync::Mutex::new(Some(ForwardedPortKind::Plain(forwarded))),
            });
        }

        // Self-healing datapath: `forward_port` is synchronous and returns
        // immediately; the grant (and every re-grant) happens in the
        // background and is observed via the returned handle.
        let supervised = self
            .slot
            .with_connected(|s| match &s.proxy {
                ProxySession::Supervised(h) => Some(h.forward_port(proto, internal_port, target)),
                ProxySession::Plain(_) => None,
            })
            .await
            .flatten();
        match supervised {
            Some(port) => Ok(WarrenForwardedPort {
                internal_port,
                inner: tokio::sync::Mutex::new(Some(ForwardedPortKind::Supervised(port))),
            }),
            None => Err(err("tunnel", "not connected")),
        }
    }

    /// Builds the requested datapath: resolves the exit(s), starts the
    /// one-shot or self-healing multihop proxy per `options`, and spawns the
    /// state forwarder if `state_fn` is set. Runs entirely before the slot
    /// records anything, so a `shutdown()` racing this call only takes effect
    /// once the caller passes the result to `finish_connect`.
    async fn build_session(
        &self,
        options: Option<ConnectOptions>,
        state_fn: Option<StateFn>,
    ) -> napi::Result<ConnectedSession> {
        let options = options.unwrap_or_default();
        let http_proxy = options.http_proxy.unwrap_or(false);
        let supervised = options.supervised.unwrap_or(true);
        let dns_server = match options.dns_server.as_deref() {
            Some(s) => Some(
                s.parse::<Ipv4Addr>()
                    .map_err(|_| err("config", "invalid dns server address"))?,
            ),
            None => None,
        };
        let cfg = ProxyConfig {
            socks5: "127.0.0.1:0".parse().expect("valid literal address"),
            http: http_proxy.then(|| "127.0.0.1:0".parse().expect("valid literal address")),
            dns_server,
            // Fresh per session, handed back in `ConnectEndpoints`.
            credentials: None,
        };

        let policy = pin_policy(options.pin_policy.as_deref())?;
        let failover = options.failover_exit_pubkey_hexes.unwrap_or_default();
        let mut landing = None;
        let mut pinned = false;
        let proxy = if failover.is_empty() {
            let (exits, relays) = self.single_exit_inputs().await?;
            // Every supervised connect is held through the signed exit list
            // (`dial_pin`), unless an entry selector composes the circuit,
            // which has no pinned form.
            let plan = plan_connect_with(
                &exits,
                &relays,
                options.selector.as_ref(),
                policy,
                supervised,
                options.entry_selector.is_some(),
                cfg.dns_server.is_some(),
            )?;
            let mut exit = plan.exit;
            let pin = plan.pin;
            // Named before an entry selector recomposes the circuit: what the
            // caller shows is where traffic leaves, never the hop it enters by.
            landing = Some(tunnel_exit(&exit));
            if let Some(entry_query) = options.entry_selector {
                let (entries, policy) = self.fetch_cross_checked_entries().await?;
                // Best-effort advisory: absent or garbage keeps the
                // weight-plus-client-RTT ordering (never an error).
                let advisory = self.client.fetch_path_quality().await;
                exit = compose_circuit(
                    &self.client,
                    &exit,
                    &entries,
                    &policy,
                    &entry_query,
                    advisory.as_ref(),
                )
                .ok_or_else(|| {
                    err(
                        "discovery",
                        "no cross-checked entry satisfied the entry selector and the \
                             circuit diversity policy (distinct node, different country/AS)",
                    )
                })?;
            }
            if let Some((pin, policy)) = pin {
                pinned = true;
                let listeners = warren_sdk::ProxyListeners::bind(&cfg)
                    .await
                    .map_err(map_sdk_error)?;
                ProxySession::Supervised(
                    Arc::clone(&self.client)
                        .start_proxy_supervised_pinned(pin, policy, &listeners, cfg.dns_server)
                        .await
                        .map_err(map_sdk_error)?,
                )
            } else if supervised {
                ProxySession::Supervised(
                    self.client
                        .start_proxy_supervised(&Circuit::SingleHop(exit), &cfg)
                        .await
                        .map_err(map_sdk_error)?,
                )
            } else {
                ProxySession::Plain(
                    self.client
                        .start_proxy(&Circuit::SingleHop(exit), &cfg)
                        .await
                        .map_err(map_sdk_error)?,
                )
            }
        } else {
            // Failover always needs the self-healing backend: the one-shot
            // datapath has no candidate rotation.
            let exits = self.resolve_failover_exits(&failover).await?;
            let circuits: Vec<Circuit> = exits.into_iter().map(Circuit::SingleHop).collect();
            ProxySession::Supervised(
                self.client
                    .start_proxy_supervised_failover(&circuits, &cfg)
                    .await
                    .map_err(map_sdk_error)?,
            )
        };

        let state_forwarder = state_fn.map(|f| proxy.spawn_state_forwarder(f));
        Ok(ConnectedSession {
            proxy,
            state_forwarder,
            exit: landing,
            pinned,
        })
    }

    /// Fetches the signed relay list and the multihop directory, and returns
    /// only the directory exits that are also cross-checked against the
    /// pinned relay list (the engine's documented anti-mint guard: a
    /// compromised online server key alone should not mint an accepted exit).
    async fn fetch_cross_checked_exits(&self) -> napi::Result<Vec<VerifiedExit>> {
        let selector = self.client.fetch_exits().await.map_err(map_sdk_error)?;
        let directory = self
            .client
            .fetch_multihop_directory()
            .await
            .map_err(map_sdk_error)?;
        Ok(directory
            .into_iter()
            .filter(|e| {
                selector
                    .relays()
                    .iter()
                    .any(|r| r.endpoint_id() == e.exit_ed25519_pubkey)
            })
            .collect())
    }

    /// Fetches the multihop directory's entry view, cross-checked against the
    /// pinned relay list exactly like the exits (same anti-mint guard: the
    /// dialed hop must be a node the offline roster vouches for), together with
    /// the fleet-wide [`CircuitPolicy`] that gates every entry-selected circuit.
    /// The policy is derived from the FULL verified directory, not the
    /// cross-checked subset, so its AS-diversity verdict reflects the real
    /// fleet spread.
    async fn fetch_cross_checked_entries(
        &self,
    ) -> napi::Result<(Vec<warren_sdk::discovery::VerifiedEntry>, CircuitPolicy)> {
        let selector = self.client.fetch_exits().await.map_err(map_sdk_error)?;
        let directory = self
            .client
            .fetch_multihop_directory_full()
            .await
            .map_err(map_sdk_error)?;
        let entries = directory
            .entries
            .iter()
            .filter(|e| {
                selector
                    .relays()
                    .iter()
                    .any(|r| r.endpoint_id() == e.relay_ed25519_pubkey)
            })
            .cloned()
            .collect();
        Ok((entries, directory.policy))
    }

    /// Resolves the one cross-checked exit a connect lands on for `query`:
    /// one live in the signed exit list before one a rollout withdrew (it
    /// refuses every new session), then the shared exit pick (highest weight,
    /// smallest id). An unset query matches every exit.
    /// The cross-checked exits and the signed list a single-exit connect is
    /// planned over.
    async fn single_exit_inputs(
        &self,
    ) -> napi::Result<(Vec<VerifiedExit>, Vec<warren_sdk::discovery::Relay>)> {
        let selector = self.client.fetch_exits().await.map_err(map_sdk_error)?;
        let exits = self.fetch_cross_checked_exits().await?;
        Ok((exits, selector.relays().to_vec()))
    }

    /// Resolves the cross-checked exits matching `hexes`, preserving the
    /// caller's priority order (missing/unmatched ids are silently dropped, as
    /// the FFI failover binding does).
    async fn resolve_failover_exits(&self, hexes: &[String]) -> napi::Result<Vec<VerifiedExit>> {
        let exits = self.fetch_cross_checked_exits().await?;
        let mut matched = Vec::with_capacity(hexes.len());
        for hex in hexes {
            let wanted = hex32(hex)?;
            if let Some(exit) = exits.iter().find(|e| e.exit_ed25519_pubkey == wanted) {
                matched.push(exit.clone());
            }
        }
        if matched.is_empty() {
            return Err(err(
                "discovery",
                "no cross-checked exit matched the failover candidates",
            ));
        }
        Ok(matched)
    }
}

/// Composes an entry-selected circuit: the cross-checked entries matching
/// `query` feed the SDK's ONE path-aware selection wiring
/// ([`WarrenClient::select_multihop_entry_among`]: the client's measured
/// entry-RTT history plus the path-quality advisory, gated by the shared
/// diversity policy), so this binding adds a geographic pre-filter and
/// nothing else. `None` when no matching entry forms a policy-legal
/// circuit, so a TS caller can never build a topology the app's security
/// rule forbids.
fn compose_circuit<T: warren_sdk::api::HttpTransport>(
    client: &WarrenClient<T>,
    exit: &VerifiedExit,
    entries: &[warren_sdk::discovery::VerifiedEntry],
    policy: &CircuitPolicy,
    query: &EntryQuery,
    advisory: Option<&warren_sdk::discovery::PathQualityAdvisory>,
) -> Option<VerifiedExit> {
    let matching: Vec<warren_sdk::discovery::VerifiedEntry> = entries
        .iter()
        .filter(|e| {
            query
                .country
                .as_deref()
                .is_none_or(|c| e.country.eq_ignore_ascii_case(c))
                && query
                    .city
                    .as_deref()
                    .is_none_or(|c| e.city.eq_ignore_ascii_case(c))
        })
        .cloned()
        .collect();
    client.select_multihop_entry_among(&matching, exit, policy, advisory, None)
}

/// Whether `exit` satisfies every field `query` sets.
fn query_matches(query: &ExitQuery, exit: &VerifiedExit) -> bool {
    query
        .exit_pubkey_hex
        .as_deref()
        .is_none_or(|hex| hex.eq_ignore_ascii_case(&hex::encode(exit.exit_ed25519_pubkey)))
        && query
            .country
            .as_deref()
            .is_none_or(|c| exit.country.eq_ignore_ascii_case(c))
        && query
            .city
            .as_deref()
            .is_none_or(|c| exit.city.eq_ignore_ascii_case(c))
}

/// The exit a connect lands on: one `query` matches, ranked by the
/// contract's judge of the signed exit list `relays` over the directory
/// `exits` (just fetched, so young and unexpired): known to serve first, then
/// unknown (the stall shape, where the list's marks say nothing), then
/// withdrawn (drained, parked, marked stale beside a mostly fresh fleet, or
/// dropped from the list), then the shared exit pick (highest weight, smallest
/// id). A withdrawn exit is taken only when nothing that matches is better: a
/// pinned connect then waits for it through the list. An exit this build
/// cannot seal to at or above `floor` is never taken
/// ([`warren_sdk::transport::exit_offers_seal_at`]): the dial would refuse it.
fn pick_exit(
    exits: Vec<VerifiedExit>,
    relays: &[warren_sdk::discovery::Relay],
    query: &ExitQuery,
    has_resolver: bool,
    floor: warren_sdk::KemSuite,
) -> Option<VerifiedExit> {
    let judge = warren_sdk::discovery::ListJudge::new(
        exits.iter().map(|e| e.exit_ed25519_pubkey),
        relays.iter().map(|r| (r.endpoint_id(), r.marks())),
        0,
        false,
    );
    let rank = |e: &VerifiedExit| {
        let candidacy = judge.candidacy(&e.exit_ed25519_pubkey);
        if candidacy.serves_a_return() {
            0
        } else if candidacy.may_dial() {
            1
        } else {
            2
        }
    };
    // Without a resolver of its own, the caller cannot use an exit that runs
    // no DNS forwarder, and the pinned proxy never dials one.
    let mut matching: Vec<VerifiedExit> = exits
        .into_iter()
        .filter(|e| {
            query_matches(query, e)
                && (has_resolver || !e.dns_disabled)
                && warren_sdk::transport::exit_offers_seal_at(
                    floor,
                    e.exit_mlkem768_pubkey.as_deref(),
                )
        })
        .collect();
    matching.sort_by_key(|e| (rank(e), std::cmp::Reverse(e.weight), e.exit_id));
    matching.into_iter().next()
}

/// How a connect holds its exit through the signed exit list: on the exit or
/// the country the query names, else on the exit it landed on, with
/// `policy`. Under `Prefer`, the default, the choice yields to a withdrawal
/// the operator signed for as long as it lasts and comes back after the SDK's
/// hold, never on a failed dial alone: the product rule of every Warren app
/// (incident 2026-12-01, section 5). `Strict` keeps it whatever the list
/// says, for a caller that pins an exact exit for a stable egress address.
fn dial_pin(
    query: Option<&ExitQuery>,
    landing: &VerifiedExit,
    policy: warren_sdk::PinPolicy,
) -> (warren_sdk::ExitPin, warren_sdk::PinPolicy) {
    let pin = query
        .and_then(query_pin)
        .unwrap_or(warren_sdk::ExitPin::ExitKey(landing.exit_ed25519_pubkey));
    (pin, policy)
}

/// Reads `connect({ pinPolicy })`: `prefer` when absent.
fn pin_policy(asked: Option<&str>) -> napi::Result<warren_sdk::PinPolicy> {
    match asked {
        None | Some("prefer") => Ok(warren_sdk::PinPolicy::Prefer),
        Some("strict") => Ok(warren_sdk::PinPolicy::Strict),
        Some(_) => Err(err("config", "pinPolicy is prefer or strict")),
    }
}

/// What a single-exit connect dials, decided from the signed documents
/// before any session: the connect executes it as it stands.
#[derive(Debug, Clone)]
struct ConnectPlan {
    exit: VerifiedExit,
    /// `None` for a one-shot datapath or a circuit an entry selector
    /// composes, which keep their one exit.
    pin: Option<(warren_sdk::ExitPin, warren_sdk::PinPolicy)>,
}

/// Plans a single-exit connect over the cross-checked `exits` and the signed
/// list `relays`, for a caller with no resolver of its own.
#[cfg(test)]
fn plan_connect(
    exits: &[VerifiedExit],
    relays: &[warren_sdk::discovery::Relay],
    query: Option<&ExitQuery>,
    policy: warren_sdk::PinPolicy,
    supervised: bool,
    composed_by_entry: bool,
) -> napi::Result<ConnectPlan> {
    plan_connect_with(
        exits,
        relays,
        query,
        policy,
        supervised,
        composed_by_entry,
        false,
    )
}

/// Plans a single-exit connect over the cross-checked `exits` and the signed
/// list `relays`, for a caller that has, or has not, a resolver of its own.
fn plan_connect_with(
    exits: &[VerifiedExit],
    relays: &[warren_sdk::discovery::Relay],
    query: Option<&ExitQuery>,
    policy: warren_sdk::PinPolicy,
    supervised: bool,
    composed_by_entry: bool,
    has_resolver: bool,
) -> napi::Result<ConnectPlan> {
    let default = ExitQuery::default();
    let matched = query.unwrap_or(&default);
    let mut matching = exits
        .iter()
        .filter(|e| query_matches(matched, e))
        .peekable();
    if !has_resolver && matching.peek().is_some() && matching.all(|e| e.dns_disabled) {
        return Err(map_sdk_error(SdkError::ExitDnsDisabled));
    }
    // The client's floor: the addon never lowers it from the SDK's default.
    let floor = warren_sdk::KemSuite::DEFAULT_FLOOR;
    let exit =
        pick_exit(exits.to_vec(), relays, matched, has_resolver, floor).ok_or_else(|| {
            let weakest = warren_sdk::KemSuite::Dhkem;
            if pick_exit(exits.to_vec(), relays, matched, has_resolver, weakest).is_some() {
                // Only the floor left them out: the refusal the dial would give.
                map_sdk_error(SdkError::Multihop(
                    warren_sdk::transport::MultihopError::PostQuantumUnavailable,
                ))
            } else {
                err("discovery", "no cross-checked exit matched the selector")
            }
        })?;
    let pin = (supervised && !composed_by_entry).then(|| dial_pin(query, &exit, policy));
    Ok(ConnectPlan { exit, pin })
}

/// The pin a query names: the exact exit, else its country (and city).
fn query_pin(query: &ExitQuery) -> Option<warren_sdk::ExitPin> {
    if let Some(hex) = query.exit_pubkey_hex.as_deref() {
        let key: [u8; 32] = hex::decode(hex).ok()?.try_into().ok()?;
        return Some(warren_sdk::ExitPin::ExitKey(key));
    }
    query
        .country
        .as_ref()
        .map(|country| warren_sdk::ExitPin::Location {
            country: country.clone(),
            city: query.city.clone(),
        })
}

/// The SDK client of a proxy, configured from the constructor's arguments.
fn proxy_builder(
    identity: WarrenIdentity,
    api_base: String,
    server_pubkey_pin: String,
    options: WarrenProxyOptions,
) -> napi::Result<warren_sdk::WarrenClientBuilder> {
    let mut builder = client_builder(identity).api_base(api_base);
    if let Some(hosts) = options.alternative_hosts {
        builder = builder.api_alternative_hosts(hosts);
    }
    let roots = root_pins(
        options.multihop_root_pin_hex,
        options.multihop_root_pins_hex,
        options.allow_any_multihop_root.unwrap_or(false),
    )?;
    let servers: Vec<String> = std::iter::once(server_pubkey_pin)
        .chain(options.server_pubkey_pins.unwrap_or_default())
        .collect();
    // The keys pinned as named, and the composite anchors of the one
    // environment they name: every signed document is then read from `/v3`
    // under them, the legacy route only on a 404.
    builder = builder.trust_anchors(&warren_sdk::product::TrustAnchors::from_pins(
        &servers, &roots,
    ));
    if let Some(machine) = options.daita_machine {
        builder = builder.daita_machine(machine);
    } else if options.daita.unwrap_or(false) {
        builder = builder.daita();
    }
    if options.request_ipv6.unwrap_or(false) {
        builder = builder.request_ipv6();
    }
    if let Some(state_dir) = options.state_dir.as_deref() {
        builder = keep_state(builder, std::path::Path::new(state_dir))?;
    }

    if let Some(device) = options.device {
        let platform = device_platform(&device.platform)?;
        let path = std::path::PathBuf::from(device.identity_path);
        // An identity that cannot be kept would be drawn anew at every
        // start, a new line in the account's list each time.
        if let Some(dir) = path.parent().filter(|d| !d.as_os_str().is_empty()) {
            std::fs::create_dir_all(dir)
                .map_err(|_| err("config", "the device identity directory is not usable"))?;
        }
        builder = builder.device(path, platform, device.app_version);
    }
    Ok(builder)
}

/// Keeps a proxy's client state in `dir` across restarts: the two
/// anti-rollback floors, the first-use server key, and the anchors of
/// [`anchor_store`].
fn keep_state(
    builder: warren_sdk::WarrenClientBuilder,
    dir: &std::path::Path,
) -> napi::Result<warren_sdk::WarrenClientBuilder> {
    let io_err = |_: std::io::Error| err("config", "persistence state directory is not usable");
    std::fs::create_dir_all(dir).map_err(io_err)?;
    let relay_gen = FileGenerationStore::new(dir.join("relay_generation")).map_err(io_err)?;
    let mh_gen = FileGenerationStore::new(dir.join("multihop_generation")).map_err(io_err)?;
    let key_store = FileServerKeyStore::new(dir.join("server_key")).map_err(io_err)?;
    Ok(builder
        .generation_store(Arc::new(relay_gen))
        .multihop_generation_store(Arc::new(mh_gen))
        .server_key_store(Arc::new(key_store))
        // A marks file that cannot be read heals to every route marked in
        // the SDK's store, so the proxy builds on it.
        .anchor_store(anchor_store(dir).map_err(io_err)?))
}

/// The anchors the `/v3` documents are verified under, at the generation
/// their succession chains reached, and the `/v3` routes a verified
/// document came from, kept in `dir/anchors` (the marks beside it): a
/// restarted proxy neither verifies under a generation it already left nor
/// reads the legacy route of a route that answers 404 after serving it.
fn anchor_store(dir: &std::path::Path) -> std::io::Result<Arc<dyn warren_sdk::AnchorStore>> {
    Ok(Arc::new(warren_sdk::FileAnchorStore::new(
        dir.join("anchors"),
    )?))
}

/// The SDK client every proxy of the addon is built from: `identity`, and
/// the admission its sessions are set up with.
fn client_builder(identity: WarrenIdentity) -> warren_sdk::WarrenClientBuilder {
    // Anonymous tokens only: with none (no subscription, the device limit,
    // a clock the issuer refused, an API unreachable at mint time) no setup
    // is sent, since the wallet-signed request names the account to the
    // exit. The backends retired that path on 2026-10-14.
    WarrenClient::builder()
        .identity(identity)
        .session_admission(warren_sdk::SessionAdmission::TokensOnly)
}

#[cfg(test)]
mod tests {
    use warren_sdk::discovery::VerifiedEntry;

    /// An account the token issuer refused for want of a subscription
    /// crosses as the helper's `not_authorized`, not as a generic API error.
    #[test]
    fn an_account_with_no_subscription_crosses_as_not_authorized() {
        let reason = map_client_error(ClientError::NotSubscribed).reason;
        assert!(reason.starts_with("not_authorized: "), "{reason}");
        let reason = map_sdk_error(SdkError::Api(ClientError::NotSubscribed)).reason;
        assert!(reason.starts_with("not_authorized: "), "{reason}");
    }

    /// A proxy with no session token (no subscription, the device limit, a
    /// clock the issuer refused, an API unreachable at mint time) dials an
    /// exit: the exit must never read a setup that names the wallet. The fake
    /// exit publishes no ML-KEM key, so this client's floor is the classical
    /// seal, or nothing would be dialled at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_with_no_token_sends_no_setup_naming_the_wallet() {
        let (addr, keys, exit) = warren_test_support::spawn_token_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[0x72; 32]),
        )
        .await;
        let target = VerifiedExit {
            exit_id: keys.exit_id,
            exit_ed25519_pubkey: keys.ed25519_pubkey,
            exit_x25519_multihop_pubkey: keys.x25519_pubkey,
            endpoint: addr,
            endpoint_v6: None,
            country: "ZZ".to_owned(),
            asn: 0,
            city: "Test".to_owned(),
            weight: 100,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: None,
        };
        let (identity, _phrase) = WarrenIdentity::generate();
        let client = client_builder(identity)
            .api_base("https://api.invalid")
            .allow_any_server_key()
            .min_suite(warren_sdk::KemSuite::Dhkem)
            .build()
            .expect("the client builds");

        assert!(matches!(
            client.session_admission(),
            warren_sdk::SessionAdmission::TokensOnly
        ));

        let dialled = tokio::time::timeout(
            std::time::Duration::from_secs(10),
            client.connect_multihop(&target),
        )
        .await;

        assert!(!matches!(dialled, Ok(Ok(_))), "no session without a token");
        let seen = exit.seen();
        assert!(
            !seen
                .iter()
                .any(|s| matches!(s, warren_test_support::SeenSetup::Wallet { .. })),
            "the exit read a setup naming the wallet: {seen:?}"
        );
    }

    use super::*;

    /// Offline transport: circuit composition is pure (directory data in,
    /// pick out), so the client under test must never touch HTTP.
    struct NoHttp;

    impl warren_sdk::api::HttpTransport for NoHttp {
        async fn execute(
            &self,
            _req: warren_sdk::api::HttpRequest,
        ) -> Result<warren_sdk::api::HttpResponse, warren_sdk::api::TransportError> {
            Err(warren_sdk::api::TransportError::Connect(
                "offline test transport".to_owned(),
            ))
        }
    }

    #[test]
    fn a_first_session_that_did_not_come_up_crosses_as_the_helpers_kinds() {
        let within = std::time::Duration::from_secs(30);
        let cases = [
            (
                FirstSessionError::Refused(FatalCause::NotAuthorized),
                "not_authorized",
            ),
            (
                FirstSessionError::Refused(FatalCause::DeviceLimit),
                "device_limit",
            ),
            (FirstSessionError::Refused(FatalCause::Banned), "banned"),
            (
                FirstSessionError::Refused(FatalCause::PolicyRefused),
                "policy_refused",
            ),
            (
                FirstSessionError::Refused(FatalCause::NoReachableEntry),
                "no_reachable_entry",
            ),
            (
                FirstSessionError::Refused(FatalCause::ClockSkew),
                "clock_skew",
            ),
            (
                FirstSessionError::NotWithin {
                    within,
                    pin: PinState::Connecting,
                },
                "exit_unreachable",
            ),
            (
                FirstSessionError::NotWithin {
                    within,
                    pin: PinState::PinnedLocationUnavailable,
                },
                "location_unavailable",
            ),
            (FirstSessionError::Stopped, "tunnel"),
        ];
        for (error, kind) in cases {
            let reason = map_first_session_error(&error).reason;
            let (got, message) = reason.split_once(": ").expect("kind: message");
            assert_eq!(got, kind, "{error:?}");
            assert!(!message.is_empty(), "{error:?} says why");
        }
    }

    /// A device revoked from another device of the account stops the
    /// datapath as `NotAuthorized`, as a missing subscription does; the
    /// client tells the two apart, and the binding answers each with the
    /// helper's code for it (`first_session_refusal` in its `engine.rs`).
    #[test]
    fn a_revoked_device_crosses_as_device_revoked_not_as_not_authorized() {
        let refused = FirstSessionError::Refused(FatalCause::NotAuthorized);
        let revoked = first_session_refusal(&refused, true).reason;
        assert!(revoked.starts_with("device_revoked: "), "{revoked}");
        let unsubscribed = first_session_refusal(&refused, false).reason;
        assert!(
            unsubscribed.starts_with("not_authorized: "),
            "{unsubscribed}"
        );
        // Every other cause keeps its own kind, revoked or not.
        let capped = FirstSessionError::Refused(FatalCause::DeviceLimit);
        let capped = first_session_refusal(&capped, true).reason;
        assert!(capped.starts_with("device_limit: "), "{capped}");
    }

    fn test_client() -> WarrenClient<NoHttp> {
        let (identity, _mnemonic) = WarrenIdentity::generate();
        WarrenClient::builder()
            .identity(identity)
            .api_base("https://api.invalid")
            .server_pubkey_pin("0".repeat(64))
            .multihop_root_pubkey_pin("0".repeat(64))
            .build_with_transport(NoHttp)
            .expect("offline client builds")
    }

    #[test]
    fn reads_every_registrable_platform_and_refuses_the_rest() {
        for (name, platform) in [
            ("android", DevicePlatform::Android),
            ("ios", DevicePlatform::Ios),
            ("macos", DevicePlatform::Macos),
            ("windows", DevicePlatform::Windows),
            ("linux", DevicePlatform::Linux),
            ("cli", DevicePlatform::Cli),
            ("browser", DevicePlatform::Browser),
        ] {
            assert_eq!(device_platform(name).ok(), Some(platform), "{name}");
        }
        for refused in ["other", "vision_os", "", "Browser"] {
            let e = device_platform(refused).expect_err(refused);
            assert!(e.reason.starts_with("config: "), "{refused}: {}", e.reason);
        }
    }

    #[test]
    fn a_device_refusal_crosses_as_its_own_kind() {
        let revoked = map_client_error(ClientError::DeviceRevoked {
            revocation: None,
            revocation_v2: None,
        });
        assert!(
            revoked.reason.starts_with("device_revoked: "),
            "{}",
            revoked.reason
        );
        let capped = map_client_error(ClientError::DeviceLimitReached);
        assert!(
            capped.reason.starts_with("device_limit: "),
            "{}",
            capped.reason
        );
    }

    #[test]
    fn an_api_refusing_this_build_crosses_as_update_required() {
        let api = map_client_error(ClientError::UpdateRequired);
        assert!(
            api.reason.starts_with("update_required: "),
            "{}",
            api.reason
        );
        let exit = map_first_session_error(&FirstSessionError::Refused(FatalCause::UpdateRequired));
        assert!(
            exit.reason.starts_with("update_required: "),
            "{}",
            exit.reason
        );
    }

    /// An account that moved to another recovery phrase (decision D17) is
    /// closed for good, so it crosses as its own kind, never as `api`.
    #[test]
    fn an_account_that_moved_crosses_as_account_closed() {
        let api = map_client_error(ClientError::AccountClosed);
        assert!(api.reason.starts_with("account_closed: "), "{}", api.reason);
    }

    #[test]
    fn maps_each_engine_fatal_cause_to_its_own_boundary_kind() {
        // The A4 bug is collapsing every fatal to one kind so a subscription
        // rejection loops forever: each engine verdict must cross as a DISTINCT
        // machine-readable kind the JS side can stop on.
        assert!(matches!(
            FatalCauseJs::from(FatalCause::NotAuthorized),
            FatalCauseJs::NotAuthorized
        ));
        assert!(matches!(
            FatalCauseJs::from(FatalCause::DeviceLimit),
            FatalCauseJs::DeviceLimit
        ));
        assert!(matches!(
            FatalCauseJs::from(FatalCause::PolicyRefused),
            FatalCauseJs::PolicyRefused
        ));
    }

    #[test]
    fn a_network_that_routes_no_entry_crosses_as_its_own_kind_not_a_policy_refusal() {
        // Read as a policy refusal, it tells the user their account was
        // refused when the fix is changing network.
        assert!(matches!(
            FatalCauseJs::from(FatalCause::NoReachableEntry),
            FatalCauseJs::NoReachableEntry
        ));
    }

    #[test]
    fn a_device_clock_two_exits_refused_crosses_as_its_own_kind_not_a_policy_refusal() {
        // Read as a policy refusal, it tells the user their account was
        // refused when the fix is setting the clock to automatic.
        assert!(matches!(
            FatalCauseJs::from(FatalCause::ClockSkew),
            FatalCauseJs::ClockSkew
        ));
    }

    fn listed(tag: u8, active: bool) -> warren_sdk::discovery::Relay {
        warren_sdk::discovery::Relay::new(
            [tag; 32],
            warren_sdk::discovery::ExitId::from_bytes([tag; 16]),
            vec![format!("198.51.100.{tag}:443").parse().unwrap()],
            warren_sdk::discovery::Location::new("zz", "City"),
            100,
            active,
        )
    }

    fn nl_query() -> ExitQuery {
        ExitQuery {
            exit_pubkey_hex: None,
            country: Some("nl".into()),
            city: None,
        }
    }

    #[test]
    fn a_connect_lands_on_a_live_exit_over_one_the_list_marks_stale() {
        let exits = vec![exit(1, "NL", "Amsterdam"), exit(2, "NL", "Amsterdam")];
        let relays = vec![listed(1, true).with_stale(true), listed(2, true)];

        assert_eq!(
            pick_exit(exits, &relays, &nl_query(), false, FLOOR).map(|e| e.exit_id),
            Some([2; 16])
        );
    }

    #[test]
    fn a_connect_lands_on_a_live_exit_over_one_a_rollout_drained() {
        let exits = vec![exit(1, "NL", "Amsterdam"), exit(2, "NL", "Amsterdam")];
        let relays = vec![listed(1, false), listed(2, true)];

        assert_eq!(
            pick_exit(exits, &relays, &nl_query(), false, FLOOR).map(|e| e.exit_id),
            Some([2; 16])
        );
    }

    #[test]
    fn a_connect_holds_what_it_landed_on_or_named_with_the_policy_asked_prefer_by_default() {
        // 2026-12-01: a rollout drained the only exit of a chosen country and
        // a strict client had no service for the whole drain: a choice yields
        // to the signed list's withdrawal by default. A caller that pins an
        // exact exit for a stable egress address asks for strict.
        let exits = vec![exit(3, "NL", "Amsterdam")];
        let relays = vec![listed(3, true)];
        let by_key = ExitQuery {
            exit_pubkey_hex: Some(hex::encode([3; 32])),
            ..ExitQuery::default()
        };
        for (asked, policy) in [
            (None, warren_sdk::PinPolicy::Prefer),
            (Some("prefer"), warren_sdk::PinPolicy::Prefer),
            (Some("strict"), warren_sdk::PinPolicy::Strict),
        ] {
            let policy_asked = pin_policy(asked).expect("a known policy");
            assert_eq!(policy_asked, policy);
            for query in [None, Some(nl_query()), Some(by_key.clone())] {
                let plan = plan_connect(&exits, &relays, query.as_ref(), policy_asked, true, false)
                    .expect("an exit");
                let (pin, held) = plan.pin.expect("a supervised connect is pinned");
                assert_eq!(held, policy, "{asked:?} {query:?}");
                let expected = match query.as_ref().and_then(|q| q.country.clone()) {
                    Some(country) => warren_sdk::ExitPin::Location {
                        country,
                        city: None,
                    },
                    None => warren_sdk::ExitPin::ExitKey([3; 32]),
                };
                assert_eq!(pin, expected);
            }
        }
        assert!(pin_policy(Some("loose")).is_err());
    }

    #[test]
    fn a_one_shot_or_entry_composed_connect_keeps_its_one_exit() {
        let exits = vec![exit(3, "NL", "Amsterdam")];
        let relays = vec![listed(3, true)];
        let one_shot = plan_connect(
            &exits,
            &relays,
            None,
            warren_sdk::PinPolicy::Prefer,
            false,
            false,
        )
        .expect("an exit");
        assert_eq!(one_shot.pin, None);
        let composed = plan_connect(
            &exits,
            &relays,
            None,
            warren_sdk::PinPolicy::Prefer,
            true,
            true,
        )
        .expect("an exit");
        assert_eq!(composed.pin, None);
    }

    #[test]
    fn a_connect_without_a_resolver_never_lands_on_an_exit_that_runs_no_dns() {
        let mut heavy = exit(1, "NL", "Amsterdam");
        heavy.weight = 500;
        heavy.dns_disabled = true;
        let exits = vec![heavy, exit(2, "DE", "Frankfurt")];
        let relays = vec![listed(1, true), listed(2, true)];
        let plan = plan_connect(
            &exits,
            &relays,
            None,
            warren_sdk::PinPolicy::Prefer,
            true,
            false,
        )
        .expect("an exit");
        assert_eq!(plan.exit.exit_id, [2; 16]);
        let with_resolver = pick_exit(exits.clone(), &relays, &ExitQuery::default(), true, FLOOR);
        assert_eq!(with_resolver.map(|e| e.exit_id), Some([1; 16]));
        assert!(
            plan_connect(
                &exits,
                &relays,
                Some(&nl_query()),
                warren_sdk::PinPolicy::Prefer,
                true,
                false,
            )
            .is_err(),
            "every NL exit runs no DNS forwarder"
        );
    }

    #[test]
    fn a_connect_never_lands_on_an_exit_below_the_seal_floor() {
        // The heavier exit publishes no post-quantum seal key: the dial
        // would refuse it under the default floor, so the pick leaves it out.
        let mut classical = exit(1, "NL", "Amsterdam");
        classical.weight = 500;
        classical.exit_mlkem768_pubkey = None;
        let exits = vec![classical, exit(2, "NL", "Amsterdam")];
        let relays = vec![listed(1, true), listed(2, true)];

        let picked = |floor| pick_exit(exits.clone(), &relays, &nl_query(), false, floor);
        assert_eq!(picked(FLOOR).map(|e| e.exit_id), Some([2; 16]));
        // Under a classical floor the heavier exit wins: the floor alone
        // left it out.
        assert_eq!(
            picked(warren_sdk::KemSuite::Dhkem).map(|e| e.exit_id),
            Some([1; 16])
        );
        let plan = plan_connect(
            &exits,
            &relays,
            Some(&nl_query()),
            warren_sdk::PinPolicy::Prefer,
            true,
            false,
        )
        .expect("an exit");
        assert_eq!(
            plan.exit.exit_id, [2; 16],
            "a connect applies the default floor"
        );

        // A seal key that does not decode offers nothing, at any floor.
        let mut malformed = exit(3, "NL", "Amsterdam");
        malformed.exit_mlkem768_pubkey = Some(vec![0; 7]);
        let only = [listed(3, true)];
        let malformed_pick =
            |floor| pick_exit(vec![malformed.clone()], &only, &nl_query(), false, floor);
        assert!(malformed_pick(warren_sdk::KemSuite::Dhkem).is_none());
        assert!(malformed_pick(FLOOR).is_none());
    }

    #[test]
    fn a_connect_whose_every_exit_is_below_the_floor_is_refused_as_the_dial_refuses_it() {
        let mut classical = exit(1, "NL", "Amsterdam");
        classical.exit_mlkem768_pubkey = None;
        let plan = |exits: &[VerifiedExit]| {
            plan_connect(
                exits,
                &[listed(1, true)],
                Some(&nl_query()),
                warren_sdk::PinPolicy::Prefer,
                true,
                false,
            )
        };
        let refused = plan(&[classical]).expect_err("the only exit is below the floor");
        let dial = map_sdk_error(SdkError::Multihop(
            warren_sdk::transport::MultihopError::PostQuantumUnavailable,
        ));
        assert_eq!(refused.reason, dial.reason);

        let mut malformed = exit(1, "NL", "Amsterdam");
        malformed.exit_mlkem768_pubkey = Some(vec![0; 7]);
        let none = plan(&[malformed]).expect_err("no exit offers any seal");
        assert!(none.reason.starts_with("discovery: "), "{}", none.reason);
    }

    /// The floor a production connect applies.
    const FLOOR: warren_sdk::KemSuite = warren_sdk::KemSuite::DEFAULT_FLOOR;

    /// The length of the ML-KEM-768 seal key half the engine reads
    /// (warrenguard `MLKEM768_ENCAPS_KEY_LEN`): a fixture exit offers the
    /// post-quantum seal, as the fleet's do.
    const PQ_SEAL_KEY_LEN: usize = 1184;

    fn exit(tag: u8, country: &str, city: &str) -> VerifiedExit {
        exit_asn(tag, country, city, 0)
    }

    fn exit_asn(tag: u8, country: &str, city: &str, asn: u32) -> VerifiedExit {
        VerifiedExit {
            exit_id: [tag; 16],
            exit_ed25519_pubkey: [tag; 32],
            exit_x25519_multihop_pubkey: [tag; 32],
            endpoint: format!("198.51.100.{tag}:443").parse().unwrap(),
            endpoint_v6: None,
            country: country.to_owned(),
            asn,
            city: city.to_owned(),
            weight: 100,
            dns_disabled: false,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_mlkem768_pubkey: Some(vec![tag; PQ_SEAL_KEY_LEN]),
        }
    }

    fn entry(tag: u8, country: &str, city: &str) -> VerifiedEntry {
        entry_asn(tag, country, city, 0)
    }

    fn entry_weight(tag: u8, country: &str, city: &str, weight: u64) -> VerifiedEntry {
        let mut e = entry_asn(tag, country, city, 0);
        e.weight = weight;
        e
    }

    fn entry_asn(tag: u8, country: &str, city: &str, asn: u32) -> VerifiedEntry {
        VerifiedEntry {
            relay_ed25519_pubkey: [tag; 32],
            endpoint: format!("198.51.100.{tag}:443").parse().unwrap(),
            endpoint_v6: None,
            country: country.to_owned(),
            asn,
            city: city.to_owned(),
            weight: 100,
            cover_domain: None,
            tcp_fallback: false,
            edge_cert_sha256: None,
            exit_id: [tag; 16],
        }
    }

    /// The fleet-wide policy for a set of entries (their AS spread), matching
    /// how production derives it from the verified directory.
    fn policy_of(entries: &[VerifiedEntry]) -> CircuitPolicy {
        CircuitPolicy::from_asns(entries.iter().map(|e| e.asn))
    }

    #[test]
    fn composes_a_circuit_through_the_requested_entry_country() {
        let exit = exit(1, "DE", "Kassel");
        let entries = vec![entry(1, "DE", "Kassel"), entry(2, "nl", "Amsterdam")];
        let q = EntryQuery {
            country: Some("NL".to_owned()),
            city: None,
        };
        let dialed = compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &q,
            None,
        )
        .expect("nl entry exists");
        assert_eq!(dialed.endpoint, entries[1].endpoint, "dials the NL relay");
        assert_eq!(dialed.exit_id, exit.exit_id, "still routes to the DE exit");
    }

    #[test]
    fn never_composes_through_the_exits_own_node() {
        // The only entry matching the query is the exit's own node: the
        // unlinkability rule must refuse it rather than fall back silently.
        let exit = exit(1, "DE", "Kassel");
        let entries = vec![entry(1, "DE", "Kassel"), entry(2, "NL", "Amsterdam")];
        let q = EntryQuery {
            country: Some("DE".to_owned()),
            city: None,
        };
        assert!(compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &q,
            None
        )
        .is_none());
    }

    #[test]
    fn an_empty_entry_query_picks_any_distinct_node() {
        let exit = exit(1, "DE", "Kassel");
        let entries = vec![entry(1, "DE", "Kassel"), entry(2, "SG", "Singapore")];
        let q = EntryQuery::default();
        let dialed = compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &q,
            None,
        )
        .expect("distinct node exists");
        assert_eq!(dialed.endpoint, entries[1].endpoint);
    }

    #[test]
    fn city_filter_narrows_the_entry() {
        let exit = exit(1, "DE", "Kassel");
        let entries = vec![entry(2, "NL", "Amsterdam"), entry(3, "NL", "Rotterdam")];
        let q = EntryQuery {
            country: Some("nl".to_owned()),
            city: Some("rotterdam".to_owned()),
        };
        let dialed = compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &q,
            None,
        )
        .expect("rotterdam entry");
        assert_eq!(dialed.endpoint, entries[1].endpoint);
    }

    #[test]
    fn two_legal_candidates_follow_the_shared_weight_order_not_list_order() {
        // The convergence guard: composition must ride the SDK's shared
        // path-aware selection (highest weight product, id tie-break),
        // never this binding's historical first-match-in-list pick.
        let exit = exit(1, "DE", "Kassel");
        let light_first = entry_weight(2, "NL", "Amsterdam", 100);
        let heavy_second = entry_weight(3, "NL", "Rotterdam", 500);
        let entries = vec![light_first, heavy_second.clone()];
        let q = EntryQuery {
            country: Some("NL".to_owned()),
            city: None,
        };
        let dialed = compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &q,
            None,
        )
        .expect("legal candidates exist");
        assert_eq!(
            dialed.endpoint, heavy_second.endpoint,
            "the heavier entry must win regardless of list position"
        );
    }

    #[cfg(not(feature = "bench"))]
    #[test]
    fn a_proxy_naming_no_root_pins_the_channel_root_unless_it_allows_any() {
        // "Empty = root TOFU" in the SDK: an entry point that leaves the root
        // unnamed must not leave it unpinned, and a channel with no root in
        // the contract's table refuses rather than pins nothing.
        match warren_sdk::product::CHANNEL
            .environment()
            .multihop_root_pubkeys_hex()
        {
            Ok(roots) => assert_eq!(
                root_pins(None, None, false).expect("pinned"),
                roots.iter().map(|r| (*r).to_owned()).collect::<Vec<_>>()
            ),
            Err(_) => assert!(root_pins(None, None, false).is_err()),
        }
        assert!(root_pins(None, Some(Vec::new()), true)
            .expect("any")
            .is_empty());
        assert_eq!(
            root_pins(Some("aa".repeat(32)), Some(vec!["bb".repeat(32)]), false).expect("named"),
            vec!["aa".repeat(32), "bb".repeat(32)]
        );
    }

    #[cfg(feature = "bench")]
    #[test]
    fn a_bench_addon_pins_the_bench_root_in_place_of_the_product_and_says_bench() {
        let roots = root_pins(None, None, false).expect("a bench names its roots");
        assert!(!roots.is_empty());
        assert!(!roots
            .iter()
            .any(|r| r == warren_sdk::product::MULTIHOP_ROOT_PUBKEY_HEX));
        assert!(bench_build().contains("BENCH, not for release"));
    }

    #[test]
    fn the_sdks_pin_states_are_named_as_the_extension_protocol_spells_them() {
        assert_eq!(pin_state_name(PinState::OnPin), "on_pin");
        assert_eq!(pin_state_name(PinState::Connecting), "connecting");
        assert_eq!(
            pin_state_name(PinState::PinnedLocationUnavailable),
            "unavailable"
        );
        assert_eq!(pin_state_name(PinState::OutsidePin), "outside");
    }

    #[test]
    fn names_the_place_in_use_by_its_upper_case_country_and_its_city() {
        let place = ExitPlace {
            country: "de".to_owned(),
            city: "Frankfurt".to_owned(),
        };
        assert_eq!(
            place_exit(&place),
            TunnelExit {
                country: "DE".to_owned(),
                city: "Frankfurt".to_owned(),
            }
        );
    }

    #[test]
    fn names_the_exit_by_its_upper_case_country_and_its_city() {
        assert_eq!(
            tunnel_exit(&exit(1, "ro", "Bucharest")),
            TunnelExit {
                country: "RO".to_owned(),
                city: "Bucharest".to_owned(),
            }
        );
    }

    #[test]
    fn an_entry_selected_circuit_is_named_by_its_exit_never_its_entry() {
        let exit = exit(1, "DE", "Kassel");
        let entries = vec![entry(2, "NL", "Amsterdam")];
        let dialed = compose_circuit(
            &test_client(),
            &exit,
            &entries,
            &policy_of(&entries),
            &EntryQuery::default(),
            None,
        )
        .expect("the NL entry composes");
        assert_eq!(dialed.endpoint, entries[0].endpoint, "dials the NL entry");
        let named = tunnel_exit(&dialed);
        assert_eq!(named.country, "DE");
        assert_eq!(named.city, "Kassel");
    }

    #[test]
    fn rejects_a_same_country_or_same_as_entry() {
        // A DE exit on AS100, on a fleet also spanning AS200. The country- and
        // AS-diversity rule must reject a same-country entry AND a same-AS
        // entry, and accept only the country- and AS-diverse one, so a TS
        // client cannot build the topology the app forbids.
        let exit = exit_asn(1, "DE", "Kassel", 100);
        let same_country = entry_asn(2, "DE", "Berlin", 200);
        let same_as = entry_asn(3, "NL", "Amsterdam", 100);
        let diverse = entry_asn(4, "NL", "Rotterdam", 200);
        let entries = vec![same_country.clone(), same_as.clone(), diverse.clone()];
        let policy = policy_of(&entries);
        assert!(policy.as_diversity_required());

        let q = EntryQuery {
            country: Some("DE".to_owned()),
            city: None,
        };
        assert!(
            compose_circuit(&test_client(), &exit, &entries, &policy, &q, None).is_none(),
            "a same-country entry must be refused"
        );

        let q = EntryQuery {
            country: Some("NL".to_owned()),
            city: Some("amsterdam".to_owned()),
        };
        assert!(
            compose_circuit(&test_client(), &exit, &entries, &policy, &q, None).is_none(),
            "a same-AS entry must be refused on a multi-AS fleet"
        );

        let q = EntryQuery {
            country: Some("NL".to_owned()),
            city: Some("rotterdam".to_owned()),
        };
        let dialed = compose_circuit(&test_client(), &exit, &entries, &policy, &q, None)
            .expect("the country- and AS-diverse entry composes");
        assert_eq!(dialed.endpoint, diverse.endpoint);
        assert_eq!(dialed.exit_id, exit.exit_id);
    }
}

#[cfg(test)]
mod v3_state {
    //! What a proxy given a state directory keeps across a restart of its
    //! `/v3` reads: the routes a verified document came from, whose later
    //! 404 stays a refusal, and the anchor generation reached along a
    //! succession chain; and the anchors it follows.

    use std::collections::HashMap;
    use std::sync::Mutex;

    use ed25519_dalek::SigningKey as LegacyKey;
    use warren_contract::product::{Anchor, AnchorSuccessionChain};
    use warren_contract::v3_read::FollowedAnchor;
    use warren_discovery_core::suite_types::{
        AnchorKey, HolderSeed, KeyClass, KeyPurpose, PolicyRow, SigAlg, SigPolicy, SigningKey,
        TrustAnchor,
    };
    use warren_discovery_core::{
        sign_relay_list_v2, sign_relay_list_v3, DirectoryTrustV3, EnvelopeTrust, RelayListV3,
    };
    use warren_sdk::api::{
        FollowedAnchors, HttpRequest, HttpResponse, HttpTransport, TransportError,
    };
    use warrenguard_suite::signature::{SignedSuccession, SuccessionStatement};

    use super::*;

    const BASE: &str = "https://api.example.test";
    const SUBJECT: &str = "warren/test/server";

    /// Answers each path from a table, 404 for any other, and records every
    /// path asked.
    #[derive(Clone, Default)]
    struct Routes {
        answers: Arc<Mutex<HashMap<String, (u16, String)>>>,
        asked: Arc<Mutex<Vec<String>>>,
    }

    impl Routes {
        fn serve(&self, path: &str, status: u16, body: impl Into<String>) -> &Self {
            self.answers
                .lock()
                .unwrap()
                .insert(path.to_owned(), (status, body.into()));
            self
        }

        fn asked(&self, path: &str) -> bool {
            self.asked.lock().unwrap().iter().any(|p| p == path)
        }
    }

    impl HttpTransport for Routes {
        async fn execute(&self, request: HttpRequest) -> Result<HttpResponse, TransportError> {
            let path = request
                .url
                .strip_prefix(BASE)
                .unwrap_or(&request.url)
                .to_owned();
            self.asked.lock().unwrap().push(path.clone());
            let (status, body) = self
                .answers
                .lock()
                .unwrap()
                .get(&path)
                .cloned()
                .unwrap_or((404, "not found".to_owned()));
            Ok(HttpResponse::new(status, body.into_bytes()))
        }
    }

    fn composite(seed: u8) -> SigningKey {
        SigningKey::derive(
            &HolderSeed::from_bytes([seed; 32]),
            KeyClass::new("server").unwrap(),
            SigAlg::ANCHOR,
            KeyPurpose::Objects,
        )
        .unwrap()
    }

    fn row() -> PolicyRow {
        PolicyRow::new(
            SigPolicy::Hybrid,
            vec![SigAlg::ANCHOR],
            vec![SigAlg::ANCHOR],
            Vec::new(),
        )
        .unwrap()
    }

    fn signs_objects(key: &SigningKey) -> AnchorKey {
        AnchorKey {
            key: key.public_key().clone(),
            purpose: KeyPurpose::Objects,
        }
    }

    /// The server anchor at generation 1 under `key`, held as given.
    fn held(key: &SigningKey) -> EnvelopeTrust {
        EnvelopeTrust {
            anchor: TrustAnchor::new(SUBJECT.as_bytes().to_vec(), 1, vec![signs_objects(key)]),
            row: row(),
        }
    }

    /// The statement that moves the server anchor to `generation`, held by
    /// `next`, signed by the generation it replaces.
    fn statement(signer: &SigningKey, next: &SigningKey, generation: u64) -> String {
        let statement = SuccessionStatement {
            subject: SUBJECT.as_bytes().to_vec(),
            generation,
            keys: vec![signs_objects(next)],
        };
        hex::encode(
            SignedSuccession::sign(&statement, &[(signer, [7; 32])])
                .unwrap()
                .encode(),
        )
    }

    fn chain(statements: &[String]) -> String {
        serde_json::to_string(&AnchorSuccessionChain {
            subject: SUBJECT.to_owned(),
            statements_hex: statements.to_vec(),
        })
        .unwrap()
    }

    fn window() -> (u64, u64) {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        (now - 60, now + 3600)
    }

    /// The `/v3` list, generation 7, signed by `signer`.
    fn v3(signer: &SigningKey) -> String {
        let (signed_at, expires_at) = window();
        let list = RelayListV3 {
            nodes: Vec::new(),
            generation: 7,
            signed_at,
            expires_at,
            evicted: Vec::new(),
            seal_rotations: Vec::new(),
        };
        serde_json::to_string(&sign_relay_list_v3(&list, &[signer]).unwrap()).unwrap()
    }

    /// The `/v2` list, generation 9 (above the `/v3` one, so only the route
    /// it is read from can refuse it), signed by `legacy`.
    fn v2(legacy: &LegacyKey) -> String {
        let (signed_at, expires_at) = window();
        serde_json::to_string(&sign_relay_list_v2(
            Vec::new(),
            legacy,
            9,
            signed_at,
            expires_at,
        ))
        .unwrap()
    }

    /// The proxy's client, pinning `legacy` for the `/v2` list, with the
    /// state directory `dir`.
    fn builder(dir: &std::path::Path, legacy: &LegacyKey) -> warren_sdk::WarrenClientBuilder {
        let (identity, _mnemonic) = WarrenIdentity::generate();
        proxy_builder(
            identity,
            BASE.to_owned(),
            hex::encode(legacy.verifying_key().as_bytes()),
            WarrenProxyOptions {
                allow_any_multihop_root: Some(true),
                state_dir: Some(dir.to_string_lossy().into_owned()),
                ..WarrenProxyOptions::default()
            },
        )
        .expect("the state directory is usable")
    }

    #[tokio::test]
    async fn a_v3_route_that_served_a_verified_list_refuses_its_404_after_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (server, root, legacy) = (composite(1), composite(2), LegacyKey::from_bytes(&[3; 32]));
        let trust = DirectoryTrustV3 {
            server: held(&server),
            root: held(&root),
        };
        let routes = Routes::default();
        routes
            .serve("/v3/exits", 200, v3(&server))
            .serve("/v2/exits", 200, v2(&legacy));
        builder(dir.path(), &legacy)
            .directory_trust_v3(trust.clone())
            .build_with_transport(routes)
            .expect("build")
            .fetch_exits()
            .await
            .expect("the /v3 list");

        let restarted = Routes::default();
        restarted.serve("/v2/exits", 200, v2(&legacy));
        let refused = builder(dir.path(), &legacy)
            .directory_trust_v3(trust)
            .build_with_transport(restarted.clone())
            .expect("build")
            .fetch_exits()
            .await
            .expect_err("a 404 on a route that served a verified list is refused");

        assert!(
            matches!(
                refused,
                SdkError::Api(ClientError::DocumentWithdrawn { .. })
            ),
            "{refused:?}"
        );
        assert!(
            !restarted.asked("/v2/exits"),
            "the legacy route is never read"
        );
        assert_eq!(
            map_sdk_error(refused).reason,
            "discovery: the API withdrew a signed document it served before"
        );
    }

    #[tokio::test]
    async fn the_anchor_generation_reached_is_kept_across_a_restart() {
        let dir = tempfile::tempdir().unwrap();
        let (first, second, legacy) = (composite(1), composite(4), LegacyKey::from_bytes(&[3; 32]));
        let followed = |dir: &std::path::Path| {
            FollowedAnchors::new(
                FollowedAnchor::new(
                    TrustAnchor::new(SUBJECT.as_bytes().to_vec(), 1, vec![signs_objects(&first)]),
                    row(),
                    row(),
                ),
                None,
                anchor_store(dir).expect("the anchor file opens"),
            )
        };
        let routes = Routes::default();
        routes
            .serve(
                "/v3/anchors/server/succession",
                200,
                chain(&[statement(&first, &second, 2)]),
            )
            .serve("/v3/exits", 200, v3(&second));
        builder(dir.path(), &legacy)
            .followed_anchors(followed(dir.path()))
            .build_with_transport(routes)
            .expect("build")
            .fetch_exits()
            .await
            .expect("the /v3 list under the generation the chain reached");

        let anchors = followed(dir.path());
        assert_eq!(anchors.generation(Anchor::ServerKey), Some(2));
        // The succession route no longer answers: the generation kept is
        // what verifies the list.
        let restarted = Routes::default();
        restarted.serve("/v3/exits", 200, v3(&second));
        let client = builder(dir.path(), &legacy)
            .followed_anchors(anchors)
            .build_with_transport(restarted.clone())
            .expect("build");
        client
            .fetch_exits()
            .await
            .expect("the /v3 list under the generation kept");

        restarted.serve("/v3/exits", 404, "not found");
        assert!(matches!(
            client.fetch_exits().await,
            Err(SdkError::Api(ClientError::DocumentWithdrawn { .. }))
        ));
    }

    #[test]
    fn a_proxy_follows_the_anchors_its_pins_name_through_the_sdk() {
        use warren_sdk::product::{Channel, TrustAnchors};

        let beta = TrustAnchors::resolve(Channel::Beta, None, None).expect("beta is provisioned");
        let server = beta.server_pubkeys_hex[0].clone();
        // What the proxy follows, and what `TrustAnchors::from_pins` names
        // for the same pins: the rule is the SDK's alone.
        let followed = |roots: Option<Vec<String>>| {
            let (identity, _mnemonic) = WarrenIdentity::generate();
            let allow_any = roots.is_none();
            let followed = proxy_builder(
                identity,
                BASE.to_owned(),
                server.clone(),
                WarrenProxyOptions {
                    multihop_root_pins_hex: roots.clone(),
                    allow_any_multihop_root: Some(allow_any),
                    ..WarrenProxyOptions::default()
                },
            )
            .expect("options")
            .build_with_transport(Routes::default())
            .expect("build")
            .api()
            .followed_anchors()
            .map(|anchors| anchors.follows());
            let named =
                TrustAnchors::from_pins(std::slice::from_ref(&server), &roots.unwrap_or_default())
                    .composite_environment;
            (followed, named)
        };

        assert_eq!(
            followed(Some(beta.multihop_root_pubkeys_hex.clone())),
            (Some(true), Some(warren_sdk::product::Environment::Beta))
        );
        assert_eq!(
            followed(None),
            (Some(true), Some(warren_sdk::product::Environment::Beta)),
            "a proxy trusting any root follows the environment its server key names"
        );
        assert_eq!(
            followed(Some(vec!["cd".repeat(32)])),
            (None, None),
            "a root of no environment names none"
        );
    }

    #[test]
    fn an_anchor_file_that_cannot_be_read_refuses_the_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("anchors")).unwrap();
        let (identity, _mnemonic) = WarrenIdentity::generate();

        let refused = proxy_builder(
            identity,
            BASE.to_owned(),
            "ab".repeat(32),
            WarrenProxyOptions {
                allow_any_multihop_root: Some(true),
                state_dir: Some(dir.path().to_string_lossy().into_owned()),
                ..WarrenProxyOptions::default()
            },
        )
        .err()
        .map(|e| e.reason);

        assert_eq!(
            refused.as_deref(),
            Some("config: persistence state directory is not usable")
        );
    }

    #[test]
    fn a_marks_file_that_cannot_be_read_heals_to_every_route_marked_and_the_proxy_builds() {
        for damaged in [
            &b"not json"[..],
            b"",
            b"[7]",
            b"{\"all_routes_marked\":false}",
        ] {
            let dir = tempfile::tempdir().unwrap();
            let marks = dir.path().join("anchors.v3-seen");
            std::fs::write(&marks, damaged).unwrap();
            let (identity, _mnemonic) = WarrenIdentity::generate();

            let built = proxy_builder(
                identity,
                BASE.to_owned(),
                "ab".repeat(32),
                WarrenProxyOptions {
                    allow_any_multihop_root: Some(true),
                    state_dir: Some(dir.path().to_string_lossy().into_owned()),
                    ..WarrenProxyOptions::default()
                },
            );

            assert!(
                built.is_ok(),
                "the proxy builds on a damaged marks file: {:?}",
                built.err().map(|e| e.reason)
            );
            let healed: serde_json::Value =
                serde_json::from_slice(&std::fs::read(&marks).unwrap()).unwrap();
            assert_eq!(healed, serde_json::json!({ "all_routes_marked": true }));
            // Read back by a restarted proxy: every document route is
            // marked, so a 404 on it is refused; no succession route is.
            let seen = anchor_store(dir.path()).unwrap().load_seen("beta");
            assert!(seen.is_seen("/v3/exits"));
            assert!(seen.is_seen("/v3/tokens/keys"));
            assert!(!seen.is_seen("/v3/anchors/server/succession"));
        }
    }

    #[test]
    fn a_signed_document_refused_or_withdrawn_crosses_as_discovery() {
        let withdrawn = ClientError::DocumentWithdrawn {
            route: "/v3/exits".to_owned(),
        };
        let refused = ClientError::DocumentRefused {
            route: "/v3/exits".to_owned(),
            reason: "bad signature".into(),
        };
        assert_eq!(
            map_client_error(withdrawn).reason,
            "discovery: the API withdrew a signed document it served before"
        );
        assert_eq!(
            map_client_error(refused).reason,
            "discovery: a signed document the API served did not verify"
        );
        let large = map_client_error(ClientError::ResponseTooLarge { limit: 1 }).reason;
        assert!(large.starts_with("api: "), "{large}");
    }
}
