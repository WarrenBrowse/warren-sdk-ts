//! The session backend over the Warren engine (`warren-sdk`): the same calls
//! the napi binding makes (`packages/node/native/warren-napi/src/lib.rs`),
//! linked into this binary instead of a Node addon. Nothing here speaks the
//! protocol itself; every datapath and discovery primitive is the SDK's.

use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;

use warren_sdk::api::{ClientError, DeviceIdentity, DevicePlatform, HttpTransport};
use warren_sdk::discovery::{
    CircuitPolicy, ListJudge, PathQualityAdvisory, Relay, VerifiedEntry, VerifiedExit,
};
use warren_sdk::identity::WarrenIdentity;
use warren_sdk::net::ProxyConfig;
use warren_sdk::product::{self, Channel};
use warren_sdk::{
    Circuit, ConnectionState, ExitPin, ExitPlace, FileGenerationStore, FileServerKeyStore,
    FirstSessionError, KemSuite, PinPolicy, PinState, ProxyListeners, SdkError, SessionAdmission,
    SupervisedProxyHandle, WarrenClient, WarrenClientBuilder,
};
use zeroize::Zeroizing;

use crate::protocol::{
    DeviceHandoff, Endpoints, EntryQuery, ExitLocation, ExitQuery, HostState, PinStatus, TunnelExit,
};
use crate::session::{
    ConnectOptions, ErrorCode, HostBackend, HostError, HostTunnel, Listeners, OwnPath, StateSink,
    TunnelInit, TunnelRoute,
};

type Client = WarrenClient<warren_sdk::api::ReqwestTransport>;

/// The channel a request reaches: the one the extension named, else the
/// build's own.
#[must_use]
pub fn effective_channel(named: Option<Channel>) -> Channel {
    named.unwrap_or(product::CHANNEL)
}

/// Maps an API failure to the codes the TypeScript `WarrenApiError` uses. The
/// server body and the transport's own text never cross: the first may echo
/// identity material, the second names addresses.
#[must_use]
pub fn map_client_error(e: &ClientError) -> HostError {
    match e {
        ClientError::ServerStatus { status, .. } => HostError::new(
            ErrorCode::Server,
            format!("server returned status {status}"),
        ),
        ClientError::AllHostsBlocked => HostError::new(
            ErrorCode::AllHostsBlocked,
            "all API hosts are unreachable (no network, or the API is blocked)",
        ),
        ClientError::ResponseEncoding(_) | ClientError::ResponseJson(_) => HostError::new(
            ErrorCode::Response,
            "the API answered in an unexpected shape",
        ),
        ClientError::BadClock => {
            HostError::new(ErrorCode::BadClock, "system clock is before the Unix epoch")
        }
        ClientError::DeviceRevoked { .. } => HostError::new(
            ErrorCode::DeviceRevoked,
            "this device was disconnected from another device of the account",
        ),
        ClientError::DeviceLimitReached => HostError::new(
            ErrorCode::DeviceLimit,
            "the account already has as many devices as it may",
        ),
        // The token issuer refused the account: the same answer, and the
        // same words, as an exit refusing it.
        ClientError::NotSubscribed => HostError::new(
            ErrorCode::NotAuthorized,
            "the exit refused the account: it has no active subscription",
        ),
        // The account signs in under authentication /v2 only, and this build
        // cannot: only an update ends it.
        ClientError::UpdateRequired => HostError::new(
            ErrorCode::UpdateRequired,
            "this account needs a newer version of the extension",
        ),
        // The account moved to another recovery phrase: closed for good, no
        // retry heals it.
        ClientError::AccountClosed => HostError::new(
            ErrorCode::AccountClosed,
            "this account moved to another recovery phrase",
        ),
        // A `/v3` route that served this helper a verified document answered
        // 404: only a party able to break the transport does that, so the
        // helper keeps what it holds and never reads the legacy route. A
        // withdrawn or refused document crosses as `discovery`, the code of a
        // list that does not verify.
        ClientError::DocumentWithdrawn { .. } => HostError::new(
            ErrorCode::Discovery,
            "the API withdrew a signed document it served before",
        ),
        ClientError::DocumentRefused { .. } => HostError::new(
            ErrorCode::Discovery,
            "a signed document the API served did not verify",
        ),
        ClientError::ResponseTooLarge { .. } => HostError::new(
            ErrorCode::Response,
            "the API answered in an unexpected shape",
        ),
        _ => HostError::new(ErrorCode::Transport, "the API request failed"),
    }
}

/// Maps an engine failure to the kinds the napi binding reports, so the
/// extension sees the codes it already knows from the Node host. Every message
/// is the engine's own redaction-safe `Display`, or a fixed string.
#[must_use]
pub fn map_sdk_error(e: &SdkError) -> HostError {
    match e {
        SdkError::Api(ClientError::ServerStatus { status, .. }) => {
            HostError::new(ErrorCode::Api, format!("server returned status {status}"))
        }
        SdkError::Api(
            inner @ (ClientError::DeviceRevoked { .. }
            | ClientError::DeviceLimitReached
            | ClientError::NotSubscribed
            | ClientError::UpdateRequired
            | ClientError::AccountClosed
            | ClientError::DocumentWithdrawn { .. }
            | ClientError::DocumentRefused { .. }),
        ) => map_client_error(inner),
        SdkError::Api(inner) => HostError::new(ErrorCode::Api, map_client_error(inner).message),
        SdkError::Discovery(_)
        | SdkError::MultihopDirectory(_)
        | SdkError::Selector(_)
        | SdkError::NoMultihopDirectory
        | SdkError::StaleMultihopDirectory
        | SdkError::RolledBackMultihopDirectory { .. }
        | SdkError::NoMultihopExit
        | SdkError::StaleRelayList
        | SdkError::RolledBackRelayList { .. } => {
            HostError::new(ErrorCode::Discovery, e.to_string())
        }
        SdkError::ExitDnsDisabled => HostError::new(ErrorCode::Unsupported, e.to_string()),
        SdkError::UnknownDaitaMachine { .. }
        | SdkError::EmptyDaitaPool
        | SdkError::DaitaConfig(_) => HostError::new(ErrorCode::Config, e.to_string()),
        SdkError::Build(_) => HostError::new(ErrorCode::Config, e.to_string()),
        _ => HostError::new(ErrorCode::Tunnel, e.to_string()),
    }
}

/// [`map_first_session_error`], except that a refusal of a device revoked from
/// another device of the account (the engine stops it as not authorized) is
/// answered `device_revoked`, which the extension signs out on.
#[must_use]
pub fn first_session_refusal(e: &FirstSessionError, device_revoked: bool) -> HostError {
    match e {
        FirstSessionError::Refused(warren_sdk::transport::FatalCause::NotAuthorized)
            if device_revoked =>
        {
            HostError::new(
                ErrorCode::DeviceRevoked,
                "this device was disconnected from another device of the account",
            )
        }
        _ => map_first_session_error(e),
    }
}

/// Maps a first session that did not come up to a code the extension can
/// tell apart: a refusal by its cause, a bound that passed by where the
/// datapath stood. Fixed strings: nothing names the exit or the account.
#[must_use]
pub fn map_first_session_error(e: &FirstSessionError) -> HostError {
    use warren_sdk::transport::FatalCause;
    match e {
        FirstSessionError::Refused(cause) => match cause {
            FatalCause::NotAuthorized => HostError::new(
                ErrorCode::NotAuthorized,
                "the exit refused the account: it has no active subscription",
            ),
            FatalCause::DeviceLimit => HostError::new(
                ErrorCode::DeviceLimit,
                "the account already has as many devices as it may",
            ),
            FatalCause::Banned => HostError::new(ErrorCode::Banned, "the account is suspended"),
            FatalCause::NoReachableEntry => HostError::new(
                ErrorCode::NoReachableEntry,
                "this network reaches none of the entry relays",
            ),
            FatalCause::ClockSkew => HostError::new(
                ErrorCode::ClockSkew,
                "the device clock is too far from the exits' clock",
            ),
            FatalCause::UpdateRequired => HostError::new(
                ErrorCode::UpdateRequired,
                "this exit needs a newer version of the extension",
            ),
            // `PolicyRefused`, and a cause this build does not know yet: a
            // refusal all the same, never a retry.
            _ => HostError::new(ErrorCode::PolicyRefused, "the exit refused the session"),
        },
        FirstSessionError::NotWithin {
            within,
            pin: PinState::PinnedLocationUnavailable,
        } => HostError::new(
            ErrorCode::LocationUnavailable,
            format!(
                "the chosen location is under maintenance and no other exit took the session within {} s",
                within.as_secs()
            ),
        ),
        FirstSessionError::NotWithin { within, .. } => HostError::new(
            ErrorCode::ExitUnreachable,
            format!("no exit answered within {} s", within.as_secs()),
        ),
        _ => HostError::new(
            ErrorCode::Tunnel,
            "the tunnel stopped before its first session",
        ),
    }
}

fn map_state(state: ConnectionState) -> Option<HostState> {
    match state {
        ConnectionState::Connecting => Some(HostState::Connecting),
        ConnectionState::Connected => Some(HostState::Connected),
        ConnectionState::Reconnecting => Some(HostState::Reconnecting),
        ConnectionState::Draining => Some(HostState::Draining),
        ConnectionState::Failed => Some(HostState::Failed),
        _ => None,
    }
}

/// The exit a connect lands on: one `query` matches, ranked by the
/// contract's judge of the signed exit list `relays` over the directory
/// `exits` (a list just fetched, so young and unexpired): known to serve
/// first, then unknown (the stall shape, where the list's marks say nothing),
/// then withdrawn (drained, parked, marked stale beside a mostly fresh fleet,
/// or dropped from the list), then by the shared exit pick (highest weight,
/// smallest id). A withdrawn exit refuses or cannot serve a session, so it is
/// taken only when nothing that matches is better: a pinned connect then
/// waits for it through the list. An exit that runs no DNS forwarder is never
/// taken: the helper has no resolver of its own, so the pinned proxy would
/// never dial it. Nor is an exit this build cannot seal to at or above
/// `floor` ([`warren_sdk::transport::exit_offers_seal_at`]): the dial would
/// refuse it.
#[must_use]
pub fn pick_live(
    exits: &[VerifiedExit],
    relays: &[Relay],
    query: &ExitQuery,
    floor: KemSuite,
) -> Option<VerifiedExit> {
    let judge = ListJudge::new(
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
    let mut matching: Vec<&VerifiedExit> = exits
        .iter()
        .filter(|e| {
            exit_matches(e, query)
                && !e.dns_disabled
                && warren_sdk::transport::exit_offers_seal_at(
                    floor,
                    e.exit_mlkem768_pubkey.as_deref(),
                )
        })
        .collect();
    matching.sort_by_key(|e| (rank(e), std::cmp::Reverse(e.weight), e.exit_id));
    matching.first().map(|e| (*e).clone())
}

/// What a connect dials, decided from the signed documents before any
/// session starts: the connect executes it as it stands.
#[derive(Debug, Clone)]
pub struct ConnectPlan {
    /// The exit the connect lands on (before an entry selector composes a
    /// circuit to it).
    pub exit: VerifiedExit,
    /// How the connect holds it through the signed exit list; `None` for a
    /// circuit an entry selector composes, which has no pinned form and
    /// keeps its one exit.
    pub pin: Option<(ExitPin, PinPolicy)>,
}

/// Plans a connect over the cross-checked directory `exits` and the signed
/// list `relays`: the exit [`pick_live`] lands on, held as [`dial_pin`]
/// says with the `policy` the extension stated, unless `composed_by_entry`.
///
/// # Errors
///
/// `ExitDnsDisabled` when every exit the query matches runs no DNS
/// forwarder, `Discovery` when none matches.
pub fn plan_connect(
    exits: &[VerifiedExit],
    relays: &[Relay],
    query: &ExitQuery,
    policy: PinPolicy,
    composed_by_entry: bool,
) -> Result<ConnectPlan, HostError> {
    let mut matching = exits.iter().filter(|e| exit_matches(e, query)).peekable();
    if matching.peek().is_some() && matching.all(|e| e.dns_disabled) {
        // The extension resolves through the tunnel: these exits cannot.
        return Err(map_sdk_error(&SdkError::ExitDnsDisabled));
    }
    // The client's floor: the helper never lowers it from the SDK's default.
    let exit = pick_live(exits, relays, query, KemSuite::DEFAULT_FLOOR).ok_or_else(|| {
        if pick_live(exits, relays, query, KemSuite::Dhkem).is_some() {
            // Only the floor left them out: the refusal the dial would give.
            map_sdk_error(&SdkError::Multihop(
                warren_sdk::transport::MultihopError::PostQuantumUnavailable,
            ))
        } else {
            HostError::new(
                ErrorCode::Discovery,
                "no cross-checked exit matched the selector",
            )
        }
    })?;
    let pin = if composed_by_entry {
        None
    } else {
        dial_pin(query, &exit, policy)
    };
    Ok(ConnectPlan { exit, pin })
}

/// The pin a query names: the exact exit, else its country (and city).
/// `None` for a query that names neither, which any exit satisfies.
#[must_use]
pub fn pin_of(query: &ExitQuery) -> Option<ExitPin> {
    if let Some(hex) = query.exit_pubkey_hex.as_deref() {
        let key: [u8; 32] = hex::decode(hex).ok()?.try_into().ok()?;
        return Some(ExitPin::ExitKey(key));
    }
    query.country.as_ref().map(|country| ExitPin::Location {
        country: country.clone(),
        city: query.city.clone(),
    })
}

/// How a connect holds its exit through the signed exit list: on the exit or
/// the country the query names, else on the exit it landed on, with the
/// extension's `policy`. Under `Prefer` the choice yields to a withdrawal the
/// operator signed (a drain, a dead exit the list marks) for as long as it
/// lasts and comes back after the SDK's hold, never on a failed dial alone:
/// the product rule of every Warren app (incident 2026-12-01, section 5),
/// where a strict pin left no service for the whole drain of a country's only
/// exit. `Strict` is what an extension that predates `pin` gets, since it
/// would show the country it chose while traffic left by another. Always
/// `Some` today; `None` is kept for a connect that must dial one fixed
/// circuit.
#[must_use]
pub fn dial_pin(
    query: &ExitQuery,
    landing: &VerifiedExit,
    policy: PinPolicy,
) -> Option<(ExitPin, PinPolicy)> {
    let pin = pin_of(query).unwrap_or(ExitPin::ExitKey(landing.exit_ed25519_pubkey));
    Some((pin, policy))
}

/// Whether `exit` satisfies every field `query` sets.
#[must_use]
pub fn exit_matches(exit: &VerifiedExit, query: &ExitQuery) -> bool {
    query
        .exit_pubkey_hex
        .as_deref()
        .is_none_or(|h| h.eq_ignore_ascii_case(&hex::encode(exit.exit_ed25519_pubkey)))
        && query
            .country
            .as_deref()
            .is_none_or(|c| exit.country.eq_ignore_ascii_case(c))
        && query
            .city
            .as_deref()
            .is_none_or(|c| exit.city.eq_ignore_ascii_case(c))
}

/// Names the system tunnel's exit as the extension shows it, when the check
/// placed it in a country and a city.
fn system_exit(exit: &warren_sdk::SystemExit) -> Option<TunnelExit> {
    Some(TunnelExit {
        country: exit.country.as_deref()?.to_ascii_uppercase(),
        city: exit.city.clone()?,
    })
}

/// Where the SDK's pinned datapath stands, as the extension reads it.
#[must_use]
pub fn pin_status(state: PinState) -> PinStatus {
    match state {
        PinState::OnPin => PinStatus::OnPin,
        PinState::Connecting => PinStatus::Connecting,
        PinState::PinnedLocationUnavailable => PinStatus::Unavailable,
        PinState::OutsidePin => PinStatus::Outside,
    }
}

/// Names the place a pinned datapath's live session leaves through as the
/// extension shows it, the country code upper-case.
#[must_use]
pub fn place_exit(place: &ExitPlace) -> TunnelExit {
    TunnelExit {
        country: place.country.to_ascii_uppercase(),
        city: place.city.clone(),
    }
}

/// Names `exit` as the extension shows it: the relay list's country code
/// upper-cased, and its city.
#[must_use]
pub fn tunnel_exit(exit: &VerifiedExit) -> TunnelExit {
    TunnelExit {
        country: exit.country.to_ascii_uppercase(),
        city: exit.city.clone(),
    }
}

/// Composes an entry-selected circuit exactly as the napi binding does: a
/// geographic pre-filter, then the SDK's one path-aware, policy-gated
/// selection. `None` when no matching entry forms a legal circuit.
pub fn compose_circuit<T: HttpTransport>(
    client: &WarrenClient<T>,
    exit: &VerifiedExit,
    entries: &[VerifiedEntry],
    policy: &CircuitPolicy,
    query: &EntryQuery,
    advisory: Option<&PathQualityAdvisory>,
) -> Option<VerifiedExit> {
    let matching: Vec<VerifiedEntry> = entries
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

/// The backend over the live engine. Anti-rollback floors persist under
/// `state_root/<channel>/`: the two channels are separate deployments whose
/// relay lists count generations independently.
pub struct EngineBackend {
    state_root: PathBuf,
}

/// The SDK client every tunnel of the helper is built from: `identity`, and
/// the admission the helper's sessions are set up with.
pub(crate) fn client_builder(identity: WarrenIdentity) -> WarrenClientBuilder {
    // Anonymous tokens only: with none (no subscription, the device limit,
    // a clock the issuer refused, an API unreachable at mint time) no setup
    // is sent, since the wallet-signed request names the account to the
    // exit. The backends retired that path on 2026-10-14.
    WarrenClient::builder()
        .identity(identity)
        .session_admission(SessionAdmission::TokensOnly)
}

impl EngineBackend {
    /// A backend persisting its floors under `state_root`.
    #[must_use]
    pub fn new(state_root: PathBuf) -> Self {
        Self { state_root }
    }

    fn client(
        &self,
        identity: WarrenIdentity,
        channel: Channel,
    ) -> Result<WarrenClientBuilder, HostError> {
        // The product's API and keys, or a bench build's in their place.
        let endpoint = crate::bench::endpoint(channel).map_err(|_| {
            HostError::new(
                ErrorCode::Config,
                "this helper pins no server key for the extension's channel",
            )
        })?;
        let dir = self.state_root.join(channel.name());
        std::fs::create_dir_all(&dir).map_err(unusable_state)?;
        // The pins of the `/v2` routes, and the composite anchors of the one
        // environment they name, which every signed document is read from
        // `/v3` under, the legacy route only on a 404. A bench pinned to its
        // own keys names none; one pinned to an environment's keys talks to
        // that environment's API, and follows its anchors.
        let builder = client_builder(identity)
            .api_base(endpoint.api_base)
            .trust_anchors(&product::TrustAnchors::from_pins(
                &endpoint.server_pins,
                &endpoint.root_pins,
            ));
        Ok(keep_state(builder, &dir)?
            // The Warren app's system tunnel walls a second tunnel to the relay
            // the two share: stand aside while the host route exits through
            // Warren, rather than leave the browser stalled behind a dead one.
            .stand_aside_behind_system_warren())
    }
}

fn unusable_state(_: std::io::Error) -> HostError {
    HostError::new(
        ErrorCode::Config,
        "the helper state directory is not usable",
    )
}

/// Keeps a channel's client state in its directory `dir` across restarts of
/// the helper: the two anti-rollback floors, the first-use server key, and
/// the anchors of [`anchor_store`]. Every browser of the account runs the
/// helper over one state root, so these files are shared between its
/// processes.
pub(crate) fn keep_state(
    builder: WarrenClientBuilder,
    dir: &std::path::Path,
) -> Result<WarrenClientBuilder, HostError> {
    let relay = FileGenerationStore::new(dir.join("relay_generation")).map_err(unusable_state)?;
    let multihop =
        FileGenerationStore::new(dir.join("multihop_generation")).map_err(unusable_state)?;
    let server_key = FileServerKeyStore::new(dir.join("server_key")).map_err(unusable_state)?;
    Ok(builder
        .generation_store(Arc::new(relay))
        .multihop_generation_store(Arc::new(multihop))
        .server_key_store(Arc::new(server_key))
        .anchor_store(anchor_store(dir).map_err(|e| {
            // Read as no mark, a marks file that does not parse would turn
            // every sticky `/v3` route back into one that falls back: the
            // SDK refuses it and leaves it as it is, for its owner to
            // repair or remove, so the refusal names it.
            if e.kind() == std::io::ErrorKind::InvalidData {
                HostError::new(
                    ErrorCode::Config,
                    "the helper state directory is refused: its /v3 marks file (anchors.v3-seen) does not parse",
                )
            } else {
                unusable_state(e)
            }
        })?))
}

/// The anchors the `/v3` documents are verified under, at the generation
/// their succession chains reached, and the `/v3` routes a verified
/// document came from, kept in `dir/anchors` (the marks beside it): a
/// restarted helper neither verifies under a generation it already left nor
/// reads the legacy route of a route that answers 404 after serving it.
pub(crate) fn anchor_store(
    dir: &std::path::Path,
) -> std::io::Result<Arc<dyn warren_sdk::AnchorStore>> {
    Ok(Arc::new(warren_sdk::FileAnchorStore::new(
        dir.join("anchors"),
    )?))
}

/// Keeps the extension's device identity where the engine reads it, and
/// registers the tunnel as that device.
///
/// One file per device id under the channel's state directory: every browser
/// on this account of the machine runs this helper over one state root, and
/// each must register as its own install. The file is written whole (a side
/// file renamed over it), in the SDK's format.
fn register_as(
    builder: WarrenClientBuilder,
    channel_dir: &std::path::Path,
    device: DeviceHandoff,
) -> Result<WarrenClientBuilder, HostError> {
    let unusable = |_| {
        HostError::new(
            ErrorCode::Config,
            "the helper state directory is not usable",
        )
    };
    let dir = channel_dir.join("devices");
    std::fs::create_dir_all(&dir).map_err(unusable)?;
    let path = dir.join(format!("{}.json", String::from(device.id)));
    let identity = DeviceIdentity {
        device_id: device.id,
        name: device.name,
    };
    let json = serde_json::to_vec(&identity)
        .map_err(|_| HostError::new(ErrorCode::Config, "the device identity could not be kept"))?;
    let partial = path.with_extension("json.partial");
    std::fs::write(&partial, json)
        .and_then(|()| std::fs::rename(&partial, &path))
        .map_err(unusable)?;
    Ok(builder.device(path, DevicePlatform::Browser, device.app_version))
}

fn identity_from(mnemonic: &Zeroizing<String>) -> Result<WarrenIdentity, HostError> {
    WarrenIdentity::from_mnemonic(mnemonic.trim())
        .map_err(|_| HostError::new(ErrorCode::Identity, "invalid mnemonic"))
}

fn build(builder: WarrenClientBuilder) -> Result<Client, HostError> {
    builder
        .build()
        .map_err(|e| map_sdk_error(&SdkError::Build(e)))
}

impl HostBackend for EngineBackend {
    type Tunnel = EngineTunnel;

    async fn create_tunnel(
        &self,
        mnemonic: Zeroizing<String>,
        on_state: StateSink,
        init: TunnelInit,
    ) -> Result<EngineTunnel, HostError> {
        let identity = identity_from(&mnemonic)?;
        drop(mnemonic);
        let channel = effective_channel(init.channel);
        let mut builder = self.client(identity, channel)?;
        if init.daita.unwrap_or(false) {
            builder = builder.daita();
        }
        if let Some(device) = init.device {
            builder = register_as(builder, &self.state_root.join(channel.name()), device)?;
        }
        Ok(EngineTunnel {
            client: Arc::new(build(builder)?),
            on_state,
            live: None,
            pinned: false,
        })
    }

    async fn list_exits(&self, channel: Option<Channel>) -> Result<Vec<ExitLocation>, HostError> {
        // The relay list is public and unsigned by the caller: a throwaway
        // identity satisfies the builder and signs nothing.
        let (identity, _phrase) = WarrenIdentity::generate();
        let client = build(self.client(identity, effective_channel(channel))?)?;
        let selector = client.fetch_exits().await.map_err(|e| map_sdk_error(&e))?;
        Ok(selector
            .relays()
            .iter()
            .map(|relay| ExitLocation {
                country: relay.location().country_code().to_owned(),
                city: relay.location().city().to_owned(),
                active: relay.is_active(),
            })
            .collect())
    }

    async fn account_expiry(
        &self,
        mnemonic: Zeroizing<String>,
        channel: Option<Channel>,
    ) -> Result<u64, HostError> {
        let identity = identity_from(&mnemonic)?;
        drop(mnemonic);
        let client = build(self.client(identity, effective_channel(channel))?)?;
        client
            .api()
            .subscription()
            .await
            .map(|s| s.expires_at)
            .map_err(|e| map_client_error(&e))
    }
}

/// One engine tunnel: the client, and once connected the self-healing proxy
/// with the task relaying its state.
pub struct EngineTunnel {
    client: Arc<Client>,
    on_state: StateSink,
    live: Option<(SupervisedProxyHandle, tokio::task::JoinHandle<()>)>,
    /// Whether the live datapath is held through the signed exit list, which
    /// then says where it stands and where its session leaves.
    pinned: bool,
}

impl EngineTunnel {
    /// The directory exits the relay list also carries, as the napi binding
    /// resolves them. Both lists are signed by the same online key, so what
    /// stops that key alone from minting an exit is the directory's pinned
    /// offline root (`MULTIHOP_ROOT_PUBKEY_HEX`, set in [`EngineBackend`]).
    async fn cross_checked_exits(&self) -> Result<(Vec<VerifiedExit>, Vec<Relay>), HostError> {
        let selector = self
            .client
            .fetch_exits()
            .await
            .map_err(|e| map_sdk_error(&e))?;
        let directory = self
            .client
            .fetch_multihop_directory()
            .await
            .map_err(|e| map_sdk_error(&e))?;
        let exits = directory
            .into_iter()
            .filter(|e| {
                selector
                    .relays()
                    .iter()
                    .any(|r| r.endpoint_id() == e.exit_ed25519_pubkey)
            })
            .collect();
        Ok((exits, selector.relays().to_vec()))
    }

    /// The directory entries cross-checked the same way, with the fleet-wide
    /// policy derived from the full directory.
    async fn cross_checked_entries(
        &self,
    ) -> Result<(Vec<VerifiedEntry>, CircuitPolicy), HostError> {
        let selector = self
            .client
            .fetch_exits()
            .await
            .map_err(|e| map_sdk_error(&e))?;
        let directory = self
            .client
            .fetch_multihop_directory_full()
            .await
            .map_err(|e| map_sdk_error(&e))?;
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

    /// Keeps `handle` as the live datapath once its first session carries a
    /// request, and hands back its listeners.
    async fn go_live(
        &mut self,
        handle: SupervisedProxyHandle,
        pinned: bool,
        landing: TunnelExit,
    ) -> Result<Listeners, HostError> {
        // The proxy dials in the background: answer once a request sent next
        // is carried, or with why it cannot be. On an error the handle drops
        // here, which stops the dialling and closes the listeners.
        handle
            .first_session(warren_sdk::FIRST_SESSION_WITHIN)
            .await
            .map_err(|e| first_session_refusal(&e, self.client.device_revoked()))?;
        let listeners = Listeners {
            endpoints: Endpoints {
                socks5: handle.local_addr().to_string(),
                http: handle.http_addr().map(|a| a.to_string()),
            },
            username: handle.credentials().username().to_owned(),
            password: Zeroizing::new(handle.credentials().password().to_owned()),
            exit: Some(landing),
        };
        let mut states = handle.watch_state();
        let on_state = Arc::clone(&self.on_state);
        let forwarder = tokio::spawn(async move {
            loop {
                let state = *states.borrow_and_update();
                if let Some(state) = map_state(state) {
                    on_state(state);
                }
                if states.changed().await.is_err() {
                    break;
                }
            }
        });
        self.live = Some((handle, forwarder));
        self.pinned = pinned;
        Ok(listeners)
    }
}

impl HostTunnel for EngineTunnel {
    async fn connect(&mut self, options: ConnectOptions) -> Result<Listeners, HostError> {
        let query = options.selector.unwrap_or_default();
        let (exits, relays) = self.cross_checked_exits().await?;
        let composed_by_entry = options.entry_selector.is_some();
        let plan = plan_connect(
            &exits,
            &relays,
            &query,
            options.pin_policy,
            composed_by_entry,
        )?;
        let mut exit = plan.exit;
        // Named before an entry selector recomposes the circuit: what the
        // extension shows is where traffic leaves, never the hop it enters by.
        let landing = tunnel_exit(&exit);
        if let Some(entry_query) = options.entry_selector {
            let (entries, policy) = self.cross_checked_entries().await?;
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
                HostError::new(
                    ErrorCode::Discovery,
                    "no cross-checked entry satisfied the entry selector and the circuit \
                     diversity policy (distinct node, different country/AS)",
                )
            })?;
        }
        let loopback = SocketAddr::from(([127, 0, 0, 1], 0));
        let config = ProxyConfig {
            socks5: loopback,
            http: options.http_proxy.unwrap_or(false).then_some(loopback),
            dns_server: None,
            // Fresh per session, handed back through the connect answer.
            credentials: None,
        };
        let pinned = plan.pin.is_some();
        let handle = match plan.pin {
            Some((pin, policy)) => {
                let listeners = ProxyListeners::bind(&config)
                    .await
                    .map_err(|e| map_sdk_error(&e))?;
                Arc::clone(&self.client)
                    .start_proxy_supervised_pinned(pin, policy, &listeners, None)
                    .await
                    .map_err(|e| map_sdk_error(&e))?
            }
            None => self
                .client
                .start_proxy_supervised(&Circuit::SingleHop(exit), &config)
                .await
                .map_err(|e| map_sdk_error(&e))?,
        };
        self.go_live(handle, pinned, landing).await
    }

    fn own_path(&self) -> Option<OwnPath> {
        let (handle, _) = self.live.as_ref().filter(|_| self.pinned)?;
        Some(OwnPath {
            pin: pin_status(handle.pin_state()),
            exit: handle.exit_in_use().as_ref().map(place_exit),
        })
    }

    fn route(&self) -> TunnelRoute {
        let Some((handle, _)) = &self.live else {
            return TunnelRoute::Own;
        };
        match &*handle.watch_system_exit().borrow() {
            Some(exit) => TunnelRoute::System(system_exit(exit)),
            None => TunnelRoute::Own,
        }
    }

    async fn shutdown(self) {
        if let Some((handle, forwarder)) = self.live {
            // Stop reporting first: nothing may describe a tunnel that is gone.
            forwarder.abort();
            // Ends the session at its exit before it returns, on the helper's
            // multi-thread runtime (main.rs): a session left open there holds
            // its token serial until the exit's idle timeout, and five such
            // ends of one wallet within it read as the device limit.
            handle.shutdown();
        }
    }
}

#[cfg(test)]
mod tests {
    use warren_sdk::api::{HttpRequest, HttpResponse, TransportError};

    use super::*;

    /// Every refusal of the account's own standing that the SDK stops a
    /// supervised datapath with crosses as the code the extension already
    /// shows for it: no subscription, the device cap, the device clock, a
    /// ban, and a device revoked from another device of the account.
    #[test]
    fn every_refusal_of_the_account_crosses_as_its_own_code() {
        use warren_sdk::transport::FatalCause;
        let cases = [
            (FatalCause::NotAuthorized, false, ErrorCode::NotAuthorized),
            (FatalCause::NotAuthorized, true, ErrorCode::DeviceRevoked),
            (FatalCause::DeviceLimit, false, ErrorCode::DeviceLimit),
            (FatalCause::ClockSkew, false, ErrorCode::ClockSkew),
            (FatalCause::Banned, false, ErrorCode::Banned),
        ];
        for (cause, revoked, code) in cases {
            assert_eq!(
                first_session_refusal(&FirstSessionError::Refused(cause), revoked).code,
                code,
                "{cause:?}, revoked {revoked}"
            );
        }
        // A bound that passed is no refusal of the account.
        let bound = FirstSessionError::NotWithin {
            within: std::time::Duration::from_secs(30),
            pin: PinState::Connecting,
        };
        assert_eq!(
            first_session_refusal(&bound, false).code,
            ErrorCode::ExitUnreachable
        );
    }

    /// An account the token issuer refused for want of a subscription
    /// crosses as the extension's existing `not_authorized`, whichever way it
    /// arrives: the SDK's typed fatal on a dial with no token, or the API
    /// error itself.
    #[test]
    fn an_account_with_no_subscription_crosses_as_not_authorized() {
        use warren_sdk::transport::FatalCause;
        assert_eq!(
            map_sdk_error(&SdkError::Api(ClientError::NotSubscribed)).code,
            ErrorCode::NotAuthorized
        );
        assert_eq!(
            map_first_session_error(&FirstSessionError::Refused(FatalCause::NotAuthorized)).code,
            ErrorCode::NotAuthorized
        );
    }

    /// The helper's client with no session token (no subscription, the
    /// device limit, a clock the issuer refused, an API unreachable at mint
    /// time) dials an exit: the exit must never read a setup that names the
    /// wallet. The fake exit publishes no ML-KEM key, so this client's floor
    /// is the classical seal, or nothing would be dialled at all.
    #[tokio::test(flavor = "multi_thread")]
    async fn a_client_with_no_token_sends_no_setup_naming_the_wallet() {
        let (addr, keys, exit) = warren_test_support::spawn_token_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[0x71; 32]),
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
            SessionAdmission::TokensOnly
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

    #[test]
    fn the_sdks_pin_states_read_as_the_wire_names_them() {
        assert_eq!(pin_status(PinState::OnPin), PinStatus::OnPin);
        assert_eq!(pin_status(PinState::Connecting), PinStatus::Connecting);
        assert_eq!(
            pin_status(PinState::PinnedLocationUnavailable),
            PinStatus::Unavailable
        );
        assert_eq!(pin_status(PinState::OutsidePin), PinStatus::Outside);
    }

    #[test]
    fn the_place_in_use_is_named_by_its_upper_case_country_and_its_city() {
        let place = ExitPlace {
            country: "de".into(),
            city: "Frankfurt".into(),
        };
        assert_eq!(
            place_exit(&place),
            TunnelExit {
                country: "DE".into(),
                city: "Frankfurt".into()
            }
        );
    }

    #[test]
    fn a_system_exit_is_named_only_with_its_country_and_city() {
        let named = system_exit(&warren_sdk::SystemExit::new(Some("fi"), Some("Helsinki")));
        assert_eq!(
            named,
            Some(TunnelExit {
                country: "FI".into(),
                city: "Helsinki".into()
            })
        );
        for partial in [
            warren_sdk::SystemExit::new(Some("FI"), None),
            warren_sdk::SystemExit::default(),
        ] {
            assert_eq!(system_exit(&partial), None, "{partial:?}");
        }
    }

    /// Circuit composition is pure: the client under test never touches HTTP.
    struct NoHttp;

    impl HttpTransport for NoHttp {
        async fn execute(&self, _req: HttpRequest) -> Result<HttpResponse, TransportError> {
            Err(TransportError::Connect("offline test transport".to_owned()))
        }
    }

    fn offline_client() -> WarrenClient<NoHttp> {
        let (identity, _phrase) = WarrenIdentity::generate();
        WarrenClient::builder()
            .identity(identity)
            .api_base("https://api.invalid")
            .server_pubkey_pin("0".repeat(64))
            .multihop_root_pubkey_pin("0".repeat(64))
            .build_with_transport(NoHttp)
            .expect("offline client builds")
    }

    fn exit(tag: u8, country: &str, city: &str, asn: u32) -> VerifiedExit {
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

    fn entry(tag: u8, country: &str, city: &str, asn: u32) -> VerifiedEntry {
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

    #[test]
    fn a_request_without_a_channel_reaches_the_builds_own() {
        assert_eq!(effective_channel(None), product::CHANNEL);
        assert_eq!(effective_channel(Some(Channel::Beta)), Channel::Beta);
        assert_eq!(effective_channel(Some(Channel::Prod)), Channel::Prod);
    }

    #[test]
    fn matches_an_exit_on_every_field_the_query_sets() {
        let de = exit(1, "DE", "Kassel", 0);
        let any = ExitQuery::default();
        assert!(exit_matches(&de, &any));
        let by_key = ExitQuery {
            exit_pubkey_hex: Some(hex::encode([1u8; 32]).to_uppercase()),
            ..ExitQuery::default()
        };
        assert!(exit_matches(&de, &by_key));
        let other_key = ExitQuery {
            exit_pubkey_hex: Some(hex::encode([2u8; 32])),
            ..ExitQuery::default()
        };
        assert!(!exit_matches(&de, &other_key));
        let wrong_city = ExitQuery {
            country: Some("de".into()),
            city: Some("Berlin".into()),
            ..ExitQuery::default()
        };
        assert!(!exit_matches(&de, &wrong_city));
    }

    fn listed(tag: u8, active: bool) -> Relay {
        Relay::new(
            [tag; 32],
            warren_sdk::discovery::ExitId::from_bytes([tag; 16]),
            vec![format!("198.51.100.{tag}:443").parse().unwrap()],
            warren_sdk::discovery::Location::new("zz", "City"),
            100,
            active,
        )
    }

    #[test]
    fn a_connect_lands_on_a_live_exit_over_one_a_rollout_drained() {
        // A drained exit stays listed, inactive, and refuses every new
        // session: picking it because it comes first holds the user off the
        // network for the whole drain.
        let exits = vec![exit(1, "NL", "Amsterdam", 1), exit(2, "NL", "Amsterdam", 2)];
        let relays = vec![listed(1, false), listed(2, true)];
        let nl = ExitQuery {
            country: Some("nl".into()),
            ..ExitQuery::default()
        };

        assert_eq!(
            pick_live(&exits, &relays, &nl, FLOOR).map(|e| e.exit_id),
            Some([2; 16])
        );
    }

    #[test]
    fn a_connect_lands_on_a_live_exit_over_one_the_list_marks_stale() {
        // The API keeps a node that stopped reporting listed and active for
        // its stale window: only the stale mark says it cannot serve.
        let exits = vec![exit(1, "NL", "Amsterdam", 1), exit(2, "NL", "Amsterdam", 2)];
        let relays = vec![listed(1, true).with_stale(true), listed(2, true)];
        let nl = ExitQuery {
            country: Some("nl".into()),
            ..ExitQuery::default()
        };

        assert_eq!(
            pick_live(&exits, &relays, &nl, FLOOR).map(|e| e.exit_id),
            Some([2; 16])
        );
    }

    fn nl() -> ExitQuery {
        ExitQuery {
            country: Some("nl".into()),
            ..ExitQuery::default()
        }
    }

    #[test]
    fn a_connect_holds_what_it_landed_on_or_named_with_the_policy_the_extension_states() {
        // 2026-12-01: a rollout drained the only exit of a chosen country and
        // a strict client had no service for the whole drain. An extension
        // that reads `pin` asks for a preferring pin, which yields to the
        // signed list's withdrawal and comes back with it; one that predates
        // `pin` would show the country it chose while traffic left elsewhere,
        // so it gets the strict pin it always had.
        let exits = vec![exit(3, "NL", "Amsterdam", 3)];
        let relays = vec![listed(3, true)];
        let by_key = ExitQuery {
            exit_pubkey_hex: Some(hex::encode([3; 32])),
            ..ExitQuery::default()
        };
        for policy in [PinPolicy::Prefer, PinPolicy::Strict] {
            let unnamed = plan_connect(&exits, &relays, &ExitQuery::default(), policy, false)
                .expect("an exit");
            assert_eq!(unnamed.pin, Some((ExitPin::ExitKey([3; 32]), policy)));
            let named = plan_connect(&exits, &relays, &nl(), policy, false).expect("an exit");
            assert_eq!(
                named.pin,
                Some((
                    ExitPin::Location {
                        country: "nl".into(),
                        city: None
                    },
                    policy
                ))
            );
            let exact = plan_connect(&exits, &relays, &by_key, policy, false).expect("an exit");
            assert_eq!(exact.pin, Some((ExitPin::ExitKey([3; 32]), policy)));
        }
    }

    #[test]
    fn a_circuit_an_entry_selector_composes_keeps_its_one_exit() {
        let exits = vec![exit(3, "NL", "Amsterdam", 3)];
        let relays = vec![listed(3, true)];
        let plan = plan_connect(&exits, &relays, &nl(), PinPolicy::Prefer, true).expect("an exit");
        assert_eq!(plan.pin, None);
        assert_eq!(plan.exit.exit_id, [3; 16]);
    }

    #[test]
    fn a_connect_never_lands_on_an_exit_the_pinned_proxy_will_not_dial() {
        // The helper has no resolver of its own: the pinned proxy leaves out
        // an exit that runs no DNS forwarder, so a connect held to one would
        // stay outside it for good.
        let mut heavy = exit(1, "NL", "Amsterdam", 1);
        heavy.weight = 500;
        heavy.dns_disabled = true;
        let exits = vec![heavy, exit(2, "DE", "Frankfurt", 2)];
        let relays = vec![listed(1, true), listed(2, true)];
        let plan = plan_connect(
            &exits,
            &relays,
            &ExitQuery::default(),
            PinPolicy::Prefer,
            false,
        )
        .expect("an exit");
        assert_eq!(plan.exit.exit_id, [2; 16]);
        assert_eq!(
            plan.pin,
            Some((ExitPin::ExitKey([2; 32]), PinPolicy::Prefer))
        );

        let refused = plan_connect(&exits, &relays, &nl(), PinPolicy::Prefer, false)
            .expect_err("every NL exit is DNS-less");
        assert_eq!(
            refused.code,
            map_sdk_error(&SdkError::ExitDnsDisabled).code,
            "a named country whose every exit runs no DNS forwarder"
        );
    }

    #[test]
    fn a_country_whose_only_exit_is_drained_still_lands_on_it() {
        let exits = vec![exit(1, "NL", "Amsterdam", 1)];
        let nl = ExitQuery {
            country: Some("nl".into()),
            ..ExitQuery::default()
        };

        assert_eq!(
            pick_live(&exits, &[listed(1, false)], &nl, FLOOR).map(|e| e.exit_id),
            Some([1; 16])
        );
    }

    #[test]
    fn a_connect_never_lands_on_an_exit_below_the_seal_floor() {
        // The heavier exit publishes no post-quantum seal key: the dial
        // would refuse it under the default floor, so the pick leaves it out.
        let mut classical = exit(1, "NL", "Amsterdam", 1);
        classical.weight = 500;
        classical.exit_mlkem768_pubkey = None;
        let exits = vec![classical, exit(2, "NL", "Amsterdam", 2)];
        let relays = vec![listed(1, true), listed(2, true)];

        assert_eq!(
            pick_live(&exits, &relays, &nl(), FLOOR).map(|e| e.exit_id),
            Some([2; 16])
        );
        // Under a classical floor the heavier exit wins: the floor alone
        // left it out.
        assert_eq!(
            pick_live(&exits, &relays, &nl(), KemSuite::Dhkem).map(|e| e.exit_id),
            Some([1; 16])
        );
        let plan = plan_connect(&exits, &relays, &nl(), PinPolicy::Prefer, false).expect("an exit");
        assert_eq!(
            plan.exit.exit_id, [2; 16],
            "a connect applies the default floor"
        );

        // A seal key that does not decode offers nothing, at any floor.
        let mut malformed = exit(3, "NL", "Amsterdam", 3);
        malformed.exit_mlkem768_pubkey = Some(vec![0; 7]);
        let only = [malformed];
        let relays = [listed(3, true)];
        assert!(pick_live(&only, &relays, &nl(), KemSuite::Dhkem).is_none());
        assert!(pick_live(&only, &relays, &nl(), FLOOR).is_none());
        let none = plan_connect(&only, &relays, &nl(), PinPolicy::Prefer, false)
            .expect_err("no exit to seal to");
        assert_eq!(none.code, ErrorCode::Discovery, "no exit offers any seal");
    }

    #[test]
    fn a_connect_whose_every_exit_is_below_the_floor_is_refused_as_the_dial_refuses_it() {
        let mut classical = exit(1, "NL", "Amsterdam", 1);
        classical.exit_mlkem768_pubkey = None;
        let refused = plan_connect(
            &[classical],
            &[listed(1, true)],
            &nl(),
            PinPolicy::Prefer,
            false,
        )
        .expect_err("the only exit is below the floor");
        let dial = map_sdk_error(&SdkError::Multihop(
            warren_sdk::transport::MultihopError::PostQuantumUnavailable,
        ));
        assert_eq!((refused.code, refused.message), (dial.code, dial.message));
    }

    /// The floor a production connect applies.
    const FLOOR: KemSuite = KemSuite::DEFAULT_FLOOR;

    /// The length of the ML-KEM-768 seal key half the engine reads
    /// (warrenguard `MLKEM768_ENCAPS_KEY_LEN`): a fixture exit offers the
    /// post-quantum seal, as the fleet's do.
    const PQ_SEAL_KEY_LEN: usize = 1184;

    #[test]
    fn a_query_pins_its_exact_exit_else_its_country_else_nothing() {
        let by_key = ExitQuery {
            exit_pubkey_hex: Some(hex::encode([7u8; 32])),
            country: Some("de".into()),
            ..ExitQuery::default()
        };
        assert_eq!(pin_of(&by_key), Some(ExitPin::ExitKey([7; 32])));
        let by_city = ExitQuery {
            country: Some("de".into()),
            city: Some("Berlin".into()),
            ..ExitQuery::default()
        };
        assert_eq!(
            pin_of(&by_city),
            Some(ExitPin::Location {
                country: "de".into(),
                city: Some("Berlin".into())
            })
        );
        assert_eq!(pin_of(&ExitQuery::default()), None);
    }

    #[test]
    fn names_the_exit_by_its_upper_case_country_and_its_city() {
        let ro = exit(1, "ro", "Bucharest", 0);
        assert_eq!(
            tunnel_exit(&ro),
            TunnelExit {
                country: "RO".into(),
                city: "Bucharest".into(),
            }
        );
    }

    #[test]
    fn composes_through_the_requested_entry_and_never_the_exits_own_node() {
        let de = exit(1, "DE", "Kassel", 100);
        let entries = vec![
            entry(1, "DE", "Kassel", 100),
            entry(2, "NL", "Amsterdam", 200),
        ];
        let policy = CircuitPolicy::from_asns(entries.iter().map(|e| e.asn));
        let nl = EntryQuery {
            country: Some("nl".into()),
            city: None,
        };
        let dialed = compose_circuit(&offline_client(), &de, &entries, &policy, &nl, None)
            .expect("the NL entry composes");
        assert_eq!(dialed.endpoint, entries[1].endpoint);
        assert_eq!(dialed.exit_id, de.exit_id);
        let own = EntryQuery {
            country: Some("DE".into()),
            city: None,
        };
        assert!(compose_circuit(&offline_client(), &de, &entries, &policy, &own, None).is_none());
    }

    #[test]
    fn an_api_failure_crosses_as_its_code_without_the_server_body() {
        let status = ClientError::ServerStatus {
            status: 402,
            body: "wb5Fsecretaddress 203.0.113.9".into(),
        };
        let mapped = map_client_error(&status);
        assert_eq!(
            mapped,
            HostError::new(ErrorCode::Server, "server returned status 402")
        );
        let transport = ClientError::Transport(TransportError::Connect(
            "error sending request to 203.0.113.9".into(),
        ));
        let mapped = map_client_error(&transport);
        assert_eq!(mapped.code, ErrorCode::Transport);
        assert!(!mapped.message.contains("203.0.113.9"));
        assert_eq!(
            map_client_error(&ClientError::AllHostsBlocked).code,
            ErrorCode::AllHostsBlocked
        );
    }

    #[test]
    fn an_engine_failure_crosses_as_the_napi_kind() {
        let api = map_sdk_error(&SdkError::Api(ClientError::ServerStatus {
            status: 403,
            body: "wb5Fsecret".into(),
        }));
        assert_eq!(
            api,
            HostError::new(ErrorCode::Api, "server returned status 403")
        );
        assert_eq!(
            map_sdk_error(&SdkError::StaleRelayList).code,
            ErrorCode::Discovery
        );
        assert_eq!(
            map_sdk_error(&SdkError::ExitDnsDisabled).code,
            ErrorCode::Unsupported
        );
        assert_eq!(
            map_sdk_error(&SdkError::EmptyDaitaPool).code,
            ErrorCode::Config
        );
    }

    #[test]
    fn a_first_session_that_did_not_come_up_crosses_as_a_code_the_extension_tells_apart() {
        use warren_sdk::transport::FatalCause;
        let within = std::time::Duration::from_secs(30);
        let cases = [
            (
                FirstSessionError::Refused(FatalCause::NotAuthorized),
                ErrorCode::NotAuthorized,
                "not_authorized",
            ),
            (
                FirstSessionError::Refused(FatalCause::DeviceLimit),
                ErrorCode::DeviceLimit,
                "device_limit",
            ),
            (
                FirstSessionError::Refused(FatalCause::Banned),
                ErrorCode::Banned,
                "banned",
            ),
            (
                FirstSessionError::Refused(FatalCause::PolicyRefused),
                ErrorCode::PolicyRefused,
                "policy_refused",
            ),
            (
                FirstSessionError::Refused(FatalCause::NoReachableEntry),
                ErrorCode::NoReachableEntry,
                "no_reachable_entry",
            ),
            (
                FirstSessionError::Refused(FatalCause::ClockSkew),
                ErrorCode::ClockSkew,
                "clock_skew",
            ),
            (
                FirstSessionError::NotWithin {
                    within,
                    pin: PinState::Connecting,
                },
                ErrorCode::ExitUnreachable,
                "exit_unreachable",
            ),
            (
                FirstSessionError::NotWithin {
                    within,
                    pin: PinState::PinnedLocationUnavailable,
                },
                ErrorCode::LocationUnavailable,
                "location_unavailable",
            ),
            (FirstSessionError::Stopped, ErrorCode::Tunnel, "tunnel"),
        ];
        for (error, code, wire) in cases {
            let mapped = map_first_session_error(&error);
            assert_eq!(mapped.code, code, "{error:?}");
            assert_eq!(mapped.code.as_str(), wire, "{error:?}");
            assert!(!mapped.message.is_empty(), "{error:?} says why");
        }
    }

    #[test]
    fn maps_every_engine_state_the_extension_knows() {
        assert_eq!(
            map_state(ConnectionState::Connecting),
            Some(HostState::Connecting)
        );
        assert_eq!(
            map_state(ConnectionState::Connected),
            Some(HostState::Connected)
        );
        assert_eq!(
            map_state(ConnectionState::Reconnecting),
            Some(HostState::Reconnecting)
        );
        assert_eq!(
            map_state(ConnectionState::Draining),
            Some(HostState::Draining)
        );
        assert_eq!(map_state(ConnectionState::Failed), Some(HostState::Failed));
    }

    #[tokio::test]
    async fn refuses_an_invalid_mnemonic_as_an_identity_error() {
        let dir = tempfile::tempdir().unwrap();
        let backend = EngineBackend::new(dir.path().to_path_buf());
        let sink: StateSink = Arc::new(|_| {});
        let result = backend
            .create_tunnel(
                Zeroizing::new("not a mnemonic".into()),
                sink,
                TunnelInit::default(),
            )
            .await;
        assert_eq!(
            result.err(),
            Some(HostError::new(ErrorCode::Identity, "invalid mnemonic"))
        );
        let account = backend
            .account_expiry(Zeroizing::new("still not one".into()), None)
            .await;
        assert_eq!(account.err().map(|e| e.code), Some(ErrorCode::Identity));
    }

    fn handoff(id: &str) -> DeviceHandoff {
        DeviceHandoff {
            id: warren_sdk::api::DeviceId::try_from(id.to_owned()).expect("a device id"),
            name: "calm heron".into(),
            app_version: "0.1.8".into(),
        }
    }

    #[tokio::test]
    async fn registers_the_tunnel_as_the_device_the_extension_owns() {
        let dir = tempfile::tempdir().unwrap();
        let backend = EngineBackend::new(dir.path().to_path_buf());
        let (_identity, phrase) = WarrenIdentity::generate();
        let init = TunnelInit {
            channel: Some(Channel::Beta),
            device: Some(handoff("AAECAwQFBgcICQoLDA0ODw")),
            ..TunnelInit::default()
        };

        let tunnel = backend
            .create_tunnel(Zeroizing::new(phrase), Arc::new(|_| {}), init)
            .await
            .map_err(|e| e.message)
            .expect("a tunnel builds offline");

        let kept = dir.path().join("beta/devices/AAECAwQFBgcICQoLDA0ODw.json");
        let identity = warren_sdk::kept_device_identity(&kept);
        assert_eq!(String::from(identity.device_id), "AAECAwQFBgcICQoLDA0ODw");
        assert_eq!(identity.name, "calm heron");
        assert_eq!(tunnel.client.device_id(), Some(identity.device_id));
    }

    #[tokio::test]
    async fn a_tunnel_without_a_device_registers_none() {
        let dir = tempfile::tempdir().unwrap();
        let backend = EngineBackend::new(dir.path().to_path_buf());
        let (_identity, phrase) = WarrenIdentity::generate();

        let tunnel = backend
            .create_tunnel(
                Zeroizing::new(phrase),
                Arc::new(|_| {}),
                TunnelInit {
                    channel: Some(Channel::Beta),
                    ..TunnelInit::default()
                },
            )
            .await
            .map_err(|e| e.message)
            .expect("a tunnel builds offline");

        assert_eq!(tunnel.client.device_id(), None);
    }

    /// An API that refuses this build for a hybrid-only account, at the
    /// control plane or as the datapath's fatal verdict, crosses as
    /// `update_required`, the code the extension shows its update notice on.
    #[test]
    fn an_api_refusing_this_build_crosses_as_update_required() {
        use warren_sdk::transport::FatalCause;
        assert_eq!(ErrorCode::UpdateRequired.as_str(), "update_required");
        assert_eq!(
            map_client_error(&ClientError::UpdateRequired).code,
            ErrorCode::UpdateRequired
        );
        assert_eq!(
            map_sdk_error(&SdkError::Api(ClientError::UpdateRequired)).code,
            ErrorCode::UpdateRequired
        );
        assert_eq!(
            first_session_refusal(
                &FirstSessionError::Refused(FatalCause::UpdateRequired),
                false
            )
            .code,
            ErrorCode::UpdateRequired
        );
    }

    /// An account that moved to another recovery phrase (decision D17) is
    /// closed for good: the registration on connect and every account call
    /// cross as `account_closed`, the code the extension shows its move
    /// notice on, never as a transport failure a retry could heal.
    #[test]
    fn an_account_that_moved_crosses_as_account_closed() {
        assert_eq!(
            map_client_error(&ClientError::AccountClosed).code.as_str(),
            "account_closed"
        );
        assert_eq!(
            map_sdk_error(&SdkError::Api(ClientError::AccountClosed))
                .code
                .as_str(),
            "account_closed"
        );
    }

    #[test]
    fn a_device_refusal_crosses_as_its_own_code() {
        assert_eq!(
            map_sdk_error(&SdkError::Api(ClientError::DeviceRevoked {
                revocation: None,
                revocation_v2: None,
            }))
            .code,
            ErrorCode::DeviceRevoked
        );
        assert_eq!(
            map_sdk_error(&SdkError::Api(ClientError::DeviceLimitReached)).code,
            ErrorCode::DeviceLimit
        );
        assert_eq!(
            map_client_error(&ClientError::DeviceRevoked {
                revocation: None,
                revocation_v2: None,
            })
            .code,
            ErrorCode::DeviceRevoked
        );
    }

    #[tokio::test]
    async fn keeps_each_channels_floors_in_its_own_directory() {
        let dir = tempfile::tempdir().unwrap();
        let backend = EngineBackend::new(dir.path().to_path_buf());
        let (identity, phrase) = WarrenIdentity::generate();
        drop(identity);
        let sink: StateSink = Arc::new(|_| {});
        let init = |channel| TunnelInit {
            channel: Some(channel),
            ..TunnelInit::default()
        };
        backend
            .create_tunnel(
                Zeroizing::new(phrase.clone()),
                Arc::clone(&sink),
                init(Channel::Beta),
            )
            .await
            .map(|_| ())
            .expect("a tunnel builds offline");
        assert!(dir.path().join(Channel::Beta.name()).is_dir());
    }

    #[tokio::test]
    async fn a_channel_with_no_key_to_pin_opens_no_tunnel_and_writes_nothing() {
        let dir = tempfile::tempdir().unwrap();
        let backend = EngineBackend::new(dir.path().to_path_buf());
        let (_identity, phrase) = WarrenIdentity::generate();

        let refused = backend
            .create_tunnel(
                Zeroizing::new(phrase),
                Arc::new(|_| {}),
                TunnelInit {
                    channel: Some(Channel::Prod),
                    ..TunnelInit::default()
                },
            )
            .await
            .err()
            .expect("prod has no key in the contract's table");

        assert_eq!(refused.code, ErrorCode::Config);
        assert!(!dir.path().join(Channel::Prod.name()).exists());
    }
}

#[cfg(test)]
mod end_paths {
    //! Every way the helper ends a live tunnel ends its session at the exit
    //! before the browser reads the answer: a disconnect, the browser closing
    //! the port, the process asked to stop, and a change of location, which
    //! the extension makes as a disconnect and a new port (a connect on a
    //! live session is refused, `session.rs`). A session left open holds its
    //! token serial at the exit until the idle timeout, and five such ends of
    //! one wallet within it read as the device limit (2026-12-05).
    //!
    //! Each test runs the helper as its process does: `serve` under
    //! `block_on` on a multi-thread runtime built as `main.rs` builds it, and
    //! that runtime shut down in the background the moment `serve` returns,
    //! as the process does right before it exits. The browser and the exits
    //! run on another runtime, which outlives it. A session ended only in the
    //! background of a runtime that is about to go stays open at the exit.

    use std::collections::VecDeque;
    use std::sync::Mutex;
    use std::time::{Duration, Instant};

    use serde_json::{Value, json};
    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
    use tokio::runtime::Runtime;
    use tokio::sync::oneshot;
    use warren_test_support::ExitObserver;

    use super::*;
    use crate::framing;
    use crate::host::{HostExit, serve};

    /// The longest an end may hold the browser's answer back.
    const ANSWER_WITHIN: Duration = Duration::from_millis(500);
    /// How long the exit is given to read an end the helper has made.
    const SEEN_WITHIN: Duration = Duration::from_millis(300);

    /// The helper's engine tunnel, dialled straight at an in-process exit
    /// instead of through the signed list, which these tests have no API to
    /// serve. Its end is the engine tunnel's own.
    struct DirectTunnel {
        engine: EngineTunnel,
        target: VerifiedExit,
    }

    impl HostTunnel for DirectTunnel {
        async fn connect(&mut self, _options: ConnectOptions) -> Result<Listeners, HostError> {
            let config = ProxyConfig {
                socks5: SocketAddr::from(([127, 0, 0, 1], 0)),
                http: None,
                dns_server: None,
                credentials: None,
            };
            let handle = self
                .engine
                .client
                .start_proxy_supervised(&Circuit::SingleHop(self.target.clone()), &config)
                .await
                .map_err(|e| map_sdk_error(&e))?;
            let landing = tunnel_exit(&self.target);
            self.engine.go_live(handle, false, landing).await
        }

        async fn shutdown(self) {
            HostTunnel::shutdown(self.engine).await;
        }
    }

    /// Hands each new tunnel the next exit of its list.
    struct DirectBackend {
        targets: Mutex<VecDeque<VerifiedExit>>,
    }

    impl DirectBackend {
        fn new(targets: impl IntoIterator<Item = VerifiedExit>) -> Self {
            Self {
                targets: Mutex::new(targets.into_iter().collect()),
            }
        }
    }

    impl HostBackend for DirectBackend {
        type Tunnel = DirectTunnel;

        async fn create_tunnel(
            &self,
            _mnemonic: Zeroizing<String>,
            on_state: StateSink,
            _init: TunnelInit,
        ) -> Result<DirectTunnel, HostError> {
            let target = self
                .targets
                .lock()
                .expect("targets lock")
                .pop_front()
                .expect("an exit for this tunnel");
            let (identity, _phrase) = WarrenIdentity::generate();
            // The in-process exits publish no ML-KEM key and admit the
            // wallet-signed setup only, so this client opts into both; the
            // helper's own admits on tokens only (`client_builder`).
            let client = WarrenClient::builder()
                .identity(identity)
                .api_base("https://api.invalid")
                .allow_any_server_key()
                .min_suite(warren_sdk::KemSuite::Dhkem)
                .session_admission(SessionAdmission::TokensOrWallet)
                .build()
                .expect("the client builds");
            Ok(DirectTunnel {
                engine: EngineTunnel {
                    client: Arc::new(client),
                    on_state,
                    live: None,
                    pinned: false,
                },
                target,
            })
        }

        async fn list_exits(&self, _: Option<Channel>) -> Result<Vec<ExitLocation>, HostError> {
            Ok(Vec::new())
        }

        async fn account_expiry(
            &self,
            _: Zeroizing<String>,
            _: Option<Channel>,
        ) -> Result<u64, HostError> {
            Ok(0)
        }
    }

    async fn exit(tag: u8) -> (VerifiedExit, ExitObserver) {
        let (addr, keys, observed) = warren_test_support::spawn_migratable_multihop_exit(
            ed25519_dalek::SigningKey::from_bytes(&[tag; 32]),
            true,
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
        (target, observed)
    }

    /// The browser's end of one native messaging port.
    struct Port {
        to_host: Option<DuplexStream>,
        from_host: DuplexStream,
        next: u64,
    }

    impl Port {
        /// Sends `message` and reads its answer, skipping state events.
        async fn ask(&mut self, mut message: Value) -> (Value, Duration) {
            self.next += 1;
            message["id"] = json!(self.next);
            let frame = framing::encode_frame(&message).expect("a frame");
            let started = Instant::now();
            self.to_host
                .as_mut()
                .expect("the port is open")
                .write_all(&frame)
                .await
                .expect("the host reads");
            loop {
                let payload = framing::read_frame(&mut self.from_host)
                    .await
                    .expect("a frame")
                    .expect("an answer before the end");
                let answer: Value = serde_json::from_slice(&payload).expect("json");
                if answer["id"] == json!(self.next) {
                    return (answer, started.elapsed());
                }
            }
        }

        async fn connect(&mut self) -> Value {
            let (hello, _) = self
                .ask(json!({ "type": "hello", "protocol": 3, "channel": "beta" }))
                .await;
            assert_eq!(hello["ok"], true, "{hello}");
            let (answer, _) = self
                .ask(json!({ "type": "connect", "mnemonic": "m" }))
                .await;
            assert_eq!(answer["ok"], true, "{answer}");
            answer
        }

        /// Waits for the host's end of the port: how long it took to come.
        async fn host_end(&mut self) -> Duration {
            let started = Instant::now();
            let mut rest = Vec::new();
            let _ = self.from_host.read_to_end(&mut rest).await;
            started.elapsed()
        }

        /// Closes the browser's end and waits for the host's.
        async fn close(&mut self) -> Duration {
            drop(self.to_host.take());
            self.host_end().await
        }
    }

    /// The runtime the browser and the exits run on.
    fn outside() -> Runtime {
        tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .expect("the outside runtime")
    }

    /// One helper process serving one port, driven by `browser` from
    /// `outside`; `browser` may also send the stop signal. Returns once the
    /// helper's runtime is shut down and the browser side has finished.
    fn helper_process<F, Fut>(outside: &Runtime, backend: DirectBackend, browser: F) -> HostExit
    where
        F: FnOnce(Port, oneshot::Sender<()>) -> Fut,
        Fut: std::future::Future<Output = ()> + Send + 'static,
    {
        let (to_host, host_in) = tokio::io::duplex(64 * 1024);
        let (host_out, from_host) = tokio::io::duplex(64 * 1024);
        let (stop_tx, stop_rx) = oneshot::channel::<()>();
        let port = Port {
            to_host: Some(to_host),
            from_host,
            next: 0,
        };
        let driver = outside.spawn(browser(port, stop_tx));
        let stop = async {
            if stop_rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .enable_all()
            .build()
            .expect("the helper's runtime");
        let exit = runtime.block_on(serve(backend, host_in, host_out, stop));
        runtime.shutdown_background();
        if let Err(e) = outside.block_on(driver) {
            if e.is_panic() {
                std::panic::resume_unwind(e.into_panic());
            }
            panic!("the browser side did not run to its end: {e}");
        }
        exit
    }

    /// Whether the exit reads no open session within [`SEEN_WITHIN`].
    fn ended(observed: &ExitObserver) -> bool {
        let deadline = Instant::now() + SEEN_WITHIN;
        while observed.open() > 0 && Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(10));
        }
        observed.open() == 0
    }

    #[test]
    fn a_disconnect_ends_the_session_at_the_exit_before_it_answers() {
        let outside = outside();
        let (target, observed) = outside.block_on(exit(0x51));
        let watched = observed.clone();
        let backend = DirectBackend::new([target]);
        let exit = helper_process(&outside, backend, |mut p, _| async move {
            p.connect().await;
            assert_eq!(watched.open(), 1, "one session open at the exit");
            let (answer, took) = p.ask(json!({ "type": "disconnect" })).await;
            // Read at the answer itself: the extension closes the port right
            // after it, and the helper's process ends with the port.
            assert_eq!(
                watched.open(),
                0,
                "the exit still holds the session when the disconnect answers"
            );
            assert_eq!(answer["ok"], true, "{answer}");
            assert!(took < ANSWER_WITHIN, "the disconnect answered in {took:?}");
            p.close().await;
        });
        assert_eq!(exit, HostExit::EndOfStream);
        assert!(ended(&observed), "the session is still open at the exit");
    }

    #[test]
    fn the_browser_closing_the_port_ends_the_session_at_the_exit() {
        let outside = outside();
        let (target, observed) = outside.block_on(exit(0x52));
        let watched = observed.clone();
        let backend = DirectBackend::new([target]);
        let exit = helper_process(&outside, backend, |mut p, _| async move {
            p.connect().await;
            assert_eq!(watched.open(), 1, "one session open at the exit");
            let took = p.close().await;
            assert!(took < ANSWER_WITHIN, "the helper took {took:?} to end");
        });
        assert_eq!(exit, HostExit::EndOfStream);
        assert!(ended(&observed), "the session is still open at the exit");
    }

    #[test]
    fn a_stop_signal_ends_the_session_at_the_exit() {
        let outside = outside();
        let (target, observed) = outside.block_on(exit(0x53));
        let watched = observed.clone();
        let backend = DirectBackend::new([target]);
        let exit = helper_process(&outside, backend, |mut p, stop| async move {
            p.connect().await;
            assert_eq!(watched.open(), 1, "one session open at the exit");
            stop.send(()).expect("the helper listens");
            let took = p.host_end().await;
            assert!(took < ANSWER_WITHIN, "the helper took {took:?} to end");
        });
        assert_eq!(exit, HostExit::Signalled);
        assert!(ended(&observed), "the session is still open at the exit");
    }

    #[test]
    fn a_change_of_location_ends_the_old_session_before_the_new_one_dials() {
        let outside = outside();
        let (here, at_here) = outside.block_on(exit(0x54));
        let (there, at_there) = outside.block_on(exit(0x55));
        // The extension's change of location: a disconnect on the live port,
        // the port closed at once, then a connect on a new port (a new
        // helper process).
        let watched = at_here.clone();
        let backend = DirectBackend::new([here]);
        let first = helper_process(&outside, backend, |mut p, _| async move {
            p.connect().await;
            let (answer, took) = p.ask(json!({ "type": "disconnect" })).await;
            assert_eq!(watched.open(), 0, "the old session is open at the answer");
            assert_eq!(answer["ok"], true, "{answer}");
            assert!(took < ANSWER_WITHIN, "the disconnect answered in {took:?}");
            p.close().await;
        });
        assert_eq!(first, HostExit::EndOfStream);
        assert!(
            ended(&at_here),
            "the old session is still open at its exit when the new one dials"
        );
        let watched = at_there.clone();
        let backend = DirectBackend::new([there]);
        let second = helper_process(&outside, backend, |mut p, _| async move {
            p.connect().await;
            assert_eq!(watched.open(), 1, "the new session is up");
            p.close().await;
        });
        assert_eq!(second, HostExit::EndOfStream);
        assert!(
            ended(&at_there),
            "the new session is still open at its exit"
        );
    }

    /// The longest a disconnect may take when the exit no longer answers:
    /// the case where a user most wants to leave.
    const UNANSWERED_WITHIN: Duration = Duration::from_secs(2);

    /// A loopback UDP relay between the client and its exit, which a test
    /// silences (its socket stays open and every datagram is dropped) or
    /// removes (its socket closes).
    struct Relay {
        addr: SocketAddr,
        silent: Arc<std::sync::atomic::AtomicBool>,
        task: tokio::task::JoinHandle<()>,
    }

    impl Relay {
        async fn to(exit: SocketAddr) -> Self {
            use std::sync::atomic::Ordering::SeqCst;
            let front = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("the relay binds");
            let back = tokio::net::UdpSocket::bind("127.0.0.1:0")
                .await
                .expect("the relay binds");
            back.connect(exit)
                .await
                .expect("the relay reaches the exit");
            let addr = front.local_addr().expect("the relay's address");
            let silent = Arc::new(std::sync::atomic::AtomicBool::new(false));
            let quiet = Arc::clone(&silent);
            let task = tokio::spawn(async move {
                let mut client = None;
                let mut up = vec![0u8; 65_535];
                let mut down = vec![0u8; 65_535];
                loop {
                    tokio::select! {
                        Ok((n, from)) = front.recv_from(&mut up) => {
                            client = Some(from);
                            if !quiet.load(SeqCst) {
                                let _ = back.send(&up[..n]).await;
                            }
                        }
                        Ok(n) = back.recv(&mut down) => {
                            if let (Some(to), false) = (client, quiet.load(SeqCst)) {
                                let _ = front.send_to(&down[..n], to).await;
                            }
                        }
                        else => break,
                    }
                }
            });
            Self { addr, silent, task }
        }

        fn silence(&self) {
            self.silent.store(true, std::sync::atomic::Ordering::SeqCst);
        }

        fn remove(self) {
            self.task.abort();
        }
    }

    /// Connects through a relay, makes the exit stop answering after
    /// `after`, then disconnects: the answer must come within
    /// [`UNANSWERED_WITHIN`], with the helper's listener closed by then.
    fn disconnect_from_an_exit_that_stopped_answering(tag: u8, after: Duration, gone: bool) {
        let outside = outside();
        let (mut target, _observed) = outside.block_on(exit(tag));
        let relay = outside.block_on(Relay::to(target.endpoint));
        target.endpoint = relay.addr;
        let backend = DirectBackend::new([target]);
        let exit = helper_process(&outside, backend, move |mut p, _| async move {
            let answer = p.connect().await;
            let socks5: SocketAddr = answer["endpoints"]["socks5"]
                .as_str()
                .and_then(|a| a.parse().ok())
                .expect("the socks5 listener's address");
            assert!(
                tokio::net::TcpStream::connect(socks5).await.is_ok(),
                "the listener is up"
            );
            if gone {
                relay.remove();
            } else {
                relay.silence();
            }
            tokio::time::sleep(after).await;
            let (answer, took) = p.ask(json!({ "type": "disconnect" })).await;
            assert_eq!(answer["ok"], true, "{answer}");
            assert!(
                took < UNANSWERED_WITHIN,
                "the disconnect answered in {took:?} (exit gone {gone}, silent for {after:?})"
            );
            assert!(
                tokio::net::TcpStream::connect(socks5).await.is_err(),
                "the listener still accepts once the disconnect answered"
            );
            p.close().await;
        });
        assert_eq!(exit, HostExit::EndOfStream);
    }

    #[test]
    fn a_disconnect_answers_within_its_bound_when_the_exit_went_silent() {
        disconnect_from_an_exit_that_stopped_answering(0x56, Duration::from_millis(500), false);
        disconnect_from_an_exit_that_stopped_answering(0x57, Duration::from_secs(8), false);
    }

    #[test]
    fn a_disconnect_answers_within_its_bound_when_the_exit_is_gone() {
        disconnect_from_an_exit_that_stopped_answering(0x58, Duration::from_millis(500), true);
        disconnect_from_an_exit_that_stopped_answering(0x59, Duration::from_secs(8), true);
    }
}

#[cfg(test)]
mod v3_state {
    //! What the helper keeps across a restart of its `/v3` reads, in the
    //! channel's state directory: the routes a verified document came from,
    //! whose later 404 stays a refusal, and the anchor generation reached
    //! along a succession chain.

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
        DirectoryTrustV3, EnvelopeTrust, RelayListV3, sign_relay_list_v2, sign_relay_list_v3,
    };
    use warren_sdk::api::{FollowedAnchors, HttpRequest, HttpResponse, TransportError};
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

    /// The helper's client over `dir`, pinning `legacy` for the `/v2` list.
    fn builder(dir: &std::path::Path, legacy: &LegacyKey) -> WarrenClientBuilder {
        let (identity, _phrase) = WarrenIdentity::generate();
        let builder = client_builder(identity)
            .api_base(BASE)
            .server_pubkey_pin(hex::encode(legacy.verifying_key().as_bytes()))
            .multihop_root_pubkey_pin("0".repeat(64));
        keep_state(builder, dir).expect("the state directory is usable")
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
            map_sdk_error(&refused),
            HostError::new(
                ErrorCode::Discovery,
                "the API withdrew a signed document it served before"
            )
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
    fn the_helper_reads_v3_under_the_channels_anchors() {
        let dir = tempfile::tempdir().unwrap();
        let (identity, _phrase) = WarrenIdentity::generate();
        let client = build(
            EngineBackend::new(dir.path().to_path_buf())
                .client(identity, Channel::Beta)
                .expect("beta is provisioned"),
        )
        .expect("build");

        let followed = client
            .api()
            .followed_anchors()
            .expect("the channel's composite anchors");
        assert!(
            followed.follows(),
            "the shipped anchors follow their chains"
        );
        assert!(followed.directory_trust().is_some());
    }

    #[test]
    fn an_anchor_file_that_cannot_be_read_refuses_the_state_directory() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir(dir.path().join("anchors")).unwrap();
        let (identity, _phrase) = WarrenIdentity::generate();

        let refused = keep_state(client_builder(identity), dir.path())
            .err()
            .map(|e| (e.code, e.message));

        assert_eq!(
            refused,
            Some((
                ErrorCode::Config,
                "the helper state directory is not usable".to_owned()
            ))
        );
    }

    #[test]
    fn a_marks_file_that_does_not_parse_refuses_the_state_directory_by_name() {
        let dir = tempfile::tempdir().unwrap();
        let marks = dir.path().join("anchors.v3-seen");
        std::fs::write(&marks, b"not json").unwrap();
        let (identity, _phrase) = WarrenIdentity::generate();

        let refused = keep_state(client_builder(identity), dir.path())
            .err()
            .map(|e| (e.code, e.message));

        assert_eq!(
            refused,
            Some((
                ErrorCode::Config,
                "the helper state directory is refused: its /v3 marks file (anchors.v3-seen) does not parse".to_owned()
            ))
        );
        assert_eq!(
            std::fs::read(&marks).unwrap(),
            b"not json",
            "the file is left as it is"
        );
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
        for error in [withdrawn, refused] {
            let host = map_client_error(&error).code;
            let engine = map_sdk_error(&SdkError::Api(error)).code;
            assert_eq!((host, engine), (ErrorCode::Discovery, ErrorCode::Discovery));
        }
        assert_eq!(
            map_client_error(&ClientError::ResponseTooLarge { limit: 1 }).code,
            ErrorCode::Response
        );
    }
}

#[cfg(test)]
mod product_pin_tests {
    use warren_sdk::product;

    /// The 64-hex keys quoted in the `channel` entry of
    /// `export const <name>` in the TypeScript core's product anchors.
    fn ts_key_set(name: &str, channel: &str) -> Vec<String> {
        let source = include_str!("../../../core/src/product.ts");
        let start = source
            .find(&format!("export const {name}"))
            .unwrap_or_else(|| panic!("{name} is declared in product.ts"));
        let table = &source[start..];
        let table = &table[..table.find("});").expect("the table closes")];
        let entry = &table[table
            .find(&format!("{channel}: Object.freeze(["))
            .unwrap_or_else(|| panic!("{name} has a {channel} entry"))..];
        let entry = &entry[..entry.find("])").expect("the set closes")];
        entry
            .split('\'')
            .filter(|part| part.len() == 64 && part.chars().all(|c| c.is_ascii_hexdigit()))
            .map(str::to_owned)
            .collect()
    }

    fn owned(keys: &[&str]) -> Vec<String> {
        keys.iter().map(|k| (*k).to_owned()).collect()
    }

    #[test]
    fn the_typescript_core_pins_the_contracts_keys_for_every_channel_it_ships() {
        // The extension verifies the list and the directory in TypeScript.
        // Each channel's set must be the contract's per-environment table,
        // and empty where the table has none (prod today), which refuses
        // rather than borrows: provisioning a prod key in the contract then
        // fails here until the TypeScript set follows it.
        for (channel, env) in [
            ("prod", product::Environment::Prod),
            ("beta", product::Environment::Beta),
        ] {
            let server = ts_key_set("SERVER_PUBKEYS_HEX_BY_CHANNEL", channel);
            let roots = ts_key_set("MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL", channel);
            assert_eq!(
                server,
                owned(env.server_pubkeys_hex().unwrap_or(&[])),
                "{env:?} server keys"
            );
            assert_eq!(
                roots,
                owned(env.multihop_root_pubkeys_hex().unwrap_or(&[])),
                "{env:?} roots"
            );
        }
    }

    /// The rows quoted in the `channel` / `anchor` entry of
    /// `ANCHOR_KEY_ROWS_BY_CHANNEL` in the TypeScript core.
    fn ts_anchor_rows(channel: &str, anchor: &str) -> Vec<String> {
        let source = include_str!("../../../core/src/product.ts");
        let table = &source[source
            .find("export const ANCHOR_KEY_ROWS_BY_CHANNEL")
            .expect("the typed table is declared in product.ts")..];
        let table = &table[..table.find("\n});").expect("the table closes")];
        let channel = &table[table
            .find(&format!("{channel}: Object.freeze("))
            .unwrap_or_else(|| panic!("the typed table has a {channel} entry"))..];
        let entry = &channel[channel
            .find(&format!("{anchor}: Object.freeze(["))
            .unwrap_or_else(|| panic!("{channel} has an {anchor} entry"))..];
        let entry = &entry[..entry.find("])").expect("the rows close")];
        entry
            .split('\'')
            .skip(1)
            .step_by(2)
            .map(str::to_owned)
            .collect()
    }

    /// The role under which the engine's registry (warrenguard-suite
    /// `SigAlg`) names the suite a contract row spells by its text id: the
    /// TypeScript rows name a suite by that role, so shipped code never
    /// spells an algorithm. A suite with no role here fails the test until
    /// both sides name it.
    fn suite_role(text_id: &str) -> &'static str {
        match text_id {
            "ed25519_legacy" => "FROZEN_FORMATS",
            "mldsa87_ecdsa_p384_sha512" => "ANCHOR",
            "slh_dsa_sha2_256s" => "OPERATOR_HASH_ANCHOR",
            other => panic!("no role names the suite {other}"),
        }
    }

    /// The contract's rows of one anchor, in its file layout with the suite
    /// named by its role.
    fn contract_rows(env: product::Environment, anchor: product::Anchor) -> Vec<String> {
        let Ok(table) = env.anchor_table(anchor) else {
            return Vec::new();
        };
        table
            .keys()
            .expect("the contract table parses")
            .iter()
            .map(|entry| {
                let row = entry.row();
                let fields: Vec<&str> = row.split(' ').collect();
                let [status, purpose, suite, key] = fields[..] else {
                    panic!("a contract row has four fields");
                };
                format!("{status} {purpose} {} {key}", suite_role(suite))
            })
            .collect()
    }

    #[test]
    fn the_typescript_core_holds_the_contracts_typed_anchor_table_for_every_channel() {
        // Every key of the table, the composite and hash-based ones of the
        // `/v3` routes included: a key added, retired or rotated in the
        // contract fails here until the TypeScript rows follow.
        for (channel, env) in [
            ("prod", product::Environment::Prod),
            ("beta", product::Environment::Beta),
        ] {
            for (name, anchor) in [
                ("server", product::Anchor::ServerKey),
                ("multihopRoot", product::Anchor::MultihopRoot),
            ] {
                assert_eq!(
                    ts_anchor_rows(channel, name),
                    contract_rows(env, anchor),
                    "{env:?} {name}"
                );
            }
        }
    }

    /// The TypeScript core's `export const <name>` declaration, up to the
    /// line that closes it.
    fn ts_table(name: &str) -> &'static str {
        let source = include_str!("../../../core/src/product.ts");
        let table = &source[source
            .find(&format!("export const {name}"))
            .unwrap_or_else(|| panic!("{name} is declared in product.ts"))..];
        &table[..table.find("\n});").expect("the table closes")]
    }

    /// The body of the `{ ... }` entry `key` opens in the table `name`.
    fn ts_entry(name: &str, key: &str) -> &'static str {
        let table = ts_table(name);
        let entry = &table[table
            .find(&format!("{key}: Object.freeze({{"))
            .unwrap_or_else(|| panic!("{name} has a {key} entry"))..];
        &entry[..entry.find('}').expect("the entry closes")]
    }

    /// The value of `field` in a TypeScript object entry, quotes stripped.
    fn ts_field(entry: &str, field: &str) -> String {
        let at = entry
            .find(&format!("{field}: "))
            .unwrap_or_else(|| panic!("the entry names {field}"));
        entry[at + field.len() + 2..]
            .split([',', '}', '\n'])
            .next()
            .expect("a value")
            .trim()
            .trim_matches('\'')
            .to_owned()
    }

    #[test]
    fn the_typescript_core_ships_the_contracts_anchor_generation_and_subject() {
        // A `/v3` reader starts from the generation the build ships and
        // replays the succession statements that name the anchor's subject:
        // a generation or a subject that drifts from the contract's would
        // refuse every statement the API serves. Prod ships no table yet:
        // its first provisioned generation is the contract's first, 1.
        let source = include_str!("../../../core/src/product.ts");
        assert!(
            source.contains("`warren/${channel}/${ANCHOR_ROUTE_NAMES[anchor]}`"),
            "the TypeScript subject is warren/<channel>/<anchor name>"
        );
        let routes = ts_table("ANCHOR_ROUTE_NAMES");
        for (channel, env) in [
            ("prod", product::Environment::Prod),
            ("beta", product::Environment::Beta),
        ] {
            assert_eq!(env.name(), channel);
            let generations = ts_entry("ANCHOR_GENERATION_BY_CHANNEL", channel);
            for (name, anchor) in [
                ("server", product::Anchor::ServerKey),
                ("multihopRoot", product::Anchor::MultihopRoot),
            ] {
                assert_eq!(ts_field(routes, name), anchor.name(), "{name}");
                let shipped: u64 = ts_field(generations, name)
                    .parse()
                    .expect("a generation is a number");
                match env.anchor_table(anchor) {
                    Ok(table) => {
                        assert_eq!(shipped, table.generation(), "{env:?} {name}");
                        assert_eq!(
                            format!("warren/{channel}/{}", ts_field(routes, name)),
                            table.subject(),
                            "{env:?} {name}"
                        );
                    }
                    Err(_) => assert_eq!(shipped, 1, "{env:?} {name}"),
                }
            }
        }
    }
}
