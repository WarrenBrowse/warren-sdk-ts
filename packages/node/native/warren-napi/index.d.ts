/**
 * Native binding surface of the Warren proxy datapath (napi-rs).
 *
 * Every rejected promise carries a `message` of the form `"<kind>: text"`
 * where `kind` is one of `identity | api | discovery | tunnel | config |
 * unsupported | egress | device_revoked | device_limit` (mirrors the sibling
 * SDKs' sealed `WarrenError` hierarchy).
 * Split on the first `": "` to get a stable, JS-dispatchable code plus a
 * redacted, human-readable message (never a pubkey/address/IP/secret).
 */

/** Optional client knobs beyond the required constructor arguments. */
export interface WarrenProxyOptions {
  /** Anti-censorship fallback hostnames tried when the primary `apiBase` is unreachable. */
  alternativeHosts?: string[];
  /** Offline multihop-directory ROOT Ed25519 pubkey pin (64-hex). */
  multihopRootPinHex?: string;
  /** More roots the operational certificate may chain to (a rotation). */
  multihopRootPinsHex?: string[];
  /** More server keys the list and directory may be signed by (a rotation),
   * on top of the constructor's `serverPubkeyPin`. */
  serverPubkeyPins?: string[];
  /** Trusts whatever root the directory names when none is pinned (a test or
   * a private deployment only); otherwise the product root is pinned. The
   * `/v3` documents are still read under the composite anchors of the
   * environment the server keys name, when they name one. */
  allowAnyMultihopRoot?: boolean;
  /** Enables the DAITA uplink traffic-analysis defense on multihop tunnels. */
  daita?: boolean;
  /** Pins DAITA to a named curated-pool machine; implies `daita`. */
  daitaMachine?: string;
  /** Requests a dual-stack IPv6 allocation from exits that grant one. */
  requestIpv6?: boolean;
  /**
   * Directory to persist the anti-rollback floors, the TOFU server pin, and
   * the anchor generation reached with the `/v3` routes a verified document
   * came from, across restarts. Without it they live in memory only (reset
   * per launch).
   */
  stateDir?: string;
  /**
   * Registers this install as a device of the account (warren-core doc 115).
   * The identity is kept at `identityPath` in the SDK's format (its directory
   * is created); `platform` is one of `android | ios | macos | windows | linux
   * | cli | browser`, anything else a `config` error.
   */
  device?: { identityPath: string; platform: string; appVersion: string };
}

/** Exit selection for `connect()`. An all-unset query picks the first cross-checked exit. */
export interface ExitQuery {
  /** Exact exit Ed25519 pubkey (64-hex), matching the warrend IPC connect message. */
  exitPubkeyHex?: string;
  /** ISO 3166-1 alpha-2 country filter. */
  country?: string;
  /** City filter. */
  city?: string;
}

/**
 * Multihop **entry** hop selection for `connect()`: which country/city the
 * circuit enters the Warren fleet through. The entry is always a node
 * distinct from the exit (unlinkability rule); a query only matching the
 * exit's own node fails the connect rather than silently degrading.
 */
export interface EntryQuery {
  /** ISO 3166-1 alpha-2 country filter. */
  country?: string;
  /** City filter. */
  city?: string;
}

/** Per-connect knobs. */
export interface ConnectOptions {
  /** Exit selection; omit to pick the first cross-checked exit. */
  selector?: ExitQuery;
  /**
   * Multihop entry selection. Omit to keep the default circuit (the exit's
   * own co-located relay). Ignored when failover candidates are set.
   */
  entrySelector?: EntryQuery;
  /**
   * Prioritized exit pubkey candidates (64-hex each) for failover. When
   * non-empty, `selector` is ignored and the self-healing datapath is always
   * used (failover needs it).
   */
  failoverExitPubkeyHexes?: string[];
  /** Also bind a local HTTP proxy (CONNECT, and plain `http://` forwarding) alongside SOCKS5. */
  httpProxy?: boolean;
  /**
   * Resolve DNS over the tunnel at this IPv4 address instead of the exit
   * gateway forwarder. Needed for an exit that runs no DNS forwarder.
   */
  dnsServer?: string;
  /**
   * Self-healing datapath that keeps the local listeners stable across
   * reconnects (default `true`, the recommended path). `false` uses the
   * one-shot datapath instead, which additionally exposes live `metrics()`
   * and an async, grant-awaiting `forwardPort()` (the self-healing datapath
   * tracks no per-session metrics upstream, and its forwarded ports establish
   * in the background instead of awaiting the grant).
   */
  supervised?: boolean;
  /**
   * How a self-healing connect holds the exit or country it names (else the
   * exit it lands on) through the signed exit list: `"prefer"`, the default,
   * yields to a withdrawal the operator signed and comes back after the
   * engine's hold; `"strict"` never leaves it.
   */
  pinPolicy?: 'prefer' | 'strict';
}

/**
 * The bound proxy listener addresses returned by `connect()`, and the
 * credentials every client of them must present (RFC 1929 on SOCKS5,
 * `Proxy-Authorization: Basic` on HTTP): the listeners refuse any client
 * without them. The password is a per-session secret; keep it out of logs,
 * argv and anything another local account can read.
 */
export interface ConnectEndpoints {
  /** The SOCKS5 listener address (`ip:port`). */
  socks5: string;
  /** The HTTP proxy listener address, if `httpProxy` was requested. */
  http?: string;
  /** The username clients present. */
  username: string;
  /** The password clients present. */
  password: string;
  /**
   * The exit the tunnel lands on. With an entry selector this is still the
   * circuit's exit, never the entry it enters by. Absent on the failover
   * datapath (`failoverExitPubkeyHexes`), where the exit rotates, and from an
   * addon that predates it.
   */
  exit?: TunnelExit;
}

/** Where a tunnel's traffic leaves the Warren fleet, as the relay list names it. */
export interface TunnelExit {
  /** ISO 3166-1 alpha-2 country code, upper-case. */
  country: string;
  /** City name. */
  city: string;
}

/**
 * A point-in-time snapshot of the multihop session counters. Only available
 * on the one-shot datapath (`connect({ supervised: false })`); `null` on the
 * self-healing datapath (the engine does not currently instrument it with
 * live counters) or while not connected.
 */
export interface MetricsSnapshot {
  /** Total inner IP bytes sealed and sent. */
  bytesSent: number;
  /** Total inner IP bytes received and opened. */
  bytesRecv: number;
  /** Total IP packets sent. */
  packetsSent: number;
  /** Total IP packets received. */
  packetsRecv: number;
  /** Total DAITA cover-traffic frames sent. */
  coverPacketsSent: number;
  /** Current HPKE epoch (rotates on rekey). */
  epoch: number;
  /** Seconds since the session was established. */
  uptimeSecs: number;
}

/** Transport selector for a forwarded port. */
export type MapProtoJs = 'Tcp' | 'Udp';

/**
 * Why the self-healing supervisor gave up (state `"failed"` with a definitive
 * cause), mirroring the engine's `FatalCause`. A present cause means no redial
 * or other exit will help, so stop retrying and tell the user; a `"failed"`
 * reached by transient-retry exhaustion carries none. Read via
 * `WarrenProxy.fatalCause`.
 */
export type FatalCauseJs =
  | 'NotAuthorized'
  | 'DeviceLimit'
  | 'PolicyRefused'
  | 'NoReachableEntry'
  | 'ClockSkew';

/** A forwarded tunnel-side port (see `WarrenProxy.forwardPort`). */
export declare class WarrenForwardedPort {
  /** The local internal port being forwarded. */
  get internalPort(): number;
  /**
   * The external port remote peers reach the app on, or `null` if not yet
   * granted (self-healing datapath) or after `release()`.
   */
  externalPort(): Promise<number | null>;
  /** Releases the forward. Idempotent: a second call is a no-op. */
  release(): Promise<void>;
}

/** Native binding surface of the Warren proxy datapath (napi-rs). */
export declare class WarrenProxy {
  /**
   * Builds a client from a BIP39 mnemonic, the API base URL and the pinned
   * server key (64-char hex), plus optional builder knobs.
   */
  constructor(
    mnemonic: string,
    apiBase: string,
    serverPubkeyPin: string,
    options?: WarrenProxyOptions | null,
  );

  /** The signer's SS58 `wb...` address. */
  get address(): string;
  /** Whether the device was revoked from another device of the account. Sticky. */
  deviceRevoked(): boolean;
  /** Whether the last credential refresh found the account's device cap reached. */
  deviceLimitReached(): boolean;
  /** Erases the kept device identity, once revoked or logged out. */
  forgetDevice(): void;

  /**
   * Registers (or replaces) the state-change callback for future
   * `connect()` calls: called with a lifecycle state string on every
   * transition (`"connecting"`, `"connected"`, `"reconnecting"`,
   * `"draining"`, `"failed"` on the self-healing datapath; `"connected"` /
   * `"disconnected"` on the one-shot datapath). Call before `connect()`; it
   * has no effect on an already-running session. Pass `null` to stop
   * reporting.
   */
  onState(callback: ((state: string) => void) | null): void;

  /**
   * Brings up a real multihop tunnel and local proxy listener(s); resolves
   * with the bound address(es). Rejects if a connect is already in flight or
   * a session is already live, and after `shutdown()`. A `shutdown()` racing
   * an in-flight connect is honoured fail-closed: the tunnel is torn down
   * instead of ever being handed back.
   */
  connect(options?: ConnectOptions | null): Promise<ConnectEndpoints>;

  /** Tears the tunnel down (fail-closed). Idempotent. */
  shutdown(): Promise<void>;

  /** A snapshot of the datapath's live counters; see `MetricsSnapshot`. */
  metrics(): Promise<MetricsSnapshot | null>;

  /**
   * The definitive cause the self-healing supervisor stopped on, or `null`
   * while still healing, on transient-retry exhaustion, or on the one-shot
   * datapath. Read it when the state callback reports `"failed"`: a present
   * cause means retrying is futile (expired subscription, device limit, opaque
   * policy refusal), so stop and tell the user.
   */
  fatalCause(): Promise<FatalCauseJs | null>;

  /**
   * Where a session held through the signed exit list stands against the
   * location its connect chose: `"on_pin"`, `"connecting"`, `"unavailable"`
   * (the list withdraws it) or `"outside"` (withdrawn, and a session through
   * another location is up until it is back). `null` for a session whose exit
   * is fixed at connect, or while not connected.
   */
  pinState(): Promise<string | null>;

  /**
   * Where the live session of a session held through the signed exit list
   * leaves: after a move, the location it moved to, never the one `connect()`
   * named. `null` with no session up, for a session whose exit is fixed at
   * connect, or while not connected.
   */
  exitInUse(): Promise<TunnelExit | null>;

  /**
   * Proves live egress THROUGH the tunnel: the engine's SOCKS5 egress-proof (the
   * listener proves it holds the session's credentials, then a bounded
   * authenticated CONNECT to `1.1.1.1:443` goes through it). Resolves when egress
   * is proven; rejects when it is not (or before `connect()`), so a caller can
   * fail closed instead of trusting a tunnel that silently drops traffic.
   */
  verifyEgress(): Promise<void>;

  /**
   * Forwards a tunnel-side port: asks the exit to map `internalPort` via
   * NAT-PMP and relays inbound connections to `localTarget` (`ip:port`).
   * Needs an exit that runs a NAT-PMP gateway; not every exit does.
   */
  forwardPort(
    proto: MapProtoJs,
    internalPort: number,
    localTarget: string,
  ): Promise<WarrenForwardedPort>;
}

/**
 * The shape of this binding's JS surface. The TS facade refuses a binding
 * reporting another value, and one without this export at all, which predates it.
 */
export function bindingAbi(): number;
