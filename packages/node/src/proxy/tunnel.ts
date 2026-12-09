import { existsSync } from 'node:fs';
import { createRequire } from 'node:module';
import { dirname, join } from 'node:path';
import { fileURLToPath } from 'node:url';
import {
  type ProductChannel,
  type RegistrablePlatform,
  UnprovisionedAnchorError,
  multihopRootPubkeysFor,
  productChannel,
} from '@warrenbrowse/sdk-core';
import { defaultDeviceIdentityPath, nodeDevicePlatform } from '../device-store.js';

/** Tunnel lifecycle states reported by {@link ProxyTunnelOptions.onState}. */
export type ProxyState =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'draining'
  | 'failed'
  | 'disconnected';

/** Options for a {@link ProxyTunnel}. */
export interface ProxyTunnelOptions {
  /** BIP39 mnemonic of a subscribed account. Used at runtime; never logged or stored. */
  mnemonic: string;
  /** API base URL, e.g. `https://api.warrenbrowse.com`. */
  apiBase: string;
  /** Pinned discovery server public key (64-char hex), or the set of them
   * during a rotation: a list or directory signed by any of them verifies. */
  serverPubkeyPin: string | readonly string[];
  /** Anti-censorship fallback hostnames tried when the primary host is unreachable. */
  alternativeHosts?: string[];
  /** Offline multihop-directory ROOT Ed25519 pubkey pin (64-char hex). */
  multihopRootPinHex?: string;
  /** More roots the operational certificate may chain to (a rotation). With
   * no root named, the roots of {@link ProxyTunnelOptions.channel}. */
  multihopRootPinsHex?: readonly string[];
  /** The channel whose roots are pinned when none is named; this build's by
   * default. A channel the contract has not provisioned pins nothing, so the
   * tunnel is refused rather than left to trust the first root it meets. */
  channel?: ProductChannel;
  /** Trusts whatever root the directory's operational certificate names
   * when none is pinned: a test or a private deployment only. The `/v3`
   * documents are still read under the composite anchors of the
   * environment the server keys name, when they name one. */
  allowAnyMultihopRoot?: boolean;
  /** Enables the DAITA uplink traffic-analysis defense on multihop tunnels. */
  daita?: boolean;
  /** Pins DAITA to a named curated-pool machine; implies `daita`. */
  daitaMachine?: string;
  /** Requests a dual-stack IPv6 allocation from exits that grant one. */
  requestIpv6?: boolean;
  /**
   * Directory persisting the anti-rollback generation floors, the TOFU
   * server pin, and the anchor generation reached with the `/v3` routes a
   * verified document came from, across restarts. Without it they live in
   * memory only.
   */
  stateDir?: string;
  /**
   * Registers this install as a device of the account (warren-core doc 115):
   * the engine registers it at every credential refresh and names it on every
   * issue request. Read {@link ProxyTunnel.deviceRevoked} after a failure: a
   * revoked device disconnects and calls {@link ProxyTunnel.forgetDevice}.
   */
  device?: ProxyDeviceOptions;
  /** Called on every tunnel lifecycle transition. Register before `connect()`. */
  onState?: (state: ProxyState) => void;
  /**
   * Supplies the native datapath binding instead of loading the built addon,
   * handed the options the addon would be built with. The DI seam the warrend
   * client exposes via `connectFactory`: used to drive the facade with a fake
   * in tests, or to embed a custom binding. Omit for normal use (the real
   * napi addon is loaded).
   */
  nativeFactory?: (
    options: NativeProxyOptions | null,
    serverPubkeyPin: string,
  ) => NativeWarrenProxy;
}

/** How a {@link ProxyTunnel} registers its install as a device of the account. */
export interface ProxyDeviceOptions {
  /** The app version the device registers with, `[0-9A-Za-z.+-]`, at most 32 characters. */
  appVersion: string;
  /** Defaults to this operating system's ({@link nodeDevicePlatform}). */
  platform?: RegistrablePlatform;
  /**
   * The file the identity is kept in, in the Rust SDK's format (see
   * `fileDeviceIdentityPersistence`): drawn there on first use, read back
   * after. Defaults to `device.json` in `stateDir`, else
   * `defaultDeviceIdentityPath()`.
   */
  identityPath?: string;
}

/** The options the native addon is built with: the knobs, the device resolved. */
export interface NativeProxyOptions {
  alternativeHosts?: string[];
  multihopRootPinHex?: string;
  multihopRootPinsHex?: string[];
  serverPubkeyPins?: string[];
  allowAnyMultihopRoot?: boolean;
  daita?: boolean;
  daitaMachine?: string;
  requestIpv6?: boolean;
  stateDir?: string;
  device?: { identityPath: string; platform: RegistrablePlatform; appVersion: string };
}

/** Exit selection for {@link ProxyTunnel.connect}. All-unset picks the first cross-checked exit. */
export interface ProxyExitQuery {
  /** Exact exit Ed25519 pubkey (64-char hex), as in the warrend IPC connect message. */
  exitPubkeyHex?: string;
  /** ISO 3166-1 alpha-2 country filter. */
  country?: string;
  /** City filter. */
  city?: string;
}

/**
 * Multihop **entry** hop selection for {@link ProxyTunnel.connect}: which
 * country/city the circuit enters the Warren fleet through. The entry is
 * always a node distinct from the exit (unlinkability rule); a query only
 * matching the exit's own node fails the connect rather than degrading.
 */
export interface ProxyEntryQuery {
  /** ISO 3166-1 alpha-2 country filter. */
  country?: string;
  /** City filter. */
  city?: string;
}

/** Per-connect options for {@link ProxyTunnel.connect}. */
export interface ProxyConnectOptions {
  /** Exit selection; omit to pick the first cross-checked exit. */
  selector?: ProxyExitQuery;
  /**
   * Multihop entry selection. Omit to keep the default circuit (the exit's
   * own co-located relay). Ignored when failover candidates are set.
   */
  entrySelector?: ProxyEntryQuery;
  /**
   * Prioritized exit pubkey candidates (64-char hex each) for failover. When
   * non-empty, `selector` is ignored and the self-healing datapath is used.
   */
  failoverExitPubkeyHexes?: string[];
  /** Also bind a local HTTP proxy (CONNECT, and plain `http://` forwarding) alongside SOCKS5. */
  httpProxy?: boolean;
  /** Resolve DNS over the tunnel at this IPv4 address instead of the exit gateway. */
  dnsServer?: string;
  /**
   * Self-healing datapath keeping the local listeners stable across
   * reconnects (default true). `false` selects the one-shot datapath, which
   * additionally exposes live {@link ProxyTunnel.metrics} and a
   * grant-awaiting {@link ProxyTunnel.forwardPort}.
   */
  supervised?: boolean;
  /**
   * How a self-healing connect holds the exit or country it names (else the
   * exit it lands on) through the signed exit list. `prefer`, the default,
   * yields to a withdrawal the operator signed and comes back after the
   * engine's hold ({@link ProxyTunnel.pinState}, {@link ProxyTunnel.exitInUse}
   * say where it is); `strict` never leaves it, for a stable egress address.
   */
  pinPolicy?: 'prefer' | 'strict';
}

/**
 * Local proxy endpoints a {@link ProxyTunnel} exposes once connected, and the
 * credentials every client of them must present (RFC 1929 on SOCKS5,
 * `Proxy-Authorization: Basic` on HTTP): the listeners refuse any client
 * without them, since every account and process on the machine can reach a
 * loopback port. The password is fresh per session; keep it out of logs, argv
 * and anything another local account can read.
 */
export interface ProxyEndpoints {
  /** SOCKS5 listen address, e.g. `127.0.0.1:1080`. */
  socks5: string;
  /** HTTP proxy listen address, present when `httpProxy` was requested. */
  http?: string;
  /** The username clients present. */
  username: string;
  /** The password clients present. */
  password: string;
  /**
   * The exit the tunnel lands on. With an entry selector this is still the
   * circuit's exit, never the entry it enters by. Absent on the failover
   * datapath, where the exit rotates, and from an addon that predates it.
   */
  exit?: ProxyTunnelExit;
}

/** Where a tunnel's traffic leaves the Warren fleet, as the relay list names it. */
export interface ProxyTunnelExit {
  /** ISO 3166-1 alpha-2 country code, upper-case. */
  country: string;
  /** City name. */
  city: string;
}

/**
 * Where a tunnel held through the signed exit list stands against the location
 * its connect chose: `on_pin` (a session through it is up), `connecting` (no
 * session yet, dialling within it), `unavailable` (the list withdraws it, no
 * session) or `outside` (withdrawn, and a session through another location is
 * up until it is back, which the engine returns to on its own).
 */
export type ProxyPinState = 'on_pin' | 'connecting' | 'unavailable' | 'outside';

function asPinState(value: unknown): ProxyPinState | undefined {
  return value === 'on_pin' ||
    value === 'connecting' ||
    value === 'unavailable' ||
    value === 'outside'
    ? value
    : undefined;
}

/**
 * The endpoints as the addon hands them over: napi turns an absent optional
 * into `null`.
 */
export type NativeProxyEndpoints = Omit<ProxyEndpoints, 'exit'> & {
  exit?: ProxyTunnelExit | null;
};

/** Reads the addon's exit, or `undefined` when it names none or a malformed one. */
function tunnelExit(value: unknown): ProxyTunnelExit | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { country, city } = value as Record<string, unknown>;
  if (typeof country !== 'string' || !/^[A-Za-z]{2}$/.test(country)) return undefined;
  if (typeof city !== 'string') return undefined;
  return { country: country.toUpperCase(), city };
}

/** A point-in-time snapshot of the tunnel counters (one-shot datapath only). */
export interface ProxyMetrics {
  bytesSent: number;
  bytesRecv: number;
  packetsSent: number;
  packetsRecv: number;
  coverPacketsSent: number;
  epoch: number;
  uptimeSecs: number;
}

/** Transport selector for {@link ProxyTunnel.forwardPort}. */
export type ProxyPortProto = 'Tcp' | 'Udp';

/**
 * Why the self-healing supervisor gave up: a `'failed'` state carrying a
 * definitive cause, mirroring the engine's `FatalCause` across the boundary.
 * The engine owns this classification; the client maps, it never re-decides.
 *
 * A present cause means retrying is futile and no other exit resolves it, so a
 * consumer must STOP its reconnect loop and surface an actionable message
 * instead of looping `'reconnecting'` forever. A `'failed'` reached by mere
 * transient-retry exhaustion carries no cause ({@link ProxyTunnel.fatalCause}
 * returns `null`).
 */
export type ProxyFatalCause =
  /** No active subscription, or not in the exit allowlist: provision/renew. */
  | 'NotAuthorized'
  /** The account already holds its maximum simultaneous devices. */
  | 'DeviceLimit'
  /** Opaque policy refusal: definitive, specific reason unknown to the client. */
  | 'PolicyRefused'
  /**
   * This network routes none of the entry relays' address families (an
   * IPv6-only network against IPv4-only entries). Neither the account nor the
   * fleet is at fault: change network, or unpin an entry country this network
   * cannot reach.
   */
  | 'NoReachableEntry'
  /**
   * Two different exits refused this device's time for the session setup: the
   * device clock is wrong. Set the date and time to automatic, renewing does
   * not help.
   */
  | 'ClockSkew';

/**
 * Stable error codes carried by {@link WarrenProxyError}. The native codes
 * mirror the sibling SDKs' sealed error hierarchy; `unavailable` is the
 * TS-side "addon missing / failed to load" case, and `outdated` an addon built
 * from another SDK than this facade (see {@link NATIVE_BINDING_ABI}).
 */
export type WarrenProxyErrorCode =
  | 'identity'
  | 'api'
  | 'discovery'
  | 'tunnel'
  | 'config'
  | 'egress'
  | 'unsupported'
  | 'unavailable'
  | 'outdated'
  /** The device was revoked from another device of the account: disconnect and forget it. */
  | 'device_revoked'
  /** The account holds as many devices as it may: this install is issued nothing. */
  | 'device_limit'
  /** A connect whose first session the exit refused for good, by cause (the
   * engine's fatal verdicts): no redial helps. */
  | 'not_authorized'
  | 'banned'
  | 'policy_refused'
  | 'no_reachable_entry'
  | 'clock_skew'
  /** A connect whose first session did not come up within its bound: no exit
   * answered, or the chosen location is withdrawn and nothing else took it. */
  | 'exit_unreachable'
  | 'location_unavailable'
  /** The account or the exit asks for a newer build: only an update ends it. */
  | 'update_required'
  /** The account moved to another recovery phrase (decision D17): it is closed
   * for good, and only signing in with the new phrase continues. */
  | 'account_closed';

const NATIVE_CODES: readonly WarrenProxyErrorCode[] = [
  'identity',
  'api',
  'discovery',
  'tunnel',
  'config',
  'egress',
  'unsupported',
  'device_revoked',
  'device_limit',
  'not_authorized',
  'banned',
  'policy_refused',
  'no_reachable_entry',
  'clock_skew',
  'exit_unreachable',
  'location_unavailable',
  'update_required',
  'account_closed',
];

/** Thrown when the native datapath addon is missing or a datapath call fails. */
export class WarrenProxyError extends Error {
  readonly code: WarrenProxyErrorCode;

  constructor(code: WarrenProxyErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'WarrenProxyError';
    this.code = code;
  }
}

/**
 * Maps a native rejection (`"<kind>: message"`, redacted at the FFI boundary)
 * to a typed {@link WarrenProxyError}. Unrecognized shapes become `tunnel`.
 */
function mapNativeError(cause: unknown): WarrenProxyError {
  const raw = cause instanceof Error ? cause.message : String(cause);
  const split = raw.indexOf(': ');
  if (split > 0) {
    const kind = raw.slice(0, split) as WarrenProxyErrorCode;
    if (NATIVE_CODES.includes(kind)) {
      return new WarrenProxyError(kind, raw.slice(split + 2), { cause });
    }
  }
  return new WarrenProxyError('tunnel', 'native datapath call failed', { cause });
}

/**
 * Shape of a native forwarded port. Exported so an embedder or test can supply
 * a {@link ProxyTunnelOptions.nativeFactory}; not needed for normal use.
 */
export interface NativeForwardedPort {
  readonly internalPort: number;
  externalPort(): Promise<number | null>;
  release(): Promise<void>;
}
/**
 * Shape of the native datapath binding. Exported so an embedder or test can
 * supply a {@link ProxyTunnelOptions.nativeFactory} (the same DI seam the
 * warrend client exposes via its `connectFactory`); not needed for normal use.
 */
export interface NativeWarrenProxy {
  readonly address: string;
  onState(callback: ((state: string) => void) | null): void;
  connect(options?: object | null): Promise<NativeProxyEndpoints>;
  shutdown(): Promise<void>;
  metrics(): Promise<ProxyMetrics | null>;
  fatalCause(): Promise<ProxyFatalCause | null>;
  verifyEgress(): Promise<void>;
  forwardPort(
    proto: ProxyPortProto,
    internalPort: number,
    localTarget: string,
  ): Promise<NativeForwardedPort>;
  /** Whether the device was revoked, as the last credential refresh learned. */
  deviceRevoked?(): boolean;
  /** Whether the last credential refresh found the account's device cap reached. */
  deviceLimitReached?(): boolean;
  /** Erases the kept device identity. */
  forgetDevice?(): void;
  /** Where a session held through the signed exit list stands; absent from
   * an addon that predates it. */
  pinState?(): Promise<string | null>;
  /** Where such a session's live traffic leaves; absent from an older addon. */
  exitInUse?(): Promise<ProxyTunnelExit | null>;
}
interface NativeBinding {
  bindingAbi(): number;
  WarrenProxy: new (
    mnemonic: string,
    apiBase: string,
    serverPubkeyPin: string,
    options?: NativeProxyOptions | null,
  ) => NativeWarrenProxy;
}

/** The options the addon is built with, or `null` when none is set. */
function nativeProxyOptions(
  options: Omit<
    ProxyTunnelOptions,
    'mnemonic' | 'apiBase' | 'serverPubkeyPin' | 'onState' | 'nativeFactory'
  >,
  moreServerPins: readonly string[],
): NativeProxyOptions | null {
  const {
    device,
    multihopRootPinHex,
    multihopRootPinsHex,
    allowAnyMultihopRoot,
    alternativeHosts,
    channel,
    ...knobs
  } = options;
  const native: NativeProxyOptions = { ...knobs };
  if (alternativeHosts) native.alternativeHosts = [...alternativeHosts];
  const roots = [
    ...(multihopRootPinHex ? [multihopRootPinHex] : []),
    ...(multihopRootPinsHex ?? []),
  ];
  // The directory's operational certificate chains to the channel's offline
  // roots unless the caller names its own or explicitly trusts any.
  if (roots.length > 0) native.multihopRootPinsHex = roots;
  else if (!allowAnyMultihopRoot) {
    native.multihopRootPinsHex = [...multihopRootPubkeysFor(channel ?? productChannel)];
  } else native.allowAnyMultihopRoot = true;
  if (moreServerPins.length > 0) native.serverPubkeyPins = [...moreServerPins];
  if (device) {
    native.device = {
      identityPath:
        device.identityPath ??
        (knobs.stateDir ? join(knobs.stateDir, 'device.json') : defaultDeviceIdentityPath()),
      platform: device.platform ?? nodeDevicePlatform(),
      appVersion: device.appVersion,
    };
  }
  return Object.keys(native).length > 0 ? native : null;
}

const here = dirname(fileURLToPath(import.meta.url));
// Resolve the native loader for both the built layout (dist/ -> ../native) and
// the source layout used by tests (src/proxy -> ../../native).
const NATIVE_CANDIDATES = [
  join(here, '..', 'native', 'warren-napi', 'index.cjs'),
  join(here, '..', '..', 'native', 'warren-napi', 'index.cjs'),
];

/**
 * The binding JS surface this facade reads, which the addon reports through
 * `bindingAbi()` (`BINDING_ABI` in `native/warren-napi/src/lib.rs`). Bump both
 * together whenever a field the facade reads changes.
 */
export const NATIVE_BINDING_ABI = 2;

/** Whether the native datapath can carry a tunnel: built and matching this facade. */
export type ProxyDatapathStatus = 'ready' | 'missing' | 'outdated';

/**
 * Reads a loaded binding against {@link NATIVE_BINDING_ABI}. The addon is built
 * outside `pnpm build`, so a checkout can hold one from an older SDK, whose
 * objects lack fields this facade relies on: that is `outdated`, and so is an
 * addon that predates the ABI report altogether.
 */
export function nativeBindingStatus(binding: unknown): Exclude<ProxyDatapathStatus, 'missing'> {
  const report = (binding as { bindingAbi?: unknown } | null)?.bindingAbi;
  return typeof report === 'function' && report() === NATIVE_BINDING_ABI ? 'ready' : 'outdated';
}

let cachedBinding: NativeBinding | undefined;

/** Whether the native datapath addon actually loads on this platform/build. */
export function isProxyDatapathAvailable(): boolean {
  return proxyDatapathStatus() === 'ready';
}

/** Whether the native datapath addon is built, and built from this SDK. */
export function proxyDatapathStatus(): ProxyDatapathStatus {
  try {
    loadNative();
    return 'ready';
  } catch (error) {
    return error instanceof WarrenProxyError && error.code === 'outdated' ? 'outdated' : 'missing';
  }
}

function loadNative(): NativeBinding {
  if (cachedBinding) return cachedBinding;
  const require = createRequire(import.meta.url);
  for (const path of NATIVE_CANDIDATES) {
    if (existsSync(path)) {
      let binding: unknown;
      try {
        binding = require(path);
      } catch (cause) {
        throw new WarrenProxyError('unavailable', 'failed to load the native datapath addon', {
          cause,
        });
      }
      if (nativeBindingStatus(binding) !== 'ready') {
        throw new WarrenProxyError(
          'outdated',
          'the native datapath addon was built from another SDK version; rebuild packages/node/native/warren-napi',
        );
      }
      cachedBinding = binding as NativeBinding;
      return cachedBinding;
    }
  }
  throw new WarrenProxyError(
    'unavailable',
    'native proxy datapath unavailable on this platform/build; build packages/node/native/warren-napi or install a prebuilt',
  );
}

/** A forwarded tunnel-side port; see {@link ProxyTunnel.forwardPort}. */
export class ProxyForwardedPort {
  private readonly native: NativeForwardedPort;

  constructor(native: NativeForwardedPort) {
    this.native = native;
  }

  /** The local internal port being forwarded. */
  get internalPort(): number {
    return this.native.internalPort;
  }

  /**
   * The external port remote peers reach the app on, or `null` if not yet
   * granted (self-healing datapath) or after {@link release}.
   */
  async externalPort(): Promise<number | null> {
    try {
      return await this.native.externalPort();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /** Releases the forward. Idempotent. */
  async release(): Promise<void> {
    try {
      await this.native.release();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }
}

/**
 * Non-root proxy datapath: a real Warren multihop tunnel exposed as a local
 * SOCKS5 (and optionally HTTP) proxy that admits only clients presenting the
 * session's credentials, backed by the native engine (napi-rs). One instance
 * is one session; {@link shutdown} tears it down (fail-closed, including a
 * shutdown racing an in-flight connect).
 *
 * The mnemonic is passed to native code once and never retained or logged in TS.
 */
export class ProxyTunnel {
  private readonly native: NativeWarrenProxy;

  private constructor(native: NativeWarrenProxy) {
    this.native = native;
  }

  /** Builds a tunnel client. Throws {@link WarrenProxyError} if the native addon is unavailable. */
  static create(options: ProxyTunnelOptions): ProxyTunnel {
    const { mnemonic, apiBase, serverPubkeyPin, onState, nativeFactory, ...knobs } = options;
    const [firstPin, ...morePins] =
      typeof serverPubkeyPin === 'string' ? [serverPubkeyPin] : [...serverPubkeyPin];
    if (firstPin === undefined) {
      throw new WarrenProxyError('config', 'no server pubkey pin');
    }
    let nativeOptions: NativeProxyOptions | null;
    try {
      nativeOptions = nativeProxyOptions(knobs, morePins);
    } catch (cause) {
      if (cause instanceof UnprovisionedAnchorError) {
        throw new WarrenProxyError('config', cause.message, { cause });
      }
      throw cause;
    }
    let native: NativeWarrenProxy;
    if (nativeFactory) {
      try {
        native = nativeFactory(nativeOptions, firstPin);
      } catch (cause) {
        throw mapNativeError(cause);
      }
    } else {
      // loadNative() throws an already-typed `unavailable` WarrenProxyError;
      // keep it OUTSIDE the try so it propagates as-is instead of being
      // re-wrapped to a generic `tunnel` code.
      const { WarrenProxy } = loadNative();
      try {
        native = new WarrenProxy(mnemonic, apiBase, firstPin, nativeOptions);
      } catch (cause) {
        throw mapNativeError(cause);
      }
    }
    if (onState) native.onState((state) => onState(state as ProxyState));
    return new ProxyTunnel(native);
  }

  /** The signer's SS58 `wb...` address. */
  get address(): string {
    return this.native.address;
  }

  /**
   * Whether this install's device was revoked from another device of the
   * account, as the engine's last credential refresh learned. Sticky. The
   * consumer disconnects, tells the user, and calls {@link forgetDevice};
   * coming back takes the recovery phrase.
   */
  deviceRevoked(): boolean {
    return this.native.deviceRevoked?.() ?? false;
  }

  /**
   * Where the session stands against the location its connect chose, when the
   * engine holds it through the signed exit list (every self-healing connect
   * without an entry selector or failover exits). `undefined` for a session
   * whose exit is fixed at connect, while not connected, or from an addon
   * that predates it.
   */
  async pinState(): Promise<ProxyPinState | undefined> {
    try {
      return asPinState(await this.native.pinState?.());
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * Where the live session of a session held through the signed exit list
   * leaves: after a move, the location it moved to, never the one
   * {@link ProxyTunnel.connect} named. `undefined` with no session up, for a
   * session whose exit is fixed at connect, or from an older addon.
   */
  async exitInUse(): Promise<ProxyTunnelExit | undefined> {
    try {
      const exit = await this.native.exitInUse?.();
      return exit ? { country: exit.country, city: exit.city } : undefined;
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * Whether the engine's last credential refresh found the account's device
   * cap reached: this install is issued no session token until another
   * device of the account is revoked. Not sticky.
   */
  deviceLimitReached(): boolean {
    return this.native.deviceLimitReached?.() ?? false;
  }

  /**
   * Erases this install's kept device identity, once it was revoked or logged
   * out: the next tunnel built over the same path draws a new one.
   */
  forgetDevice(): void {
    try {
      this.native.forgetDevice?.();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /** Brings up the tunnel and the local proxy listener(s); resolves with their endpoints and credentials. */
  async connect(options?: ProxyConnectOptions): Promise<ProxyEndpoints> {
    let reported: NativeProxyEndpoints;
    try {
      reported = await this.native.connect(options ?? null);
    } catch (cause) {
      throw mapNativeError(cause);
    }
    const { exit: reportedExit, ...endpoints } = reported;
    const exit = tunnelExit(reportedExit);
    return exit ? { ...endpoints, exit } : endpoints;
  }

  /** Tears the tunnel down (fail-closed). Idempotent. */
  async shutdown(): Promise<void> {
    try {
      await this.native.shutdown();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * A live counters snapshot, or `null` on the self-healing datapath (not
   * instrumented upstream) and while not connected.
   */
  async metrics(): Promise<ProxyMetrics | null> {
    try {
      return await this.native.metrics();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * The definitive cause the self-healing supervisor stopped on, or `null`
   * while still healing, on transient-retry exhaustion, or on the one-shot
   * datapath. Read it when {@link ProxyTunnelOptions.onState} reports
   * `'failed'`: a present cause means retrying is futile (expired subscription,
   * device limit, opaque policy refusal, a network that routes no entry relay),
   * so a consumer must STOP its reconnect loop and tell the user instead of
   * looping `'reconnecting'` forever.
   */
  async fatalCause(): Promise<ProxyFatalCause | null> {
    try {
      return await this.native.fatalCause();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * Proves live egress THROUGH the tunnel: the engine's SOCKS5 egress-proof (the
   * listener proves it holds the session's credentials, then a bounded
   * authenticated CONNECT to `1.1.1.1:443` goes through it). Resolves when egress
   * is proven; rejects with a {@link WarrenProxyError} when it is not (or before
   * {@link ProxyTunnel.connect}), so a consumer can fail closed instead of
   * trusting a tunnel that silently drops traffic.
   */
  async verifyEgress(): Promise<void> {
    try {
      await this.native.verifyEgress();
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }

  /**
   * Forwards a tunnel-side port: asks the exit to map `internalPort` via
   * NAT-PMP and relays inbound connections to `localTarget` (`ip:port`).
   * Needs an exit that runs a NAT-PMP gateway.
   */
  async forwardPort(
    proto: ProxyPortProto,
    internalPort: number,
    localTarget: string,
  ): Promise<ProxyForwardedPort> {
    try {
      return new ProxyForwardedPort(
        await this.native.forwardPort(proto, internalPort, localTarget),
      );
    } catch (cause) {
      throw mapNativeError(cause);
    }
  }
}
