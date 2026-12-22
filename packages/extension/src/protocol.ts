/**
 * Extension <-> native-host protocol (version 3).
 *
 * Chrome's native messaging carries whole JSON values, so these shapes are the
 * entire wire contract. The mnemonic crosses it only inside a connect or
 * account request, and the host does not keep it.
 *
 * Version 2 made the host listeners demand credentials: the connect answer
 * carries them. Version 3 has the extension name its release channel in
 * `hello`, and the host reaches that channel's API whatever channel its own
 * build defaults to. An older peer on either side is refused at `hello`: a
 * version 2 host would ignore the channel and answer a beta extension from the
 * prod API.
 *
 * The hello answer may also carry `datapath`, the state of the host's native
 * addon, which is built apart from the host's scripts and can lag them. A peer
 * that omits it is read as not saying, so the field needs no version bump.
 *
 * The connect answer, and the status answer while a tunnel is up, may carry
 * `exit`: the country and city of the exit the tunnel lands on (with an entry
 * selector, still the exit, never the entry). Additive in the same way: an
 * older extension ignores it, and a newer one reads its absence, or a value
 * of the wrong shape, as an unknown exit.
 *
 * The status answer may also carry `via: 'system'`: the host stands aside
 * behind the Warren desktop app's system tunnel, which already carries the
 * browser, and `exit` then names that tunnel's exit (or is absent when
 * unknown), never the one the host had dialled. Additive in the same way.
 *
 * The status answer may also carry `pin` while the host's own tunnel is held
 * through the signed exit list: where it stands against the location the
 * connect chose ({@link ExtensionPinState}). `exit` is then where its live
 * session leaves, which `outside` makes another location than the one chosen,
 * and is absent with no session. Additive in the same way: an older extension
 * ignores it, and a newer one reads its absence, or an unknown value, as a
 * host that does not say.
 *
 * The connect request may carry `device`: the browser install's identity in
 * the account's device registry (warren-core doc 115), which the extension
 * owns and keeps. The host registers its tunnel as that device, so one browser
 * install is one line in the account's list whichever tier carries it. Also
 * additive: an older host ignores it and registers nothing, and a newer host
 * registers nothing for an extension that sends none. A malformed one is
 * refused with `protocol`. A connect the registry refuses fails with the code
 * `device_revoked` (the extension forgets its identity and signs out) or
 * `device_limit` (the account's device list is full).
 *
 * A connect answers once its tunnel's first session is up, so a request sent
 * next is carried, and the status read next names where it leaves. A connect
 * that gets no first session answers with its error within 30 s
 * (`FIRST_SESSION_WITHIN` in warren-sdk-rs): `not_authorized`,
 * `device_limit`, `banned`, `policy_refused`, `no_reachable_entry` or
 * `clock_skew` for an exit's refusal no redial heals,
 * `exit_unreachable` when no exit answered within the bound, and
 * `location_unavailable` when the chosen location is withdrawn and nothing
 * else took the session. `update_required` (an exit's floor, or an account
 * that signs in under authentication `/v2` only, asks for a newer host) is
 * one more such refusal, which the extension renders with the wording key
 * `account_update_required`, and `account_closed` (the account moved to another
 * recovery phrase, decision D17) one more, rendered with the wording key
 * `account_closed`. A disconnect, or the port closing, while a connect
 * waits ends it at once, the connect answering `tunnel`. Every one is an error
 * answer of the usual shape, so the version stays 3; host 0.1.9 and older
 * answered on the bound listeners, before any session.
 */
import type { ProductChannel } from '@warrenbrowse/sdk-core';

/** Protocol version spoken by this package. */
export const EXTENSION_PROTOCOL_VERSION = 3;

/** Default native messaging host name the browser resolves to the local binary. */
export const DEFAULT_HOST_NAME = 'com.warrenbrowse.host';

/**
 * The browser install's device, handed to the host on connect. `id` is a
 * device id (16 bytes, base64url without padding), `name` the generated or
 * renamed name, `appVersion` the extension's version. Never logged.
 */
export interface ExtensionDevice {
  id: string;
  name: string;
  appVersion: string;
}

/** Tunnel lifecycle states relayed from the host (superset of the engine's). */
export type ExtensionVpnState =
  | 'connecting'
  | 'connected'
  | 'reconnecting'
  | 'draining'
  | 'failed'
  | 'disconnected';

/**
 * Whether the host's native datapath addon can carry a tunnel: `missing` when
 * it is not built, `outdated` when it was built from another SDK version.
 */
export type HostDatapath = 'ready' | 'missing' | 'outdated';

/** What a host says of itself at hello. A field it does not know is absent. */
export interface HostReport {
  datapath?: HostDatapath;
  /** The helper's own release (`0.1.18`). `warren-host` names it since 0.1.18;
   * the Node host, which is no release of the helper, never does. */
  version?: string;
}

/** Exit selection carried by a connect request. */
export interface ExtensionExitQuery {
  exitPubkeyHex?: string;
  country?: string;
  city?: string;
}

/**
 * Multihop entry-hop selection: which country/city the circuit enters the
 * fleet through. The entry is always a node distinct from the exit; a query
 * only matching the exit's own node fails the connect (unlinkability rule).
 */
export interface ExtensionEntryQuery {
  country?: string;
  city?: string;
}

/** One selectable exit location from the verified relay list. */
export interface ExtensionExitLocation {
  /** ISO 3166-1 alpha-2 country code. */
  country: string;
  city: string;
  active: boolean;
}

/** Whose tunnel carries the browser while the host reports `connected`: the
 * Warren desktop app's system tunnel, which the host stands aside behind. */
export type ExtensionTunnelVia = 'system';

/** The exit a live tunnel lands on, as the verified relay list names it. */
export interface ExtensionTunnelExit {
  /** ISO 3166-1 alpha-2 country code, upper-case. */
  country: string;
  city: string;
}

/**
 * Where the host's own tunnel stands against the location its connect chose:
 * `on_pin` (a session through it is up), `connecting` (no session yet, dialling
 * within it), `unavailable` (the signed exit list withdraws it, no session) or
 * `outside` (withdrawn, and a session through another location is up until it
 * is back, which the host returns to on its own).
 */
export type ExtensionPinState = 'on_pin' | 'connecting' | 'unavailable' | 'outside';

/** Reads a `pin` field from the host, or `undefined` when absent or unknown. */
export function parsePinState(value: unknown): ExtensionPinState | undefined {
  return value === 'on_pin' ||
    value === 'connecting' ||
    value === 'unavailable' ||
    value === 'outside'
    ? value
    : undefined;
}

/**
 * Reads an `exit` field from the host, or `undefined` when it is absent or not
 * a two-letter country with a city. The country comes back upper-case.
 */
export function parseTunnelExit(value: unknown): ExtensionTunnelExit | undefined {
  if (typeof value !== 'object' || value === null) return undefined;
  const { country, city } = value as Record<string, unknown>;
  if (typeof country !== 'string' || !/^[A-Za-z]{2}$/.test(country)) return undefined;
  if (typeof city !== 'string') return undefined;
  return { country: country.toUpperCase(), city };
}

/** Requests the extension sends to the host. */
export type HostRequest =
  | {
      id: number;
      type: 'hello';
      protocol: number;
      /** The extension's release channel: the host reaches this channel's API. */
      channel?: ProductChannel;
    }
  | { id: number; type: 'status' }
  | {
      id: number;
      type: 'connect';
      /**
       * The account mnemonic, held encrypted in the extension and handed to the
       * local host only for this connect. The host uses it for the datapath and
       * does not persist it. Never logged on either side.
       */
      mnemonic: string;
      selector?: ExtensionExitQuery;
      /** Multihop entry-hop selection; omit for the default circuit. */
      entrySelector?: ExtensionEntryQuery;
      httpProxy?: boolean;
      /** Enables the DAITA uplink traffic-analysis defense on the tunnel. */
      daita?: boolean;
      /** The device the tunnel registers as; omit to register none. */
      device?: ExtensionDevice;
      /**
       * `prefer`: the host may hold the chosen location (or the exit it lands
       * on) as a preference that yields to the signed list's withdrawal and
       * comes back, and the extension reads the status answer's `pin` and
       * `exit` to show where traffic leaves. Absent, or `strict`, the host
       * keeps the strict pin an extension that predates `pin` relies on.
       */
      pinPolicy?: 'prefer' | 'strict';
    }
  | { id: number; type: 'disconnect' }
  | { id: number; type: 'exits' }
  | {
      id: number;
      type: 'account';
      /** Same per-request handling as connect: used to sign, never persisted. */
      mnemonic: string;
    };

/** Local proxy listener addresses reported by the host once connected. */
export interface ExtensionEndpoints {
  socks5: string;
  http?: string;
}

/**
 * The credentials both listeners demand (RFC 1929 on SOCKS5,
 * `Proxy-Authorization: Basic` on HTTP), fresh for each tunnel. A per-session
 * secret: it crosses this channel once, in the connect answer, and lives in
 * the extension's memory only as long as the host that minted it.
 */
export interface ExtensionProxyAuth {
  username: string;
  password: string;
}

/** Responses the host sends back, correlated by `id`. */
export type HostResponse =
  // The host is identity-less: it reports its protocol and itself. The
  // account address is derived in the extension from its own vault.
  | ({
      id: number;
      ok: true;
      type: 'hello';
      protocol: number;
    } & HostReport)
  | {
      id: number;
      ok: true;
      type: 'status';
      state: ExtensionVpnState;
      endpoints?: ExtensionEndpoints;
      /** Set while the host stands aside behind the system tunnel. */
      via?: ExtensionTunnelVia;
      /** The live tunnel's exit (the system tunnel's with `via`); absent with no
       * tunnel or an unknown exit. */
      exit?: ExtensionTunnelExit;
      /** Where the host's own tunnel stands against its chosen location;
       * absent with `via`, and from a tunnel whose exit is fixed at connect. */
      pin?: ExtensionPinState;
    }
  | {
      id: number;
      ok: true;
      type: 'connect';
      endpoints: ExtensionEndpoints;
      auth: ExtensionProxyAuth;
      /** The exit the tunnel lands on; absent from a host that does not know it. */
      exit?: ExtensionTunnelExit;
    }
  | { id: number; ok: true; type: 'disconnect' }
  | { id: number; ok: true; type: 'exits'; locations: ExtensionExitLocation[] }
  | {
      id: number;
      ok: true;
      type: 'account';
      /** Subscription expiry, unix epoch seconds. */
      expiresAt: number;
    }
  | { id: number; ok: false; code: string; message: string };

/** Unsolicited events pushed by the host. */
export interface HostStateEvent {
  type: 'state';
  state: ExtensionVpnState;
}

/** Any message the host emits. */
export type HostMessage = HostResponse | HostStateEvent;

/** Narrows an unknown decoded value to a {@link HostMessage}, or null. */
export function parseHostMessage(value: unknown): HostMessage | null {
  if (typeof value !== 'object' || value === null) return null;
  const m = value as Record<string, unknown>;
  if (m.type === 'state' && typeof m.state === 'string') {
    return { type: 'state', state: m.state as ExtensionVpnState };
  }
  if (typeof m.id === 'number' && typeof m.ok === 'boolean') {
    return m as unknown as HostResponse;
  }
  return null;
}
