import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { type JsonSignatureEntry, signatureSetToJson } from '../crypto/sigset.js';
import type { AccountKeys } from '../identity/account-keys.js';
import { HEADER_NONCE, HEADER_TIMESTAMP } from '../identity/signing.js';

/**
 * Authentication `/v2` (warren-contract `auth_v2`, frozen by
 * `vectors/auth_v2.json`): one login signed by the account's composite key,
 * answered with a short-lived session bound to an audience, then one
 * HMAC-SHA256 tag per request. The composite signature (3373 bytes) is paid
 * once per session, never per request.
 */

/** The session id header, 32 hex characters. */
export const HEADER_SESSION = 'X-Warren-Session';
/** The request tag header, 64 hex characters. */
export const HEADER_TAG = 'X-Warren-Tag';
/** The audience of the account API (warren-api). */
export const AUDIENCE_API = 'warren-api';
/** The audience of the forum identity broker (warren-connect). */
export const AUDIENCE_FORUM = 'warren-connect';
/** How long a session lives. */
export const SESSION_TTL_SECS = 3600;
/** How long before its expiry a client replaces a session, so no request is refused in flight. */
export const SESSION_RENEW_MARGIN_SECS = 120;
/** Longest field of a login. */
export const MAX_LOGIN_FIELD_LEN = 128;

const LOGIN_DOMAIN = 'warren/auth/login/v2';
const REQUEST_DOMAIN = 'warren/auth/request/v2';
const NO_DEVICE = '-';
const NONCE_LEN = 16;
const SESSION_ID_LEN = 16;
const SESSION_KEY_LEN = 32;

/** Why a login field or a session grant is refused, with the contract's stable code. */
export class WarrenAuthV2Error extends Error {
  readonly code: 'malformed' | 'wrong_audience';
  constructor(code: 'malformed' | 'wrong_audience', message: string) {
    super(message);
    this.name = 'WarrenAuthV2Error';
    this.code = code;
  }
}

/** The inputs of one login. */
export interface LoginFields {
  /** The holder kind, `account` for a wallet. */
  kind: string;
  /** The holder's address. */
  subject: string;
  /** The base64url device id the session is bound to; absent for a holder with none. */
  deviceId?: string;
  /** The service the session is for. */
  audience: string;
  /** Unix seconds the login is signed at. */
  timestamp: number;
  /** 16 random bytes as 32 lowercase hex characters, single use. */
  nonceHex: string;
  /** The client and its version, `<name>/<semver>`. */
  client: string;
}

/** `POST /v2/auth/login` body, its keys in the contract's order. */
export interface LoginRequest {
  kind: string;
  subject: string;
  device_id?: string;
  audience: string;
  timestamp: number;
  nonce_hex: string;
  client: string;
  signatures: JsonSignatureEntry[];
}

/** `POST /v2/auth/login` answer. */
export interface SessionGrant {
  session_id_hex: string;
  /** Sent once, here. Secret. */
  session_key_hex: string;
  audience: string;
  expires_at_unix_secs: number;
}

/** The four headers of one request under a session. */
export interface SessionHeaders {
  readonly sessionIdHex: string;
  readonly tagHex: string;
  readonly timestamp: number;
  readonly nonceHex: string;
}

function fieldOk(field: string): boolean {
  if (field.length === 0 || field.length > MAX_LOGIN_FIELD_LEN) return false;
  for (let i = 0; i < field.length; i++) {
    const c = field.charCodeAt(i);
    if (c < 0x21 || c > 0x7e) return false;
  }
  return true;
}

function hexOk(field: string, bytes: number): boolean {
  return field.length === bytes * 2 && /^[0-9a-f]*$/.test(field);
}

/**
 * The text a login's signature set covers:
 * `warren/auth/login/v2\n<kind>\n<subject>\n<device>\n<audience>\n<timestamp>\n<nonce_hex>\n<client>`.
 *
 * @throws WarrenAuthV2Error `malformed` for a field that is empty, longer than
 * {@link MAX_LOGIN_FIELD_LEN} or not printable ASCII without space, or a
 * nonce that is not 32 lowercase hex characters.
 */
export function loginMessage(fields: LoginFields): string {
  const { kind, subject, deviceId, audience, timestamp, nonceHex, client } = fields;
  if (
    !(fieldOk(kind) && fieldOk(subject) && fieldOk(audience) && fieldOk(client)) ||
    !hexOk(nonceHex, NONCE_LEN) ||
    !Number.isSafeInteger(timestamp) ||
    timestamp < 0
  ) {
    throw new WarrenAuthV2Error('malformed', 'a login field is malformed');
  }
  return [
    LOGIN_DOMAIN,
    kind,
    subject,
    deviceId ?? NO_DEVICE,
    audience,
    String(timestamp),
    nonceHex,
    client,
  ].join('\n');
}

/**
 * Signs a login with the account's composite key, hedged with `hedge` (fresh
 * CSPRNG bytes when absent; a fixed one only replays the vectors).
 */
export function signLogin(
  keys: AccountKeys,
  fields: LoginFields,
  hedge?: Uint8Array,
): LoginRequest {
  const message = utf8ToBytes(loginMessage(fields));
  return {
    kind: fields.kind,
    subject: fields.subject,
    ...(fields.deviceId !== undefined ? { device_id: fields.deviceId } : {}),
    audience: fields.audience,
    timestamp: fields.timestamp,
    nonce_hex: fields.nonceHex,
    client: fields.client,
    signatures: signatureSetToJson({ entries: [keys.signObject(message, hedge)] }),
  };
}

/**
 * Reads a `POST /v2/auth/login` answer.
 *
 * @throws WarrenAuthV2Error `malformed` for a body that is not a grant.
 */
export function parseSessionGrant(body: string): SessionGrant {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch {
    throw new WarrenAuthV2Error('malformed', 'the session grant is not JSON');
  }
  const g = parsed as Partial<Record<keyof SessionGrant, unknown>> | null;
  if (
    typeof g !== 'object' ||
    g === null ||
    typeof g.session_id_hex !== 'string' ||
    typeof g.session_key_hex !== 'string' ||
    typeof g.audience !== 'string' ||
    typeof g.expires_at_unix_secs !== 'number' ||
    !Number.isSafeInteger(g.expires_at_unix_secs)
  ) {
    throw new WarrenAuthV2Error('malformed', 'the session grant is malformed');
  }
  return {
    session_id_hex: g.session_id_hex,
    session_key_hex: g.session_key_hex,
    audience: g.audience,
    expires_at_unix_secs: g.expires_at_unix_secs,
  };
}

/**
 * The text a request tag covers:
 * `warren/auth/request/v2\n<audience>\n<method>\n<path>\n<timestamp>\n<nonce_hex>\n<sha256(body) hex>`.
 */
export function requestMessage(
  audience: string,
  method: string,
  path: string,
  timestamp: number,
  nonceHex: string,
  body: string,
): string {
  const bodyHashHex = bytesToHex(sha256(utf8ToBytes(body)));
  return [REQUEST_DOMAIN, audience, method, path, String(timestamp), nonceHex, bodyHashHex].join(
    '\n',
  );
}

/** A session as a client holds it. Its key never leaves it. */
export class SessionCredential {
  // Runtime-private (#), so no serialization or inspection shows them.
  readonly #id: string;
  readonly #key: Uint8Array;
  /** The audience the session is valid at. */
  readonly audience: string;
  /** Unix seconds (server clock) after which the session is refused. */
  readonly expiresAtUnixSecs: number;

  private constructor(id: string, key: Uint8Array, audience: string, expiresAtUnixSecs: number) {
    this.#id = id;
    this.#key = key;
    this.audience = audience;
    this.expiresAtUnixSecs = expiresAtUnixSecs;
  }

  /**
   * The credential a grant carries, for `audience`.
   *
   * @throws WarrenAuthV2Error `wrong_audience` for a grant of another
   * audience, `malformed` for an id or key that is not lowercase hex of its
   * length.
   */
  static fromGrant(grant: SessionGrant, audience: string): SessionCredential {
    if (grant.audience !== audience) {
      throw new WarrenAuthV2Error('wrong_audience', 'the session was granted for another audience');
    }
    if (
      !hexOk(grant.session_id_hex, SESSION_ID_LEN) ||
      !hexOk(grant.session_key_hex, SESSION_KEY_LEN)
    ) {
      throw new WarrenAuthV2Error('malformed', 'the session grant is malformed');
    }
    return new SessionCredential(
      grant.session_id_hex,
      hexToBytes(grant.session_key_hex),
      grant.audience,
      grant.expires_at_unix_secs,
    );
  }

  /** Whether to log in again before a request at `nowUnixSecs` (server clock). */
  needsRenewal(nowUnixSecs: number): boolean {
    return nowUnixSecs + SESSION_RENEW_MARGIN_SECS >= this.expiresAtUnixSecs;
  }

  /** The headers of one request: the session id and the tag over {@link requestMessage}. */
  signRequest(
    method: string,
    path: string,
    body: string,
    timestamp: number,
    nonceHex: string,
  ): SessionHeaders {
    const message = requestMessage(this.audience, method, path, timestamp, nonceHex, body);
    return {
      sessionIdHex: this.#id,
      tagHex: bytesToHex(hmac(sha256, this.#key, utf8ToBytes(message))),
      timestamp,
      nonceHex,
    };
  }

  /** Zeroizes the session key. */
  dispose(): void {
    this.#key.fill(0);
  }
}

/** The four session headers as `[name, value]` pairs, in a stable order. */
export function sessionHeaders(headers: SessionHeaders): Array<[string, string]> {
  return [
    [HEADER_SESSION, headers.sessionIdHex],
    [HEADER_TAG, headers.tagHex],
    [HEADER_TIMESTAMP, String(headers.timestamp)],
    [HEADER_NONCE, headers.nonceHex],
  ];
}

/**
 * The header naming the client and its version on a signed `/v1` request.
 * The API counts `/v1` authentications per client version, an aggregate that
 * carries nothing of the holder, to know when `/v1` may be refused.
 */
export const HEADER_CLIENT = 'X-Warren-Client';

/** This SDK's version, the `version` of `@warrenbrowse/sdk-core`. */
export const SDK_VERSION = '0.0.0';

/** The client label a login and {@link HEADER_CLIENT} carry unless the embedding app names itself. */
export const SDK_CLIENT_LABEL = `warren-sdk-ts/${SDK_VERSION}`;

/**
 * Whether the API counts `label` under its own name rather than as `other`
 * (warren-contract `client_label`): a name of 1 to 32 lowercase letters,
 * digits and dashes, then `/` and a `major.minor.patch` version of numbers of
 * at most 6 digits, a pre-release or build suffix allowed.
 */
export function isCountableClientLabel(label: string): boolean {
  const slash = label.indexOf('/');
  if (slash < 0) return false;
  const name = label.slice(0, slash);
  const core = label.slice(slash + 1).split(/[-+]/)[0] ?? '';
  return /^[a-z0-9-]{1,32}$/.test(name) && /^\d{1,6}\.\d{1,6}\.\d{1,6}$/.test(core);
}

/** The `401` refusals of authentication a client acts on. */
export type AuthRefusal =
  | 'update_required'
  | 'session_expired'
  | 'not_registered'
  | 'account_closed'
  | 'clock_skew';

const AUTH_REFUSALS: ReadonlySet<string> = new Set<AuthRefusal>([
  'update_required',
  'session_expired',
  'not_registered',
  'account_closed',
  'clock_skew',
]);

/** The authentication refusal a `401` body names, `undefined` for any other answer. */
export function parseAuthRefusal(res: { status: number; body: string }): AuthRefusal | undefined {
  if (res.status !== 401) return undefined;
  try {
    const error = (JSON.parse(res.body) as { error?: unknown } | null)?.error;
    return typeof error === 'string' && AUTH_REFUSALS.has(error)
      ? (error as AuthRefusal)
      : undefined;
  } catch {
    return undefined;
  }
}
