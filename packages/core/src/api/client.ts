import { randomNonceHex } from '../crypto/random.js';
import { readDeviceList, readDeviceView } from '../device/index.js';
import type {
  TokenIssueRequest,
  TokenIssueResponse,
  TokenIssuerDirectory,
  TokenTransport,
} from '../edge/token-acquire.js';
import { ACCOUNT_KIND, AccountKeys } from '../identity/account-keys.js';
import { signWithKeyPair, signatureHeaders } from '../identity/signing.js';
import {
  AccountSession,
  REGISTRATION_RETRY_FIRST_SECS,
  REGISTRATION_RETRY_MAX_SECS,
} from './account-session.js';
import {
  AUDIENCE_API,
  HEADER_CLIENT,
  SDK_CLIENT_LABEL,
  SessionCredential,
  isCountableClientLabel,
  parseAuthRefusal,
  parseSessionGrant,
  sessionHeaders,
  signLogin,
} from './auth-v2.js';
import { SIGNATURE_WINDOW_SECS, ServerClock, clockOffsetSecs } from './clock.js';
import type * as dto from './dto.js';
import { WarrenApiError } from './errors.js';
import {
  type HttpResponse,
  type HttpTransport,
  WarrenTransportError,
  fetchTransport,
} from './transport.js';

/**
 * The product `User-Agent` every Warren client sends on API calls: one shared
 * versionless token (the production app's proven value, mirrored from
 * `warren_contract::product::USER_AGENT`) so the API cannot distinguish client
 * kinds or builds. Browser `fetch` silently drops the header (forbidden header
 * name); setting it is still correct there and takes effect on Node.
 */
export const USER_AGENT = 'warren-app';

/** Options for {@link WarrenApiClient}. */
export interface WarrenApiClientOptions {
  /** API base URL, e.g. `https://api.warrenbrowse.com`. A trailing slash is trimmed. */
  baseUrl: string;
  /** Identity seed (32 bytes) used to sign requests. Required for signed calls. */
  seed?: Uint8Array;
  /** Transport backend. Defaults to the global `fetch`. */
  transport?: HttpTransport;
  /** Anti-censorship fallback hostnames, tried in order after the primary host. */
  alternativeHosts?: string[];
  /** Clock for the signing timestamp, unix epoch seconds. Defaults to wall clock. */
  now?: () => number;
  /** Nonce source, 32 lowercase hex chars. Defaults to a CSPRNG. */
  nonce?: () => string;
  /**
   * The server clock signed requests are stamped with, learned from every
   * answer's `Date`. Pass one instance to every client of a wallet so what one
   * reads corrects them all. Defaults to a clock of this client's own.
   */
  serverClock?: ServerClock;
  /**
   * Authenticate signed calls under authentication `/v2`, as warren-sdk-rs
   * `with_auth_v2` does: the first signed call logs in (`POST
   * /v2/auth/login`) with the account's composite key, registering the
   * account's key set first when the API says it holds none (`POST
   * /v2/keys/register`), then every signed call carries the session's tag
   * instead of the `/v1` signature. The session is renewed
   * `SESSION_RENEW_MARGIN_SECS` before it ends, and once more on a
   * `session_expired` refusal. An API without `/v2` (a `404`), or one that
   * refuses the registration, leaves the client on `/v1` while its
   * {@link accountSession} lives, and a later start asks again. Off by default.
   */
  authV2?: boolean;
  /**
   * `<name>/<semver>` naming the embedding app in a login and in the
   * `X-Warren-Client` header of a `/v1` call. A label the API would count as
   * `other` is ignored for `warren-sdk-ts/<version>`.
   */
  clientLabel?: string;
  /** This install's device id: the `/v2` session is bound to it, so revoking the device ends it. */
  loginDevice?: dto.DeviceId;
  /**
   * The wallet's `/v2` session, shared by every client of the wallet like
   * {@link serverClock}. Defaults to one of this client's own, forgotten by
   * {@link WarrenApiClient.dispose}. Share it only between clients of one API
   * (`baseUrl`) and one `loginDevice`: it is bound to the wallet alone, and a
   * session sent to another API is a credential that API could replay once.
   */
  accountSession?: AccountSession;
}

const LOGIN_PATH = '/v2/auth/login';
const REGISTER_PATH = '/v2/keys/register';

/** A label the API counts by name and a login field takes (printable ASCII, no space). */
function usableClientLabel(label: string | undefined): string {
  return label !== undefined && isCountableClientLabel(label) && /^[\x21-\x7e]{1,128}$/.test(label)
    ? label
    : SDK_CLIENT_LABEL;
}

/** Replaces the hostname of a base URL, preserving scheme, explicit port and path. */
function replaceHost(baseUrl: string, hostname: string): string {
  const u = new URL(baseUrl);
  u.hostname = hostname;
  // origin alone would drop a path-bearing base URL (https://x/gateway), and
  // every fallback attempt would then hit the wrong path.
  return u.origin + (u.pathname === '/' ? '' : u.pathname);
}

/**
 * Whether a `401` refuses the request's timestamp rather than its key: the body
 * is the contract's `{"error":"clock_skew"}`, or the answer's own `Date` puts
 * the stamp sent outside the window. The second reading covers a server that
 * answers a bare `401`, as warren-api did before it named the cause; the server
 * checks the window before the signature, so such a stamp was refused for
 * nothing else.
 */
function refusesTheClock(res: HttpResponse, stamp: number): boolean {
  try {
    const parsed: unknown = JSON.parse(res.body);
    if (
      typeof parsed === 'object' &&
      parsed !== null &&
      (parsed as { error?: unknown }).error === 'clock_skew'
    ) {
      return true;
    }
  } catch {
    // Not JSON: fall through to the Date reading.
  }
  const offset = stampOffset(res, stamp);
  return offset !== undefined && Math.abs(offset) > SIGNATURE_WINDOW_SECS;
}

/** Whether the server whose clock `res`'s `Date` shows would take `stamp`;
 * false without a `Date`, since nothing then says a new stamp would fare better. */
function stampFitsTheWindow(res: HttpResponse, stamp: number): boolean {
  const offset = stampOffset(res, stamp);
  return offset !== undefined && Math.abs(offset) <= SIGNATURE_WINDOW_SECS;
}

function stampOffset(res: HttpResponse, stamp: number): number | undefined {
  return res.date === undefined ? undefined : clockOffsetSecs(res.date, stamp);
}

/**
 * Types the `401 {"error":"update_required"}` a signed call is refused with
 * once the account authenticates only under `/v2`: the user has to update the
 * app. Any other answer passes through.
 */
function refuseUpdate(res: HttpResponse): HttpResponse {
  if (parseAuthRefusal(res) !== 'update_required') return res;
  throw new WarrenApiError(
    'update_required',
    'this account now signs in with its post-quantum key: update the app',
    { status: 401 },
  );
}

function accountClosed(): WarrenApiError {
  return new WarrenApiError('account_closed', 'this account moved to another recovery phrase', {
    status: 401,
  });
}

function isAccountClosed(error: unknown): boolean {
  return error instanceof WarrenApiError && error.code === 'account_closed';
}

/** What a key set registration came to. */
type Registration = 'held' | 'refused' | 'unavailable';

const DEVICES_PATH = '/v1/devices';

function devicePath(id: dto.DeviceId): string {
  return `${DEVICES_PATH}/${encodeURIComponent(id)}`;
}

/**
 * Types the device registry's refusals (warren-core doc 115): the 403 a
 * registration, an issuance or a device route answers a revoked or an
 * unregistered device. Any other answer, a 403 with another body included,
 * passes through.
 */
function deviceRefusal(res: HttpResponse): HttpResponse {
  if (res.status !== 403) return res;
  let error: unknown;
  try {
    error = (JSON.parse(res.body) as { error?: unknown } | null)?.error;
  } catch {
    return res;
  }
  if (error === 'device_revoked') {
    throw new WarrenApiError(
      'device_revoked',
      'this device was disconnected from another device of the account',
      { status: 403 },
    );
  }
  if (error === 'device_unregistered') {
    throw new WarrenApiError(
      'device_unregistered',
      'this device is not registered with the account',
      {
        status: 403,
      },
    );
  }
  return res;
}

/**
 * Signed HTTP client for the Warren `/v1/*` account API.
 *
 * Transport-agnostic and isomorphic. Signed calls attach the four `X-Warren-*`
 * headers derived from the identity seed; unsigned calls do not. Requests are
 * tried against the primary host, then any alternative hosts, then the primary
 * host with SNI disabled, advancing only on connect-level failures.
 */
export class WarrenApiClient {
  private readonly baseUrl: string;
  private readonly transport: HttpTransport;
  private readonly alternativeHosts: readonly string[];
  private keys: AccountKeys | undefined;
  private readonly now: () => number;
  private readonly nonce: () => string;
  private readonly authV2: boolean;
  private readonly clientLabel: string;
  private readonly loginDevice: dto.DeviceId | undefined;
  private readonly accountSession: AccountSession;
  private readonly ownsAccountSession: boolean;
  /** The server clock signed requests are stamped with. */
  readonly serverClock: ServerClock;

  constructor(options: WarrenApiClientOptions) {
    this.baseUrl = options.baseUrl.replace(/\/+$/, '');
    this.transport = options.transport ?? fetchTransport();
    this.alternativeHosts = options.alternativeHosts ?? [];
    this.keys = options.seed ? AccountKeys.fromWalletSeed(options.seed) : undefined;
    this.now = options.now ?? (() => Math.floor(Date.now() / 1000));
    this.nonce = options.nonce ?? randomNonceHex;
    this.serverClock = options.serverClock ?? new ServerClock();
    this.authV2 = options.authV2 ?? false;
    this.clientLabel = usableClientLabel(options.clientLabel);
    this.loginDevice = options.loginDevice;
    this.ownsAccountSession = options.accountSession === undefined;
    this.accountSession = options.accountSession ?? new AccountSession();
  }

  /**
   * Zeroizes the client's signing keys, and forgets its `/v2` session unless
   * it was handed a shared one. Signed calls afterwards throw `no_identity`;
   * unsigned calls keep working.
   */
  dispose(): void {
    if (this.keys) {
      this.keys.dispose();
      this.keys = undefined;
    }
    if (this.ownsAccountSession) this.accountSession.clear();
  }

  /** `GET /v1/exits` (unsigned). Returns the raw server-signed relay list JSON. */
  async exits(): Promise<string> {
    return this.expectOk(await this.request('GET', '/v1/exits', { signed: false })).body;
  }

  /** `POST /v1/register` (unsigned). Redeems a voucher to create or extend an account. */
  async register(req: dto.RegisterAccountRequest): Promise<dto.RegisterAccountResponse> {
    const res = await this.request('POST', '/v1/register', {
      body: JSON.stringify(req),
      signed: false,
    });
    return this.json<dto.RegisterAccountResponse>(this.expectOk(res));
  }

  /** `GET /v1/subscription` (signed). Returns the account expiry. */
  async subscription(): Promise<dto.SubscriptionResponse> {
    return this.json<dto.SubscriptionResponse>(
      this.expectOk(await this.request('GET', '/v1/subscription', { signed: true })),
    );
  }

  /** `GET /v1/check` (signed). Backend-authoritative egress check. */
  async check(): Promise<dto.CheckResponse> {
    return this.json<dto.CheckResponse>(
      this.expectOk(await this.request('GET', '/v1/check', { signed: true })),
    );
  }

  /** `DELETE /v1/account` (signed). Irreversibly deletes the account. */
  async deleteAccount(): Promise<void> {
    this.expectOk(await this.request('DELETE', '/v1/account', { signed: true }));
  }

  /** `POST /v1/incidents/exit-down` (signed). Failover telemetry. */
  async reportExitDown(req: dto.IncidentExitDownRequest): Promise<void> {
    this.expectOk(
      await this.request('POST', '/v1/incidents/exit-down', {
        body: JSON.stringify(req),
        signed: true,
      }),
    );
  }

  /**
   * `POST /v1/checkout/{wpid}/voucher` (unsigned). Polls a checkout purchase, presenting
   * `pullSecret`, the 64-hex secret the purchase was bound to at creation (the caller mints it
   * with the wpid and gives the checkout only its SHA-256). The secret travels in the body,
   * never the URL. `null` until ready, and also for a wrong secret: the server does not tell
   * them apart.
   */
  async pullPendingVoucher(wpid: string, pullSecret: string): Promise<string | null> {
    const res = await this.request('POST', `/v1/checkout/${encodeURIComponent(wpid)}/voucher`, {
      body: JSON.stringify({ pull_secret: pullSecret }),
      signed: false,
    });
    if (res.status === 404) return null;
    return this.json<{ voucher_secret: string }>(this.expectOk(res)).voucher_secret;
  }

  /** `POST /v1/session/open` (signed). Device-lease admission. */
  async sessionOpen(req: dto.SessionOpenRequest): Promise<dto.SessionOpenResponse> {
    const res = await this.request('POST', '/v1/session/open', {
      body: JSON.stringify(req),
      signed: true,
    });
    return this.json<dto.SessionOpenResponse>(this.expectOk(res));
  }

  /** `POST /v1/session/close` (signed). Releases a device lease. */
  async sessionClose(req: dto.SessionCloseRequest): Promise<void> {
    this.expectOk(
      await this.request('POST', '/v1/session/close', { body: JSON.stringify(req), signed: true }),
    );
  }

  /** `POST /v1/payments/apple/init` (signed, empty body). */
  async initApplePayment(): Promise<dto.InitApplePaymentResponse> {
    return this.json<dto.InitApplePaymentResponse>(
      this.expectOk(await this.request('POST', '/v1/payments/apple/init', { signed: true })),
    );
  }

  /** `POST /v1/payments/apple/check` (signed). Credits a StoreKit transaction. */
  async checkApplePayment(req: dto.CheckApplePaymentRequest): Promise<dto.MobilePaymentResponse> {
    return this.json<dto.MobilePaymentResponse>(
      this.expectOk(
        await this.request('POST', '/v1/payments/apple/check', {
          body: JSON.stringify(req),
          signed: true,
        }),
      ),
    );
  }

  /** `POST /v1/incidents/pubkey-mismatch` (signed). Reports an exit key substitution. */
  async reportPubkeyMismatch(req: dto.IncidentPubkeyMismatchRequest): Promise<void> {
    const body = JSON.stringify({
      exit_id_hex: req.exitIdHex,
      old_pubkey_hex: req.oldPubkeyHex,
      new_pubkey_hex: req.newPubkeyHex,
      country_code: req.countryCode ?? '',
      city: req.city ?? '',
      ts_unix: req.tsUnix,
    });
    this.expectOk(
      await this.request('POST', '/v1/incidents/pubkey-mismatch', { body, signed: true }),
    );
  }

  /**
   * The signed multi-hop directory JSON (unsigned call), asked for on the
   * dual-stack `GET /v2/multihop/directory` and falling back to the frozen
   * `GET /v1/multihop/directory` on a `404`; `null` when neither route has one
   * published. Verify it with `verifyMultihopDirectory`, which reads both.
   *
   * Two routes because the `/v1` body can never gain a field (its envelope is
   * verified against a re-serialization of the parsed nodes, so a field an
   * older client does not know breaks the signature), and a client on an
   * IPv6-only network needs each relay's second address (`endpoint_v6`) to
   * dial anything. A backend that predates `/v2` answers `404` there. Any
   * other failure is not retried on `/v1`, as in the Rust client.
   */
  async multihopDirectory(): Promise<string | null> {
    return (
      (await this.multihopDirectoryAt('/v2/multihop/directory')) ??
      (await this.multihopDirectoryAt('/v1/multihop/directory'))
    );
  }

  private async multihopDirectoryAt(path: string): Promise<string | null> {
    const res = await this.request('GET', path, { signed: false });
    if (res.status === 404) return null;
    return this.expectOk(res).body;
  }

  /**
   * `GET <path>` (unsigned): the raw body of a signed document on a `200`,
   * `null` on a `404` (an API that serves no such document). Every other
   * status throws, another `2xx` included, as the contract's `read_v3`: a
   * caller never takes another answer for a document or for an absent
   * route, and on `/v3` only a `404` may lead to the legacy route.
   * @throws {WarrenApiError}
   */
  async document(path: string): Promise<string | null> {
    const res = await this.request('GET', path, { signed: false });
    if (res.status === 404) return null;
    if (res.status !== 200) {
      throw new WarrenApiError('server', `server returned status ${res.status}`, {
        status: res.status,
      });
    }
    return res.body;
  }

  /** `GET /v1/tokens/keys` (unsigned). The anonymous session-token issuer
   * directory (per-epoch public keys + policy) an EdgeConnect client uses to
   * mint v7 tokens. */
  async getTokenDirectory(): Promise<TokenIssuerDirectory> {
    return this.json(
      this.expectOk(await this.request('GET', '/v1/tokens/keys', { signed: false })),
    );
  }

  /** `POST /v1/tokens/issue` (signed). Blind-signs the requested epochs; this is
   * the one wallet-named step of the anonymous-credential flow. */
  async issueTokens(req: TokenIssueRequest): Promise<TokenIssueResponse> {
    return this.json(
      this.expectOk(
        deviceRefusal(
          await this.request('POST', '/v1/tokens/issue', {
            body: JSON.stringify(req),
            signed: true,
          }),
        ),
      ),
    );
  }

  /**
   * `POST /v1/devices` (signed, warren-core doc 115): registers this install
   * with the account, or refreshes its name, version and last-seen day when
   * the account knows it. Idempotent. The answer carries the name the
   * registry holds, which a rename made from another device changes.
   *
   * @throws {WarrenApiError} `device_revoked` (403) for a device revoked from
   * another device of the account; `device_limit_reached` (409) for a new
   * device past the account's cap; `server` with status 404 from a server
   * without the registry, which a client lets issuance go on past.
   */
  async registerDevice(registration: dto.DeviceRegistration): Promise<dto.DeviceView> {
    const res = await this.request('POST', DEVICES_PATH, {
      body: JSON.stringify(registration),
      signed: true,
    });
    if (res.status === 409) {
      throw new WarrenApiError(
        'device_limit_reached',
        'the account already has as many devices as it may',
        { status: 409 },
      );
    }
    return readDeviceView(this.json(this.expectOk(deviceRefusal(res))));
  }

  /**
   * `GET /v1/devices` (signed): the account's active devices, and the last
   * day an older client of the account was superseded. `thisDevice` names the
   * calling install, so the server marks its line `this_device`. The list
   * belongs in the account's own UI, never in a log.
   */
  async listDevices(thisDevice?: dto.DeviceId): Promise<dto.DeviceListResponse> {
    const path =
      thisDevice === undefined
        ? DEVICES_PATH
        : `${DEVICES_PATH}?device_id=${encodeURIComponent(thisDevice)}`;
    const res = await this.request('GET', path, { signed: true });
    return readDeviceList(this.json(this.expectOk(deviceRefusal(res))));
  }

  /** `PATCH /v1/devices/{id}` (signed): renames a device of the account (204). */
  async renameDevice(id: dto.DeviceId, name: string): Promise<void> {
    const body: dto.DeviceRename = { name };
    this.expectOk(
      deviceRefusal(
        await this.request('PATCH', devicePath(id), { body: JSON.stringify(body), signed: true }),
      ),
    );
  }

  /**
   * `DELETE /v1/devices/{id}` (signed): revokes a device of the account (204).
   * Revoking this install's own device is a logout. The revoked device learns
   * it at its next registration or issuance (`device_revoked`).
   */
  async revokeDevice(id: dto.DeviceId): Promise<void> {
    this.expectOk(deviceRefusal(await this.request('DELETE', devicePath(id), { signed: true })));
  }

  /** A {@link TokenTransport} bound to this client, ready to hand to
   * `acquireTokens` to mint v7 session tokens for the EdgeConnect tier. */
  tokenTransport(): TokenTransport {
    return {
      getDirectory: () => this.getTokenDirectory(),
      issue: (req) => this.issueTokens(req),
      registerDevice: (registration) => this.registerDevice(registration),
    };
  }

  /**
   * A {@link TokenTransport} for the BROWSER-PROXY credential class
   * (`/v1/browser-proxy/*`, warren-core doc 103).
   *
   * A separate lane, not a convenience: issuance is once per account, class and
   * epoch and always delivers the whole batch, so a browser minting through
   * {@link tokenTransport} would find every epoch already taken by whichever
   * client refreshed first (typically the desktop app) and never obtain a
   * credential. The two lanes also use different issuer keys, so a credential
   * minted here cannot admit a tunnel session.
   */
  browserProxyTokenTransport(): TokenTransport {
    return {
      getDirectory: async () =>
        this.json(
          this.expectOk(await this.request('GET', '/v1/browser-proxy/keys', { signed: false })),
        ),
      issue: async (req) =>
        this.json(
          this.expectOk(
            deviceRefusal(
              await this.request('POST', '/v1/browser-proxy/issue', {
                body: JSON.stringify(req),
                signed: true,
              }),
            ),
          ),
        ),
      registerDevice: (registration) => this.registerDevice(registration),
    };
  }

  /**
   * Sends a request. A signed one is stamped with the server clock.
   *
   * The clock is learned from the `Date` of a `401` only. A refusal is the one
   * answer never served from a cache (it has no freshness and answers this
   * request's own signature), and the one that says the stamp needs moving.
   * Any other answer can be a cached copy: the relay list is `public,
   * max-age=60`, and the browser's HTTP cache hands it back with the `Date` it
   * was first served under, which would move a right clock's stamp out of the
   * window.
   *
   * A `401` that refuses the timestamp is signed again, once, when the stamp
   * the refusal's own `Date` leads to fits the window; otherwise (a server
   * further ahead than the forward bound, a refusal with no `Date`) it throws
   * `clock_skew` at once. Any other `401` is returned as it came, so a bad key
   * costs one request, not two.
   *
   * Under `/v2` the signed call carries the session's tag; a `session_expired`
   * refusal costs one login and the call again, never more. A `401
   * update_required` throws `update_required` on either rule. A `401
   * account_closed`, on either rule, throws `account_closed` and is terminal:
   * every later signed call of the wallet throws it with no request, until
   * {@link AccountSession.clear}.
   */
  private async request(
    method: string,
    path: string,
    opts: { body?: string; signed: boolean },
  ): Promise<HttpResponse> {
    const body = opts.body ?? '';
    if (!opts.signed) {
      return this.sendToFirstHostThatAnswers(method, path, body, this.baseHeaders(body));
    }
    const keys = this.requireKeys();
    const state = this.accountSession;
    state.bind(keys.address());
    if (state.closed) throw accountClosed();
    const settle = (res: HttpResponse): HttpResponse => {
      if (parseAuthRefusal(res) === 'account_closed') {
        state.close(keys.address());
        throw accountClosed();
      }
      return refuseUpdate(res);
    };
    const session = await this.sessionFor(keys);
    if (session === undefined) return settle(await this.v1Request(keys, method, path, body));
    const res = await this.sessionRequest(session, method, path, body);
    if (parseAuthRefusal(res) !== 'session_expired') return settle(res);
    state.drop(session);
    const fresh = await this.sessionFor(keys);
    if (fresh === undefined) return settle(await this.v1Request(keys, method, path, body));
    return settle(await this.sessionRequest(fresh, method, path, body));
  }

  private requireKeys(): AccountKeys {
    if (!this.keys) {
      throw new WarrenApiError('no_identity', 'signed request requires an identity seed');
    }
    return this.keys;
  }

  /** A `/v1` call signed by the address key, naming the client and its version. */
  private v1Request(
    keys: AccountKeys,
    method: string,
    path: string,
    body: string,
  ): Promise<HttpResponse> {
    return this.stamped(method, path, (stamp) => {
      const headers = this.baseHeaders(body);
      headers[HEADER_CLIENT] = this.clientLabel;
      const sig = signWithKeyPair(keys.addressKeyPair(), method, path, body, stamp, this.nonce());
      for (const [name, value] of signatureHeaders(sig)) headers[name] = value;
      return { headers, body };
    });
  }

  /** A call under the `/v2` session: its id and its key's tag, no signature. */
  private sessionRequest(
    session: SessionCredential,
    method: string,
    path: string,
    body: string,
  ): Promise<HttpResponse> {
    return this.stamped(method, path, (stamp) => {
      const headers = this.baseHeaders(body);
      const signed = session.signRequest(method, path, body, stamp, this.nonce());
      for (const [name, value] of sessionHeaders(signed)) headers[name] = value;
      return { headers, body };
    });
  }

  /**
   * Sends what `build` makes for a stamp of the server clock, and once more
   * for a new stamp when a `401` refuses the first one for the clock.
   */
  private async stamped(
    method: string,
    path: string,
    build: (stamp: number) => { headers: Record<string, string>; body: string },
  ): Promise<HttpResponse> {
    const firstStamp = this.stampNow();
    const first = build(firstStamp);
    const res = await this.sendToFirstHostThatAnswers(method, path, first.body, first.headers);
    if (!this.refusedForTheClock(res, firstStamp)) return res;
    const retryStamp = this.stampNow();
    if (!stampFitsTheWindow(res, retryStamp)) throw this.clockSkew(res);
    const retry = build(retryStamp);
    const retried = await this.sendToFirstHostThatAnswers(method, path, retry.body, retry.headers);
    if (this.refusedForTheClock(retried, retryStamp)) throw this.clockSkew(retried);
    return retried;
  }

  private stampNow(): number {
    const deviceNow = this.now();
    if (!Number.isSafeInteger(deviceNow) || deviceNow < 0) {
      throw new WarrenApiError('bad_clock', 'system clock is not a valid unix time');
    }
    return this.serverClock.stamp(deviceNow);
  }

  /**
   * The session the next signed call runs under, logging in first when there
   * is none or it ends within `SESSION_RENEW_MARGIN_SECS`; `undefined` when
   * the call goes out under `/v1`. Calls that arrive during a login wait for
   * it rather than signing one of their own.
   *
   * A login that fails is tried once more before the call fails; when the
   * second fails too, a session that has not ended yet (one being renewed
   * early) still carries the call. A registration the API failed to decide
   * leaves the call on `/v1` until its retry second.
   */
  private async sessionFor(keys: AccountKeys): Promise<SessionCredential | undefined> {
    if (!this.authV2) return undefined;
    const state = this.accountSession;
    state.bind(keys.address());
    if (state.closed) throw accountClosed();
    if (state.v1Only) return undefined;
    if (state.retryAt !== undefined && this.now() < state.retryAt) return undefined;
    const held = state.credential;
    if (held !== undefined && !held.needsRenewal(this.stampNow())) return held;
    if (state.pending === undefined) {
      const pending: Promise<SessionCredential | undefined> = this.logInOnceMore(
        keys,
        state,
        held,
      ).finally(() => {
        if (state.pending === pending) state.pending = undefined;
      });
      state.pending = pending;
    }
    return state.pending;
  }

  /**
   * {@link logIn}, tried a second time when the first fails for any reason
   * but a closed account. When both fail, `held` carries the call while it has
   * not ended.
   */
  private async logInOnceMore(
    keys: AccountKeys,
    state: AccountSession,
    held: SessionCredential | undefined,
  ): Promise<SessionCredential | undefined> {
    try {
      return await this.logIn(keys, state);
    } catch (error) {
      if (isAccountClosed(error)) throw error;
    }
    try {
      return await this.logIn(keys, state);
    } catch (error) {
      if (
        !isAccountClosed(error) &&
        held !== undefined &&
        held.expiresAtUnixSecs > this.stampNow()
      ) {
        return held;
      }
      throw error;
    }
  }

  /**
   * Logs in, registering the account's key set first when the API says it
   * holds none. Settles on `/v1` for an API without `/v2` and for a
   * registration it refuses: the account then stays as it was. A
   * registration the API failed to decide (a `5xx`) settles on `/v1` until a
   * retry second, [`REGISTRATION_RETRY_FIRST_SECS`] after the first failure
   * and twice the last wait after each later one, up to
   * [`REGISTRATION_RETRY_MAX_SECS`]. A closed account is recorded and throws
   * `account_closed`.
   */
  private async logIn(
    keys: AccountKeys,
    state: AccountSession,
  ): Promise<SessionCredential | undefined> {
    const subject = keys.address();
    const settleOnV1 = () => {
      if (state.subject === subject) state.v1Only = true;
      return undefined;
    };
    const retryLater = () => {
      const wait =
        state.retryWait === undefined
          ? REGISTRATION_RETRY_FIRST_SECS
          : Math.min(state.retryWait * 2, REGISTRATION_RETRY_MAX_SECS);
      if (state.subject === subject) {
        state.retryWait = wait;
        state.retryAt = this.now() + wait;
      }
      return undefined;
    };
    const refuseClosed = (res: HttpResponse): HttpResponse => {
      if (parseAuthRefusal(res) !== 'account_closed') return res;
      state.close(subject);
      throw accountClosed();
    };
    let res = refuseClosed(await this.postLogin(keys));
    if (res.status === 404) return settleOnV1();
    if (parseAuthRefusal(res) === 'not_registered') {
      const registration = await this.registerKeys(keys);
      if (registration === 'refused') return settleOnV1();
      if (registration === 'unavailable') return retryLater();
      res = refuseClosed(await this.postLogin(keys));
      if (res.status === 404) return settleOnV1();
    }
    const granted = this.expectOk(refuseUpdate(res));
    let credential: SessionCredential;
    try {
      credential = SessionCredential.fromGrant(parseSessionGrant(granted.body), AUDIENCE_API);
    } catch (error) {
      throw new WarrenApiError('response', 'invalid session grant', { cause: error });
    }
    // The session it replaces is not wiped: a call still in flight under it
    // may need it for its clock retry, and it expires on its own.
    if (state.subject === subject) {
      state.credential = credential;
      state.retryAt = undefined;
      state.retryWait = undefined;
    }
    return credential;
  }

  /** `POST /v2/auth/login`: the composite signs one login for the API, stamped with the server clock. */
  private postLogin(keys: AccountKeys): Promise<HttpResponse> {
    return this.stamped('POST', LOGIN_PATH, (timestamp) => {
      const login = signLogin(keys, {
        kind: ACCOUNT_KIND,
        subject: keys.address(),
        ...(this.loginDevice !== undefined ? { deviceId: this.loginDevice } : {}),
        audience: AUDIENCE_API,
        timestamp,
        nonceHex: this.nonce(),
        client: this.clientLabel,
      });
      const body = JSON.stringify(login);
      return { headers: this.baseHeaders(body), body };
    });
  }

  /**
   * `POST /v2/keys/register`: generation 1 of the account's key set, signed
   * by the address key and by the login key. A `2xx` and a `409` (a key set
   * already registered) both mean the account holds one; a `5xx` means the
   * API decided nothing, and any other answer refuses it.
   */
  private async registerKeys(keys: AccountKeys): Promise<Registration> {
    const body = JSON.stringify(keys.registration());
    const res = await this.sendToFirstHostThatAnswers(
      'POST',
      REGISTER_PATH,
      body,
      this.baseHeaders(body),
    );
    if (res.status === 409 || (res.status >= 200 && res.status < 300)) return 'held';
    if (res.status >= 500 && res.status < 600) return 'unavailable';
    return 'refused';
  }

  /** Whether `res` is a `401` refusing `stamp` for the clock, after learning
   * the server clock from any `401`'s `Date`. */
  private refusedForTheClock(res: HttpResponse, stamp: number): boolean {
    if (res.status !== 401) return false;
    if (res.date !== undefined) this.serverClock.observeDate(res.date, this.now());
    return refusesTheClock(res, stamp);
  }

  private clockSkew(res: HttpResponse): WarrenApiError {
    const offsetSecs = res.date === undefined ? undefined : clockOffsetSecs(res.date, this.now());
    return new WarrenApiError(
      'clock_skew',
      "the server refused the request's timestamp: this device's clock is off",
      offsetSecs === undefined ? { status: 401 } : { status: 401, offsetSecs },
    );
  }

  private async sendToFirstHostThatAnswers(
    method: string,
    path: string,
    body: string,
    headers: Record<string, string>,
  ): Promise<HttpResponse> {
    let lastError: unknown;
    for (const candidate of this.candidates(path)) {
      try {
        return await this.transport.send({
          method,
          url: candidate.url,
          headers,
          body,
          useSni: candidate.useSni,
        });
      } catch (error) {
        // Only a connect-level failure advances the fallback (Rust reference:
        // TransportError::is_connect). A post-connect transport failure stops
        // the sequence: the request may have reached the server, so retrying
        // another host could replay the signed nonce.
        if (error instanceof WarrenTransportError && !error.connect) {
          throw new WarrenApiError('transport', 'transport failed after connect', { cause: error });
        }
        lastError = error;
      }
    }
    throw new WarrenApiError('all_hosts_blocked', 'all hosts failed to connect', {
      cause: lastError,
    });
  }

  private baseHeaders(body: string): Record<string, string> {
    const headers: Record<string, string> = {
      accept: 'application/json',
      'user-agent': USER_AGENT,
    };
    if (body.length > 0) headers['content-type'] = 'application/json';
    return headers;
  }

  private candidates(path: string): Array<{ url: string; useSni: boolean }> {
    const list: Array<{ url: string; useSni: boolean }> = [
      { url: this.baseUrl + path, useSni: true },
    ];
    for (const host of this.alternativeHosts) {
      list.push({ url: replaceHost(this.baseUrl, host) + path, useSni: true });
    }
    list.push({ url: this.baseUrl + path, useSni: false });
    return list;
  }

  private expectOk(res: HttpResponse): HttpResponse {
    if (res.status < 200 || res.status >= 300) {
      throw new WarrenApiError('server', `server returned status ${res.status}`, {
        status: res.status,
        body: res.body,
      });
    }
    return res;
  }

  private json<T>(res: HttpResponse): T {
    try {
      return JSON.parse(res.body) as T;
    } catch (error) {
      throw new WarrenApiError('response', 'invalid JSON response body', { cause: error });
    }
  }
}
