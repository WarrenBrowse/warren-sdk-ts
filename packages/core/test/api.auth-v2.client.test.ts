import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { hmac } from '@noble/hashes/hmac';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_LOGIN_ROW,
  AUDIENCE_API,
  AccountKeys,
  AccountSession,
  HEADER_CLIENT,
  type HttpRequest,
  type HttpResponse,
  type HttpTransport,
  REGISTRATION_RETRY_FIRST_SECS,
  REGISTRATION_RETRY_MAX_SECS,
  SDK_CLIENT_LABEL,
  SDK_VERSION,
  SIG_SUITE_FROZEN_FORMATS,
  WarrenApiClient,
  WarrenApiError,
  decodeSignedSuccession,
  decodeSuccessionStatement,
  evaluateSignatureSet,
  keyIdOf,
  loginMessage,
  parseDeviceId,
  requestMessage,
  signatureSetFromJson,
  signatureSetMessage,
} from '../src/index.js';

const SEED = hexToBytes('42'.repeat(32));
const NOW = 1_800_000_000;
const SESSION_ID = '11'.repeat(16);
const SESSION_KEY = '22'.repeat(32);
const DEVICE = parseDeviceId('dFp-4i7HpoZCmkgiEVxS2g');

/** The account of SEED, as the fake server knows it once registered. */
const ACCOUNT = AccountKeys.fromWalletSeed(SEED);
let registeredSet: ReturnType<AccountKeys['keySet']> | undefined;
function accountKeySet() {
  registeredSet ??= ACCOUNT.keySet();
  return registeredSet;
}

interface ServerOptions {
  /** The API has authentication /v2. */
  v2?: boolean;
  /** The account's key set is registered. */
  registered?: boolean;
  /** Status the registration answers instead of applying it. */
  registerStatus?: number;
  /** The /v1 rule refuses the account (`update_required`). */
  hybridOnly?: boolean;
  /** How many tagged requests answer `session_expired` before one passes. */
  expireSessions?: number;
  /** The account moved to another phrase: logins and signed calls answer `account_closed`. */
  closed?: boolean;
  /** How many logins answer 503 before one is served. */
  failLogins?: number;
  /** How many registrations answer 503 before one is applied. */
  failRegistrations?: number;
  /** The server clock. */
  now?: () => number;
}

/**
 * A fake warren-api speaking authentication /v1 and /v2 as warren-contract
 * defines them: it verifies every login, registration and tag it is sent, so a
 * client that signs the wrong bytes is refused here as it would be there.
 */
function fakeServer(options: ServerOptions = {}) {
  const state = {
    registered: options.registered ?? false,
    expire: options.expireSessions ?? 0,
    closed: options.closed ?? false,
    failLogins: options.failLogins ?? 0,
    failRegistrations: options.failRegistrations ?? 0,
  };
  const requests: HttpRequest[] = [];
  const now = options.now ?? (() => NOW);
  const answer = (status: number, body: unknown): HttpResponse => ({
    status,
    body: typeof body === 'string' ? body : JSON.stringify(body),
  });
  const transport: HttpTransport = {
    async send(req) {
      requests.push(req);
      const path = new URL(req.url).pathname + new URL(req.url).search;
      if (path === '/v2/auth/login') {
        if (!options.v2) return answer(404, '');
        if (state.failLogins > 0) {
          state.failLogins -= 1;
          return answer(503, '');
        }
        const login = JSON.parse(req.body);
        expect(login.audience).toBe(AUDIENCE_API);
        expect(login.kind).toBe('account');
        expect(login.subject).toBe(ACCOUNT.address());
        if (!state.registered) return answer(401, { error: 'not_registered' });
        const message = utf8ToBytes(
          loginMessage({
            kind: login.kind,
            subject: login.subject,
            ...(login.device_id ? { deviceId: login.device_id } : {}),
            audience: login.audience,
            timestamp: login.timestamp,
            nonceHex: login.nonce_hex,
            client: login.client,
          }),
        );
        const set = signatureSetFromJson(login.signatures);
        if (
          evaluateSignatureSet(accountKeySet().keys, ACCOUNT_LOGIN_ROW, message, set, 'objects')
        ) {
          return answer(401, { error: 'bad_signature' });
        }
        if (state.closed) return answer(401, { error: 'account_closed' });
        return answer(200, {
          session_id_hex: SESSION_ID,
          session_key_hex: SESSION_KEY,
          audience: AUDIENCE_API,
          expires_at_unix_secs: now() + 3600,
        });
      }
      if (path === '/v2/keys/register') {
        if (!options.v2) return answer(404, '');
        if (options.registerStatus !== undefined) return answer(options.registerStatus, '');
        if (state.failRegistrations > 0) {
          state.failRegistrations -= 1;
          return answer(503, '');
        }
        const body = JSON.parse(req.body);
        expect(body.subject).toBe(ACCOUNT.address());
        const { statement, signatures } = decodeSignedSuccession(hexToBytes(body.statement_hex));
        const decoded = decodeSuccessionStatement(statement);
        const address = ACCOUNT.addressPublicKey();
        expect(bytesToHex(decoded.subject)).toBe(bytesToHex(address));
        expect(decoded.generation).toBe(1);
        const frozen = SIG_SUITE_FROZEN_FORMATS.id;
        const byAddress = signatures.entries.find(
          (e) => e.alg.kind === 'known' && e.alg.id === frozen,
        );
        expect(bytesToHex(byAddress!.keyId)).toBe(
          bytesToHex(keyIdOf({ alg: frozen, bytes: address })),
        );
        expect(ed25519.verify(byAddress!.signature, signatureSetMessage(statement), address)).toBe(
          true,
        );
        expect(
          evaluateSignatureSet(decoded.keys, ACCOUNT_LOGIN_ROW, statement, signatures, 'objects'),
        ).toBeNull();
        state.registered = true;
        return answer(200, { generation: 1 });
      }
      const session = req.headers['X-Warren-Session'];
      if (session !== undefined) {
        expect(req.headers['X-Warren-PubKey']).toBeUndefined();
        expect(req.headers['X-Warren-Sig']).toBeUndefined();
        expect(session).toBe(SESSION_ID);
        const tag = hmac(
          sha256,
          hexToBytes(SESSION_KEY),
          utf8ToBytes(
            requestMessage(
              AUDIENCE_API,
              req.method,
              path,
              Number(req.headers['X-Warren-Timestamp']),
              req.headers['X-Warren-Nonce']!,
              req.body,
            ),
          ),
        );
        if (bytesToHex(tag) !== req.headers['X-Warren-Tag'])
          return answer(401, { error: 'bad_tag' });
        if (state.closed) return answer(401, { error: 'account_closed' });
        if (state.expire > 0) {
          state.expire -= 1;
          return answer(401, { error: 'session_expired' });
        }
        return answer(200, { expires_at: 1893456000 });
      }
      if (req.headers['X-Warren-Sig'] !== undefined) {
        if (state.closed) return answer(401, { error: 'account_closed' });
        if (options.hybridOnly) return answer(401, { error: 'update_required' });
        return answer(200, { expires_at: 1893456000 });
      }
      return answer(200, '"unsigned"');
    },
  };
  const paths = () => requests.map((r) => `${r.method} ${new URL(r.url).pathname}`);
  return { transport, requests, paths, state };
}

function client(
  transport: HttpTransport,
  extra: Partial<ConstructorParameters<typeof WarrenApiClient>[0]> = {},
) {
  return new WarrenApiClient({
    baseUrl: 'https://api.example.com',
    seed: SEED,
    transport,
    authV2: true,
    now: () => NOW,
    ...extra,
  });
}

describe('WarrenApiClient under authentication /v2', () => {
  it('logs in once with the composite key and tags every signed call with the session', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport);

    await api.subscription();
    await api.check();

    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'GET /v1/subscription',
      'GET /v1/check',
    ]);
    const login = JSON.parse(server.requests[0]!.body);
    expect(login.client).toBe(SDK_CLIENT_LABEL);
    expect(login.device_id).toBeUndefined();
    expect(login.signatures).toHaveLength(1);
    expect(server.requests[0]!.headers['X-Warren-Sig']).toBeUndefined();
  });

  it('registers the account silently when the API has no key set for it, then logs in', async () => {
    const server = fakeServer({ v2: true, registered: false });
    const api = client(server.transport);

    await api.subscription();

    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'POST /v2/keys/register',
      'POST /v2/auth/login',
      'GET /v1/subscription',
    ]);
    expect(server.state.registered).toBe(true);
  });

  it('stays on /v1 for its lifetime when the API answers 404 to the login', async () => {
    const server = fakeServer({ v2: false });
    const api = client(server.transport);

    await api.subscription();
    await api.check();

    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'GET /v1/subscription',
      'GET /v1/check',
    ]);
    expect(server.requests[1]!.headers['X-Warren-Sig']).toBeDefined();
  });

  it('stays on /v1 when the API refuses the registration, and a later start asks again', async () => {
    for (const registerStatus of [404, 422]) {
      const server = fakeServer({ v2: true, registered: false, registerStatus });
      await client(server.transport).subscription();
      expect(server.paths()).toEqual([
        'POST /v2/auth/login',
        'POST /v2/keys/register',
        'GET /v1/subscription',
      ]);
      await client(server.transport).subscription();
      expect(server.paths().slice(3)).toEqual([
        'POST /v2/auth/login',
        'POST /v2/keys/register',
        'GET /v1/subscription',
      ]);
    }
  });

  it('takes a 409 registration as a key set already held and logs in', async () => {
    const server = fakeServer({ v2: true, registered: false, registerStatus: 409 });
    const api = client(server.transport);
    const err = await api.subscription().catch((e) => e);
    // The fake still holds no key set, so the login after it is refused, and
    // so is the one more try a failed login gets: what matters is that a 409
    // led to a login rather than to /v1.
    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'POST /v2/keys/register',
      'POST /v2/auth/login',
      'POST /v2/auth/login',
      'POST /v2/keys/register',
      'POST /v2/auth/login',
    ]);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.status).toBe(401);
  });

  it('logs in again SESSION_RENEW_MARGIN_SECS before the session ends, not earlier', async () => {
    let now = NOW;
    const server = fakeServer({ v2: true, registered: true, now: () => NOW });
    const api = client(server.transport, { now: () => now });

    await api.subscription();
    now = NOW + 3600 - 121;
    await api.subscription();
    expect(server.paths().filter((p) => p.includes('login'))).toHaveLength(1);
    now = NOW + 3600 - 120;
    await api.subscription();
    expect(server.paths().filter((p) => p.includes('login'))).toHaveLength(2);
    expect(server.paths().at(-2)).toBe('POST /v2/auth/login');
  });

  it('answers a session_expired refusal with one silent login and the call again', async () => {
    const server = fakeServer({ v2: true, registered: true, expireSessions: 1 });
    const api = client(server.transport);

    const sub = await api.subscription();

    expect(sub.expires_at).toBe(1893456000);
    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'GET /v1/subscription',
      'POST /v2/auth/login',
      'GET /v1/subscription',
    ]);
  });

  it('logs in only once more when the fresh session is refused too', async () => {
    const server = fakeServer({ v2: true, registered: true, expireSessions: 5 });
    const api = client(server.transport);

    const err = await api.subscription().catch((e) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.status).toBe(401);
    expect(server.paths().filter((p) => p.includes('login'))).toHaveLength(2);
  });

  it('a closed account is terminal and never logs in again', async () => {
    const server = fakeServer({ v2: true, registered: true, closed: true });
    const api = client(server.transport);

    const first = await api.subscription().catch((e) => e);
    const second = await api.check().catch((e) => e);

    for (const err of [first, second]) {
      expect(err).toBeInstanceOf(WarrenApiError);
      expect(err.code).toBe('account_closed');
    }
    expect(server.paths()).toEqual(['POST /v2/auth/login']);
  });

  it('a running session of an account that moves is told the account closed, then stops', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport);
    await api.subscription();
    server.state.closed = true;

    const first = await api.subscription().catch((e) => e);
    const second = await api.check().catch((e) => e);

    expect(first.code).toBe('account_closed');
    expect(second.code).toBe('account_closed');
    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'GET /v1/subscription',
      'GET /v1/subscription',
    ]);
  });

  it('an older build of a closed account is told the account closed', async () => {
    const server = fakeServer({ closed: true });
    const api = client(server.transport, { authV2: false });

    const first = await api.subscription().catch((e) => e);
    const second = await api.check().catch((e) => e);

    expect(first.code).toBe('account_closed');
    expect(second.code).toBe('account_closed');
    expect(server.paths()).toEqual(['GET /v1/subscription']);
  });

  it('a failed renewal logs in once more before the call', async () => {
    let now = NOW;
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport, { now: () => now });
    await api.subscription();
    now = NOW + 3600 - 60;
    server.state.failLogins = 1;

    const sub = await api.subscription();

    expect(sub.expires_at).toBe(1893456000);
    expect(server.paths().slice(2)).toEqual([
      'POST /v2/auth/login',
      'POST /v2/auth/login',
      'GET /v1/subscription',
    ]);
  });

  it('a renewal failing twice keeps the session that still runs', async () => {
    let now = NOW;
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport, { now: () => now });
    await api.subscription();
    now = NOW + 3600 - 60;
    server.state.failLogins = 2;

    const sub = await api.subscription();

    expect(sub.expires_at).toBe(1893456000);
    expect(server.paths().slice(2)).toEqual([
      'POST /v2/auth/login',
      'POST /v2/auth/login',
      'GET /v1/subscription',
    ]);
    expect(server.requests.at(-1)!.headers['X-Warren-Session']).toBe(SESSION_ID);
  });

  it('a login failing twice with no running session fails the call', async () => {
    const server = fakeServer({ v2: true, registered: true, failLogins: 2 });
    const api = client(server.transport);

    const err = await api.subscription().catch((e) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.status).toBe(503);
    expect(server.paths()).toEqual(['POST /v2/auth/login', 'POST /v2/auth/login']);
  });

  it('a registration the API failed is retried after a backoff, on /v1 meanwhile', async () => {
    let now = NOW;
    const server = fakeServer({ v2: true, registered: false, failRegistrations: 1 });
    const api = client(server.transport, { now: () => now });

    await api.subscription();
    now = NOW + REGISTRATION_RETRY_FIRST_SECS - 1;
    await api.subscription();
    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'POST /v2/keys/register',
      'GET /v1/subscription',
      'GET /v1/subscription',
    ]);
    expect(server.requests.at(-1)!.headers['X-Warren-Sig']).toBeDefined();

    now = NOW + REGISTRATION_RETRY_FIRST_SECS;
    await api.subscription();
    expect(server.paths().slice(4)).toEqual([
      'POST /v2/auth/login',
      'POST /v2/keys/register',
      'POST /v2/auth/login',
      'GET /v1/subscription',
    ]);
    expect(server.requests.at(-1)!.headers['X-Warren-Session']).toBe(SESSION_ID);
  });

  it('a registration failing again waits twice as long, up to the ceiling', async () => {
    let now = NOW;
    const server = fakeServer({ v2: true, registered: false, failRegistrations: 100 });
    const api = client(server.transport, { now: () => now });
    const registrations = () => server.paths().filter((p) => p.includes('register')).length;

    await api.subscription();
    now += REGISTRATION_RETRY_FIRST_SECS;
    await api.subscription();
    expect(registrations()).toBe(2);
    now += 2 * REGISTRATION_RETRY_FIRST_SECS - 1;
    await api.subscription();
    expect(registrations()).toBe(2);
    now += 1;
    await api.subscription();
    expect(registrations()).toBe(3);

    for (let i = 0; i < 10; i++) {
      now += REGISTRATION_RETRY_MAX_SECS;
      await api.subscription();
    }
    expect(registrations()).toBe(13);
  });

  it('surfaces update_required as its own error code', async () => {
    const server = fakeServer({ v2: false, hybridOnly: true });
    const err = await client(server.transport)
      .subscription()
      .catch((e) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('update_required');
    expect(err.status).toBe(401);
  });

  it('surfaces update_required on a client that never enabled /v2', async () => {
    const server = fakeServer({ hybridOnly: true });
    const err = await client(server.transport, { authV2: false })
      .subscription()
      .catch((e) => e);

    expect(err.code).toBe('update_required');
    expect(server.paths()).toEqual(['GET /v1/subscription']);
  });

  it('names its client and version on every signed /v1 request, and only there', async () => {
    const server = fakeServer();
    const api = client(server.transport, { authV2: false });

    await api.exits();
    await api.subscription();

    expect(server.requests[0]!.headers[HEADER_CLIENT]).toBeUndefined();
    expect(server.requests[1]!.headers[HEADER_CLIENT]).toBe(`warren-sdk-ts/${SDK_VERSION}`);
    const pkg = JSON.parse(
      readFileSync(fileURLToPath(new URL('../package.json', import.meta.url)), 'utf8'),
    );
    expect(SDK_VERSION).toBe(pkg.version);
  });

  it('names the embedding app when it gives a countable label, and itself otherwise', async () => {
    const named = fakeServer({ v2: true, registered: true });
    await client(named.transport, { clientLabel: 'warren-extension/0.1.17' }).subscription();
    expect(JSON.parse(named.requests[0]!.body).client).toBe('warren-extension/0.1.17');

    const odd = fakeServer();
    await client(odd.transport, { authV2: false, clientLabel: 'Warren Extension' }).subscription();
    expect(odd.requests[0]!.headers[HEADER_CLIENT]).toBe(SDK_CLIENT_LABEL);
  });

  it('binds the session to the login device when it has one', async () => {
    const server = fakeServer({ v2: true, registered: true });
    await client(server.transport, { loginDevice: DEVICE }).subscription();
    expect(JSON.parse(server.requests[0]!.body).device_id).toBe(DEVICE);
  });

  it('shares one login between the calls that wait for it', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport);

    await Promise.all([api.subscription(), api.check(), api.subscription()]);

    expect(server.paths().filter((p) => p.includes('login'))).toHaveLength(1);
  });

  it('spares every client of a shared account session its own login', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const session = new AccountSession();

    await client(server.transport, { accountSession: session }).subscription();
    await client(server.transport, { accountSession: session }).check();

    expect(server.paths()).toEqual([
      'POST /v2/auth/login',
      'GET /v1/subscription',
      'GET /v1/check',
    ]);
  });

  it('never hands one wallet the session another wallet logged in', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const session = new AccountSession();
    await client(server.transport, { accountSession: session }).subscription();

    const other = fakeServer({ v2: false });
    await client(other.transport, {
      accountSession: session,
      seed: hexToBytes('43'.repeat(32)),
    }).subscription();

    expect(other.paths()).toEqual(['POST /v2/auth/login', 'GET /v1/subscription']);
    expect(other.requests[1]!.headers['X-Warren-Session']).toBeUndefined();
  });

  it('a disposed client forgets its own session', async () => {
    const server = fakeServer({ v2: true, registered: true });
    const api = client(server.transport);
    await api.subscription();
    api.dispose();
    const err = await api.subscription().catch((e) => e);
    expect(err.code).toBe('no_identity');
    expect(server.paths()).toEqual(['POST /v2/auth/login', 'GET /v1/subscription']);
  });
});
