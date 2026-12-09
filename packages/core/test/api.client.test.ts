import { hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  type HttpRequest,
  type HttpResponse,
  type HttpTransport,
  ServerClock,
  USER_AGENT,
  WarrenApiClient,
  WarrenApiError,
  WarrenTransportError,
  randomNonceHex,
  signRequest,
} from '../src/index.js';

const SEED = hexToBytes('42'.repeat(32));
/** Address derived from SEED, pinned by vectors/identity.json request_signature. */
const SEED_ADDRESS = 'wbBfa1jcETanWzVVK4Hh166fwo6YSNaarwT2XnDQ1vNdSigx4';
const FIXED_NOW = 1700000000;
const FIXED_NONCE = '09'.repeat(16);

function recordingTransport(handler: (req: HttpRequest) => HttpResponse | Promise<HttpResponse>): {
  transport: HttpTransport;
  requests: HttpRequest[];
} {
  const requests: HttpRequest[] = [];
  return {
    requests,
    transport: {
      async send(req) {
        requests.push(req);
        return handler(req);
      },
    },
  };
}

const ok = (body: string): HttpResponse => ({ status: 200, body });

function header(req: HttpRequest, name: string): string | undefined {
  return req.headers[name];
}

describe('WarrenApiClient', () => {
  it('unsigned call attaches no X-Warren-* headers', async () => {
    const { transport, requests } = recordingTransport(() => ok('"signed-relay-list"'));
    const client = new WarrenApiClient({ baseUrl: 'https://api.example.com/', transport });

    const body = await client.exits();

    expect(body).toBe('"signed-relay-list"');
    const req = requests[0]!;
    expect(req.method).toBe('GET');
    expect(req.url).toBe('https://api.example.com/v1/exits');
    expect(header(req, 'X-Warren-PubKey')).toBeUndefined();
    expect(header(req, 'X-Warren-Sig')).toBeUndefined();
  });

  it('signed call attaches the four headers and signs like the pinned signer', async () => {
    const { transport, requests } = recordingTransport(() => ok('{"expires_at":1893456000}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      now: () => FIXED_NOW,
      nonce: () => FIXED_NONCE,
    });

    const sub = await client.subscription();
    expect(sub.expires_at).toBe(1893456000);

    const req = requests[0]!;
    const expected = signRequest(SEED, 'GET', '/v1/subscription', '', FIXED_NOW, FIXED_NONCE);
    expect(header(req, 'X-Warren-PubKey')).toBe(SEED_ADDRESS);
    expect(header(req, 'X-Warren-Sig')).toBe(expected.signatureHex);
    expect(header(req, 'X-Warren-Timestamp')).toBe(String(FIXED_NOW));
    expect(header(req, 'X-Warren-Nonce')).toBe(FIXED_NONCE);
  });

  it('every request carries the product user-agent on both paths', async () => {
    // One shared versionless token (the production app's value) so the API
    // cannot distinguish client kinds. Browser fetch silently drops the
    // header; setting it is still correct there and effective on Node.
    const { transport, requests } = recordingTransport(() => ok('{"expires_at":1893456000}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      now: () => FIXED_NOW,
      nonce: () => FIXED_NONCE,
    });

    await client.exits();
    await client.subscription();

    expect(header(requests[0]!, 'user-agent')).toBe(USER_AGENT);
    expect(header(requests[1]!, 'user-agent')).toBe(USER_AGENT);
    expect(USER_AGENT).toBe('warren-app');
  });

  it('serializes a JSON body and omits undefined optional fields', async () => {
    const { transport, requests } = recordingTransport(() => ok('{"expires_at":42}'));
    const client = new WarrenApiClient({ baseUrl: 'https://api.example.com', transport });

    await client.register({ pubkey_ss58: SEED_ADDRESS, voucher_secret: 'sekret' });

    const req = requests[0]!;
    expect(req.method).toBe('POST');
    expect(req.url).toBe('https://api.example.com/v1/register');
    expect(header(req, 'content-type')).toBe('application/json');
    expect(JSON.parse(req.body)).toEqual({ pubkey_ss58: SEED_ADDRESS, voucher_secret: 'sekret' });
    expect(req.body).not.toContain('referral_code');
  });

  it('serializes the IncidentReason enum as SCREAMING_SNAKE_CASE', async () => {
    const { transport, requests } = recordingTransport(() => ({ status: 204, body: '' }));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      now: () => FIXED_NOW,
      nonce: () => FIXED_NONCE,
    });

    await client.reportExitDown({
      exit_pubkey_hex: 'ab'.repeat(32),
      reason_code: 'HANDSHAKE_FAIL',
      ts_unix: 0,
    });

    expect(requests[0]!.body).toContain('"reason_code":"HANDSHAKE_FAIL"');
  });

  it('maps a non-2xx response to a redacted WarrenApiError', async () => {
    const { transport } = recordingTransport(() => ({ status: 500, body: 'ip=1.2.3.4 leaked' }));
    const client = new WarrenApiClient({ baseUrl: 'https://api.example.com', transport });

    const err = await client.exits().catch((e) => e);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('server');
    expect(err.status).toBe(500);
    expect(err.body).toBe('ip=1.2.3.4 leaked');
    expect(err.message).not.toContain('1.2.3.4');
  });

  it('falls back to an alternative host on connect failure', async () => {
    const { transport, requests } = recordingTransport((req) => {
      if (new URL(req.url).hostname === 'api.example.com') throw new Error('blocked');
      return ok('{"expires_at":7}');
    });
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      alternativeHosts: ['mirror.example.net'],
      now: () => FIXED_NOW,
      nonce: () => FIXED_NONCE,
    });

    const sub = await client.subscription();

    expect(sub.expires_at).toBe(7);
    expect(requests.map((r) => new URL(r.url).hostname)).toEqual([
      'api.example.com',
      'mirror.example.net',
    ]);
  });

  it('throws all_hosts_blocked when every candidate connect-fails', async () => {
    const { transport, requests } = recordingTransport(() => {
      throw new Error('blocked');
    });
    const client = new WarrenApiClient({ baseUrl: 'https://api.example.com', transport });

    const err = await client.exits().catch((e) => e);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('all_hosts_blocked');
    // primary (SNI) + primary (no-SNI), no alternatives configured.
    expect(requests).toHaveLength(2);
    expect(requests[1]!.useSni).toBe(false);
  });

  it('a non-2xx response never advances the host fallback', async () => {
    const { transport, requests } = recordingTransport(() => ({ status: 500, body: '' }));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      transport,
      alternativeHosts: ['mirror.example.net'],
    });

    const err = await client.exits().catch((e) => e);

    // A connected response, even an error status, stops the sequence: retrying
    // it on other hosts would replay signed nonces and hide the real failure.
    expect(err.code).toBe('server');
    expect(requests).toHaveLength(1);
  });

  it('a post-connect transport failure stops the fallback with code transport', async () => {
    const { transport, requests } = recordingTransport(() => {
      throw new WarrenTransportError('stream reset after connect', { connect: false });
    });
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      transport,
      alternativeHosts: ['mirror.example.net'],
    });

    const err = await client.exits().catch((e) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('transport');
    expect(requests).toHaveLength(1);
  });

  it('a connect-flagged WarrenTransportError advances the fallback', async () => {
    const { transport, requests } = recordingTransport((req) => {
      if (new URL(req.url).hostname === 'api.example.com' && req.useSni) {
        throw new WarrenTransportError('connect failed', { connect: true });
      }
      return ok('"list"');
    });
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      transport,
      alternativeHosts: ['mirror.example.net'],
    });

    expect(await client.exits()).toBe('"list"');
    expect(requests.map((r) => new URL(r.url).hostname)).toEqual([
      'api.example.com',
      'mirror.example.net',
    ]);
  });

  it('signs once per request: every fallback attempt carries the same headers', async () => {
    // Pins the Rust reference semantics (signed_request runs before the host
    // sequence); re-signing per attempt would be a cross-SDK divergence.
    const { transport, requests } = recordingTransport((req) => {
      if (new URL(req.url).hostname === 'api.example.com') throw new Error('blocked');
      return ok('{"expires_at":7}');
    });
    let calls = 0;
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      alternativeHosts: ['mirror.example.net'],
      now: () => FIXED_NOW,
      nonce: () => {
        calls += 1;
        return FIXED_NONCE;
      },
    });

    await client.subscription();

    expect(calls).toBe(1);
    expect(header(requests[0]!, 'X-Warren-Sig')).toBe(header(requests[1]!, 'X-Warren-Sig'));
    expect(header(requests[0]!, 'X-Warren-Nonce')).toBe(header(requests[1]!, 'X-Warren-Nonce'));
  });

  it('preserves a path-bearing base URL and explicit port across the fallback', async () => {
    const { transport, requests } = recordingTransport((req) => {
      if (new URL(req.url).hostname === 'api.example.com') throw new Error('blocked');
      return ok('"list"');
    });
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com:8443/gateway',
      transport,
      alternativeHosts: ['mirror.example.net'],
    });

    await client.exits();

    expect(requests[0]!.url).toBe('https://api.example.com:8443/gateway/v1/exits');
    expect(requests[1]!.url).toBe('https://mirror.example.net:8443/gateway/v1/exits');
  });

  it('rejects a signed call with bad_clock when the clock precedes the epoch', async () => {
    const { transport, requests } = recordingTransport(() => ok('{}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
      now: () => -5,
    });

    const err = await client.subscription().catch((e) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('bad_clock');
    expect(requests).toHaveLength(0);
  });

  it('rejects a signed call when no identity seed is configured', async () => {
    const { transport } = recordingTransport(() => ok('{}'));
    const client = new WarrenApiClient({ baseUrl: 'https://api.example.com', transport });

    const err = await client.subscription().catch((e) => e);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('no_identity');
  });

  it('pullPendingVoucher presents the pull secret in the body, null on 404, the secret on 200', async () => {
    const pending = recordingTransport(() => ({ status: 404, body: '' }));
    const ready = recordingTransport(() => ok('{"voucher_secret":"v-123"}'));

    const c1 = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      transport: pending.transport,
    });
    const c2 = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      transport: ready.transport,
    });

    const secret = '11'.repeat(32);
    expect(await c1.pullPendingVoucher('pend-1', secret)).toBeNull();
    expect(await c2.pullPendingVoucher('pend-1', secret)).toBe('v-123');
    expect(ready.requests[0]!.method).toBe('POST');
    expect(ready.requests[0]!.url).toBe('https://api.example.com/v1/checkout/pend-1/voucher');
    expect(JSON.parse(String(ready.requests[0]!.body))).toEqual({ pull_secret: secret });
  });

  it('document takes 200 as the only success, 404 as absent, and refuses every other status', async () => {
    const answering = (status: number) =>
      new WarrenApiClient({
        baseUrl: 'https://api.example.com',
        transport: recordingTransport(() => ({ status, body: 'b' })).transport,
      });
    expect(await answering(200).document('/v3/exits')).toBe('b');
    expect(await answering(404).document('/v3/exits')).toBeNull();
    for (const status of [201, 204, 206, 304, 410, 500]) {
      await expect(answering(status).document('/v3/exits')).rejects.toMatchObject({
        code: 'server',
        status,
      });
    }
  });
});

describe('WarrenApiClient extended endpoints', () => {
  function signedClient(handler: (req: HttpRequest) => HttpResponse | Promise<HttpResponse>) {
    const rec = recordingTransport(handler);
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport: rec.transport,
      now: () => FIXED_NOW,
      nonce: () => FIXED_NONCE,
    });
    return { client, requests: rec.requests };
  }

  it('sessionOpen posts a signed JSON body', async () => {
    const { client, requests } = signedClient(() => ok('{"admitted":true,"max":5,"current":1}'));
    const res = await client.sessionOpen({
      pubkey_ss58: SEED_ADDRESS,
      device_id_hex: 'ab'.repeat(16),
      exit_id: 'exit-1',
    });
    expect(res).toEqual({ admitted: true, max: 5, current: 1 });
    const req = requests[0]!;
    expect(req.url).toBe('https://api.example.com/v1/session/open');
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('reportPubkeyMismatch fills default country_code/city and maps ts', async () => {
    const { client, requests } = signedClient(() => ({ status: 204, body: '' }));
    await client.reportPubkeyMismatch({
      exitIdHex: '00'.repeat(16),
      oldPubkeyHex: '11',
      newPubkeyHex: '22',
      tsUnix: 7,
    });
    expect(JSON.parse(requests[0]!.body)).toEqual({
      exit_id_hex: '00'.repeat(16),
      old_pubkey_hex: '11',
      new_pubkey_hex: '22',
      country_code: '',
      city: '',
      ts_unix: 7,
    });
  });

  it('initApplePayment signs an empty body', async () => {
    const { client, requests } = signedClient(() => ok('{"app_account_token":"uuid"}'));
    const res = await client.initApplePayment();
    expect(res.app_account_token).toBe('uuid');
    const req = requests[0]!;
    expect(req.body).toBe('');
    expect(header(req, 'content-type')).toBeUndefined();
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('check performs a signed GET /v1/check', async () => {
    const { client, requests } = signedClient(() => ok('{"ok":true,"expires_at":9}'));
    const res = await client.check();
    expect(res).toEqual({ ok: true, expires_at: 9 });
    const req = requests[0]!;
    expect(req.method).toBe('GET');
    expect(req.url).toBe('https://api.example.com/v1/check');
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('deleteAccount performs a signed DELETE /v1/account', async () => {
    const { client, requests } = signedClient(() => ({ status: 204, body: '' }));
    await client.deleteAccount();
    const req = requests[0]!;
    expect(req.method).toBe('DELETE');
    expect(req.url).toBe('https://api.example.com/v1/account');
    expect(req.body).toBe('');
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('sessionClose posts a signed JSON body to /v1/session/close', async () => {
    const { client, requests } = signedClient(() => ({ status: 204, body: '' }));
    await client.sessionClose({ pubkey_ss58: SEED_ADDRESS, device_id_hex: 'ab'.repeat(16) });
    const req = requests[0]!;
    expect(req.method).toBe('POST');
    expect(req.url).toBe('https://api.example.com/v1/session/close');
    expect(JSON.parse(req.body)).toEqual({
      pubkey_ss58: SEED_ADDRESS,
      device_id_hex: 'ab'.repeat(16),
    });
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('checkApplePayment posts the StoreKit payload signed', async () => {
    const { client, requests } = signedClient(() => ok('{"credited":true,"expires_at":3}'));
    const res = await client.checkApplePayment({ signed_transaction: 'jws-blob' });
    expect(res).toEqual({ credited: true, expires_at: 3 });
    const req = requests[0]!;
    expect(req.url).toBe('https://api.example.com/v1/payments/apple/check');
    expect(JSON.parse(req.body)).toEqual({ signed_transaction: 'jws-blob' });
    expect(header(req, 'X-Warren-Sig')).toBeDefined();
  });

  it('maps an invalid JSON response body to code response', async () => {
    const { client } = signedClient(() => ok('not json'));
    const err = await client.subscription().catch((e) => e);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('response');
  });

  it('multihopDirectory asks the dual-stack route first, unsigned', async () => {
    const { client, requests } = signedClient(() => ok('{"dir":2}'));

    expect(await client.multihopDirectory()).toBe('{"dir":2}');
    expect(requests.map((r) => r.url)).toEqual(['https://api.example.com/v2/multihop/directory']);
    expect(header(requests[0]!, 'X-Warren-Sig')).toBeUndefined();
  });

  it('multihopDirectory falls back to the frozen route on a 404', async () => {
    // A backend that predates /v2 answers 404 there and still serves /v1.
    const { client, requests } = signedClient((req) =>
      req.url.includes('/v2/') ? { status: 404, body: '' } : ok('{"dir":1}'),
    );

    expect(await client.multihopDirectory()).toBe('{"dir":1}');
    expect(requests.map((r) => r.url)).toEqual([
      'https://api.example.com/v2/multihop/directory',
      'https://api.example.com/v1/multihop/directory',
    ]);
  });

  it('multihopDirectory returns null when neither route has a directory', async () => {
    const { client } = signedClient(() => ({ status: 404, body: '' }));

    expect(await client.multihopDirectory()).toBeNull();
  });

  it('multihopDirectory does not fall back on a server error', async () => {
    const { client, requests } = signedClient(() => ({ status: 503, body: '' }));

    const err = await client.multihopDirectory().catch((e: unknown) => e);

    expect(err).toBeInstanceOf(WarrenApiError);
    expect((err as WarrenApiError).status).toBe(503);
    expect(requests).toHaveLength(1);
  });
});

describe('WarrenApiClient.dispose', () => {
  it('wipes the signing key: signed calls throw no_identity, unsigned keep working', async () => {
    const { transport } = recordingTransport(() => ok('"list"'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
    });

    client.dispose();

    const err = await client.subscription().catch((e) => e);
    expect(err).toBeInstanceOf(WarrenApiError);
    expect(err.code).toBe('no_identity');
    expect(await client.exits()).toBe('"list"');
  });
});

describe('randomNonceHex', () => {
  it('is 32 lowercase hex chars and non-repeating', () => {
    const a = randomNonceHex();
    const b = randomNonceHex();
    expect(a).toMatch(/^[0-9a-f]{32}$/);
    expect(a).not.toBe(b);
  });
});

describe('browserProxyTokenTransport', () => {
  // The browser-proxy tier mints out of its own issuance lane (warren-core doc
  // 103): a transport pointed at the session endpoints would take the account's
  // session slot, which is the starvation the separate class exists to avoid.
  it('reads the issuer directory of the browser-proxy class', async () => {
    const { transport, requests } = recordingTransport(() => ok('{"keys":[]}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
    });

    await client.browserProxyTokenTransport().getDirectory();

    expect(requests[0]?.url).toBe('https://api.example.com/v1/browser-proxy/keys');
  });

  it('signs issuance against the browser-proxy endpoint', async () => {
    const { transport, requests } = recordingTransport(() => ok('{"epochs":[]}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
    });

    await client.browserProxyTokenTransport().issue({ epochs: [] });

    expect(requests[0]?.url).toBe('https://api.example.com/v1/browser-proxy/issue');
    expect(requests[0]?.method).toBe('POST');
    expect(header(requests[0], 'X-Warren-PubKey')).toBe(SEED_ADDRESS);
  });

  it('keeps the session transport on the session endpoints', async () => {
    const { transport, requests } = recordingTransport(() => ok('{"keys":[]}'));
    const client = new WarrenApiClient({
      baseUrl: 'https://api.example.com',
      seed: SEED,
      transport,
    });

    await client.tokenTransport().getDirectory();

    expect(requests[0]?.url).toBe('https://api.example.com/v1/tokens/keys');
  });
});

/**
 * A fake API whose clock is `serverOffset` seconds from the device's (fixed at
 * FIXED_NOW). Every answer carries its Date; a signed stamp further than the
 * window from its clock is refused 401, with the contract's clock body when
 * `namesTheClock` and bare otherwise (warren-api before it named the cause).
 */
function skewedServer(
  serverOffset: number,
  opts: { namesTheClock: boolean; sendsDate?: boolean; unsignedDateLag?: number },
) {
  const serverNow = FIXED_NOW + serverOffset;
  const stamps: number[] = [];
  const transport: HttpTransport = {
    async send(req) {
      const ts = req.headers['X-Warren-Timestamp'];
      let status = 200;
      let body = '{"expires_at":1893456000}';
      if (ts !== undefined) {
        stamps.push(Number(ts));
        if (Math.abs(Number(ts) - serverNow) > 60) {
          status = 401;
          body = opts.namesTheClock ? '{"error":"clock_skew"}' : '';
        }
      }
      const res: HttpResponse = { status, body };
      const dateSecs = ts === undefined ? serverNow - (opts.unsignedDateLag ?? 0) : serverNow;
      return opts.sendsDate === false
        ? res
        : { ...res, date: new Date(dateSecs * 1000).toUTCString() };
    },
  };
  return { transport, stamps };
}

function skewedClient(transport: HttpTransport, serverClock?: ServerClock): WarrenApiClient {
  return new WarrenApiClient({
    baseUrl: 'https://api.example.com',
    seed: SEED,
    transport,
    now: () => FIXED_NOW,
    ...(serverClock ? { serverClock } : {}),
  });
}

describe('WarrenApiClient clock correction', () => {
  // Forum topic 219: a clock 91 s fast was refused on every signed call by a
  // server answering a bare 401. The refusal's own Date says why, so the
  // client signs again once, at the server clock.
  it('a device 91 s fast is refused once, then signs at the server clock', async () => {
    const { transport, stamps } = skewedServer(-91, { namesTheClock: false });

    await skewedClient(transport).subscription();

    expect(stamps).toEqual([FIXED_NOW, FIXED_NOW - 91]);
  });

  it('a device 91 s slow is refused once, then signs at the server clock', async () => {
    const { transport, stamps } = skewedServer(91, { namesTheClock: true });

    await skewedClient(transport).subscription();

    expect(stamps).toEqual([FIXED_NOW, FIXED_NOW + 91]);
  });

  // The relay list is public, max-age=60: a cache can hand it back with the
  // Date it was first served under, which must never move a right clock.
  it('a stale Date on an unsigned answer does not move the stamp', async () => {
    const { transport, stamps } = skewedServer(0, { namesTheClock: true, unsignedDateLag: 90 });
    const client = skewedClient(transport);
    await client.exits();

    await client.subscription();

    expect(stamps).toEqual([FIXED_NOW]);
  });

  it('keeps a learned correction for the next calls', async () => {
    const { transport, stamps } = skewedServer(-91, { namesTheClock: false });
    const client = skewedClient(transport);
    await client.subscription();

    await client.subscription();

    expect(stamps).toEqual([FIXED_NOW, FIXED_NOW - 91, FIXED_NOW - 91]);
  });

  it('a corrected stamp refused for another reason is that refusal, after two calls', async () => {
    let call = 0;
    const { transport, requests } = recordingTransport(() => ({
      status: 401,
      body: call++ === 0 ? '{"error":"clock_skew"}' : '',
      date: new Date((FIXED_NOW - 91) * 1000).toUTCString(),
    }));

    const refused = skewedClient(transport).subscription();

    await expect(refused).rejects.toMatchObject({ code: 'server', status: 401 });
    expect(requests).toHaveLength(2);
  });

  it('a right clock is signed once, on the device clock', async () => {
    const { transport, stamps } = skewedServer(0, { namesTheClock: true });
    const client = skewedClient(transport);

    await client.subscription();
    await client.subscription();

    expect(stamps).toEqual([FIXED_NOW, FIXED_NOW]);
  });

  it('a server further ahead than the bound is not followed, and the refusal names the clock', async () => {
    const { transport, stamps } = skewedServer(3_600, { namesTheClock: false });

    const refused = skewedClient(transport).subscription();

    await expect(refused).rejects.toMatchObject({
      code: 'clock_skew',
      status: 401,
      offsetSecs: 3_600,
    });
    expect(stamps).toEqual([FIXED_NOW]);
  });

  it('the clock body names the clock even without a Date', async () => {
    const { transport } = skewedServer(3_600, { namesTheClock: true, sendsDate: false });

    const refused = skewedClient(transport).subscription();

    await expect(refused).rejects.toMatchObject({ code: 'clock_skew', offsetSecs: undefined });
  });

  it('a bare 401 on a right clock stays a server error and is not retried', async () => {
    const { transport, requests } = recordingTransport(() => ({
      status: 401,
      body: '',
      date: new Date(FIXED_NOW * 1000).toUTCString(),
    }));

    const refused = skewedClient(transport).subscription();

    await expect(refused).rejects.toMatchObject({ code: 'server', status: 401 });
    expect(requests).toHaveLength(1);
  });

  it('clients sharing a ServerClock share what it learned', async () => {
    const clock = new ServerClock();
    const first = skewedServer(-91, { namesTheClock: false });
    await skewedClient(first.transport, clock).subscription();

    const second = skewedServer(-91, { namesTheClock: false });
    await skewedClient(second.transport, clock).subscription();

    expect(second.stamps).toEqual([FIXED_NOW - 91]);
  });
});
