import { API_BASE_URL_BY_CHANNEL, type ProductChannel, apiBaseUrl } from '@warrenbrowse/sdk-core';
import { describe, expect, it } from 'vitest';
import { callerAllowed, configFromEnv, hostApiBase } from '../src/host/run.js';
import { HostSession, type HostTunnel, type HostTunnelFactory } from '../src/host/session.js';
import {
  EXTENSION_PROTOCOL_VERSION,
  type ExtensionTunnelExit,
  type HostDatapath,
  type HostMessage,
} from '../src/protocol.js';

const LISTENERS = { socks5: '127.0.0.1:1080', http: '127.0.0.1:8118' };
const AUTH = { username: 'warren', password: 'session-secret' };

class FakeTunnel implements HostTunnel {
  shutdownCalls = 0;
  onStateCb: ((state: string) => void) | undefined;
  seenMnemonic: string | undefined;
  seenConnect: unknown;
  constructor(
    private readonly failWith?: string,
    private readonly auth: Partial<typeof AUTH> = AUTH,
    private readonly exit?: ExtensionTunnelExit,
  ) {}

  async connect(options?: unknown): Promise<
    { socks5: string; http?: string; username: string; password: string } & {
      exit?: ExtensionTunnelExit;
    }
  > {
    this.seenConnect = options;
    if (this.failWith) {
      throw Object.assign(new Error(this.failWith), { code: 'api' });
    }
    this.onStateCb?.('connected');
    return {
      ...LISTENERS,
      ...this.auth,
      ...(this.exit ? { exit: this.exit } : {}),
    } as typeof LISTENERS & typeof AUTH;
  }
  async shutdown(): Promise<void> {
    this.shutdownCalls += 1;
  }
}

const M = 'test mnemonic';

function makeSession(
  tunnel: FakeTunnel = new FakeTunnel(),
  extras: {
    listExits?: (
      channel: ProductChannel | undefined,
    ) => Promise<{ country: string; city: string; active: boolean }[]>;
    accountStatus?: (
      mnemonic: string,
      channel: ProductChannel | undefined,
    ) => Promise<{ expiresAt: number }>;
    datapathStatus?: () => HostDatapath;
  } = {},
) {
  const sent: HostMessage[] = [];
  let seenInit: Parameters<HostTunnelFactory>[2];
  const factory: HostTunnelFactory = async (mnemonic, onState, init) => {
    tunnel.seenMnemonic = mnemonic;
    tunnel.onStateCb = onState;
    seenInit = init;
    return tunnel;
  };
  const session = new HostSession({
    createTunnel: factory,
    send: (m) => sent.push(m),
    ...extras,
  });
  return { session, sent, tunnel, seenInit: () => seenInit };
}

describe('HostSession', () => {
  it('answers hello with the protocol version only (identity-less host)', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 1, type: 'hello', protocol: EXTENSION_PROTOCOL_VERSION });
    expect(sent[0]).toEqual({
      id: 1,
      ok: true,
      type: 'hello',
      protocol: EXTENSION_PROTOCOL_VERSION,
    });
  });

  it('rejects an unknown protocol version', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 1, type: 'hello', protocol: 42 });
    expect(sent[0]).toMatchObject({ id: 1, ok: false, code: 'protocol' });
  });

  it('refuses a protocol 2 extension, which does not name its channel', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 1, type: 'hello', protocol: 2 });
    expect(sent[0]).toMatchObject({ id: 1, ok: false, code: 'protocol' });
  });

  it('reaches the API of the channel the extension names at hello', async () => {
    const seen: unknown[] = [];
    const { session, seenInit } = makeSession(new FakeTunnel(), {
      listExits: async (channel) => {
        seen.push(['exits', channel]);
        return [];
      },
      accountStatus: async (_mnemonic, channel) => {
        seen.push(['account', channel]);
        return { expiresAt: 1 };
      },
    });
    await session.handle({
      id: 1,
      type: 'hello',
      protocol: EXTENSION_PROTOCOL_VERSION,
      channel: 'beta',
    });
    await session.handle({ id: 2, type: 'exits' });
    await session.handle({ id: 3, type: 'account', mnemonic: M });
    await session.handle({ id: 4, type: 'connect', mnemonic: M });
    expect(seen).toEqual([
      ['exits', 'beta'],
      ['account', 'beta'],
    ]);
    expect(seenInit()).toEqual({ channel: 'beta' });
  });

  it('refuses a hello naming a channel it does not know', async () => {
    const { session, sent } = makeSession();
    await session.handle({
      id: 1,
      type: 'hello',
      protocol: EXTENSION_PROTOCOL_VERSION,
      channel: 'staging' as never,
    });
    expect(sent[0]).toMatchObject({ id: 1, ok: false, code: 'protocol' });
  });

  it('refuses a protocol 1 extension, which cannot answer its listeners', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 1, type: 'hello', protocol: 1 });
    expect(sent[0]).toMatchObject({ id: 1, ok: false, code: 'protocol' });
  });

  it('connects with the per-request mnemonic and forwards tunnel state events', async () => {
    const { session, sent, tunnel } = makeSession();
    await session.handle({ id: 2, type: 'connect', mnemonic: M, selector: { country: 'NL' } });

    expect(tunnel.seenMnemonic).toBe(M);
    expect(sent).toContainEqual({ type: 'state', state: 'connected' });
    expect(sent).toContainEqual({
      id: 2,
      ok: true,
      type: 'connect',
      endpoints: LISTENERS,
      auth: AUTH,
    });
  });

  it('fails the connect and tears the tunnel down when it hands over no credentials', async () => {
    const tunnel = new FakeTunnel(undefined, { username: 'warren' });
    const { session, sent } = makeSession(tunnel);
    await session.handle({ id: 3, type: 'connect', mnemonic: M });

    expect(sent.at(-1)).toMatchObject({ id: 3, ok: false, code: 'protocol' });
    expect(tunnel.shutdownCalls).toBe(1);
  });

  it('maps a tunnel failure to an error response and tears the tunnel down', async () => {
    const tunnel = new FakeTunnel('subscription expired');
    const { session, sent } = makeSession(tunnel);
    await session.handle({ id: 3, type: 'connect', mnemonic: M });

    expect(sent[0]).toMatchObject({ id: 3, ok: false, code: 'api' });
    expect(tunnel.shutdownCalls).toBe(1);
  });

  it('rejects a second connect while connected', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 1, type: 'connect', mnemonic: M });
    await session.handle({ id: 2, type: 'connect', mnemonic: M });
    expect(sent.at(-1)).toMatchObject({ id: 2, ok: false, code: 'already_connected' });
  });

  it('status reflects the lifecycle and disconnect shuts the tunnel down', async () => {
    const { session, sent, tunnel } = makeSession();
    await session.handle({ id: 1, type: 'status' });
    expect(sent[0]).toMatchObject({ id: 1, ok: true, state: 'disconnected' });

    await session.handle({ id: 2, type: 'connect', mnemonic: M });
    await session.handle({ id: 3, type: 'status' });
    expect(sent.at(-1)).toEqual({
      id: 3,
      ok: true,
      type: 'status',
      state: 'connected',
      endpoints: LISTENERS,
    });

    await session.handle({ id: 4, type: 'disconnect' });
    expect(tunnel.shutdownCalls).toBe(1);
    await session.handle({ id: 5, type: 'status' });
    expect(sent.at(-1)).toMatchObject({ id: 5, ok: true, state: 'disconnected' });
  });

  it('names the exit its tunnel lands on in the connect answer and in status, until teardown', async () => {
    const exit = { country: 'RO', city: 'Bucharest' };
    const { session, sent } = makeSession(new FakeTunnel(undefined, AUTH, exit));
    await session.handle({ id: 1, type: 'connect', mnemonic: M });
    expect(sent.at(-1)).toEqual({
      id: 1,
      ok: true,
      type: 'connect',
      endpoints: LISTENERS,
      auth: AUTH,
      exit,
    });

    await session.handle({ id: 2, type: 'status' });
    expect(sent.at(-1)).toMatchObject({ id: 2, state: 'connected', exit });

    await session.handle({ id: 3, type: 'disconnect' });
    await session.handle({ id: 4, type: 'status' });
    expect(sent.at(-1)).not.toHaveProperty('exit');
  });

  it('names the exit a held tunnel leaves through and where it stands, in status', async () => {
    const chosen = { country: 'NL', city: 'Amsterdam' };
    const fallback = { country: 'DE', city: 'Frankfurt' };
    const tunnel = Object.assign(new FakeTunnel(undefined, AUTH, chosen), {
      pin: 'outside' as string | undefined,
      inUse: fallback as ExtensionTunnelExit | undefined,
      async pinState() {
        return this.pin as 'outside' | undefined;
      },
      async exitInUse() {
        return this.inUse;
      },
    });
    const { session, sent } = makeSession(tunnel);
    await session.handle({ id: 1, type: 'connect', mnemonic: M });
    expect(sent.at(-1)).toMatchObject({ id: 1, ok: true, exit: chosen });

    await session.handle({ id: 2, type: 'status' });
    expect(sent.at(-1)).toMatchObject({
      id: 2,
      state: 'connected',
      pin: 'outside',
      exit: fallback,
    });

    tunnel.pin = 'unavailable';
    tunnel.inUse = undefined;
    await session.handle({ id: 3, type: 'status' });
    expect(sent.at(-1)).toMatchObject({ id: 3, pin: 'unavailable' });
    expect(sent.at(-1), 'no session leaves anywhere').not.toHaveProperty('exit');

    tunnel.pin = undefined;
    await session.handle({ id: 4, type: 'status' });
    expect(sent.at(-1), 'a fixed session keeps the exit it connected to').toMatchObject({
      id: 4,
      exit: chosen,
    });
    expect(sent.at(-1)).not.toHaveProperty('pin');
  });

  it('names no exit when its tunnel reports none or a malformed one', async () => {
    const malformed = { country: 42, city: 'Bucharest' } as unknown as ExtensionTunnelExit;
    for (const tunnel of [new FakeTunnel(), new FakeTunnel(undefined, AUTH, malformed)]) {
      const { session, sent } = makeSession(tunnel);
      await session.handle({ id: 1, type: 'connect', mnemonic: M });
      expect(sent.at(-1)).toMatchObject({ id: 1, ok: true });
      expect(sent.at(-1)).not.toHaveProperty('exit');
    }
  });

  it('answers an unknown or malformed request with a protocol error, without crashing', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 9, type: 'reboot' } as never);
    expect(sent[0]).toMatchObject({ id: 9, ok: false, code: 'protocol' });
    await session.handle(null as never);
    expect(sent).toHaveLength(1);
  });

  it('holds a choice strictly unless the extension says it reads pin', async () => {
    for (const [asked, held] of [
      [undefined, 'strict'],
      ['strict', 'strict'],
      ['prefer', 'prefer'],
    ] as const) {
      const { session, tunnel } = makeSession();
      await session.handle({
        id: 20,
        type: 'connect',
        mnemonic: M,
        selector: { country: 'NL' },
        ...(asked ? { pinPolicy: asked } : {}),
      });
      expect(tunnel.seenConnect, String(asked)).toMatchObject({ pinPolicy: held });
    }
  });

  it('forwards the entry selector to the tunnel connect', async () => {
    const { session, tunnel } = makeSession();
    await session.handle({
      id: 20,
      type: 'connect',
      mnemonic: M,
      selector: { country: 'DE' },
      entrySelector: { country: 'NL' },
    });
    expect(tunnel.seenConnect).toMatchObject({ entrySelector: { country: 'NL' } });
  });

  it('registers the tunnel as the device the extension names', async () => {
    const { session, seenInit } = makeSession();
    const device = { id: 'AAECAwQFBgcICQoLDA0ODw', name: 'calm heron', appVersion: '0.1.8' };

    await session.handle({ id: 13, type: 'connect', mnemonic: M, device });

    expect(seenInit()?.device).toEqual(device);
  });

  it('refuses a malformed device before any tunnel', async () => {
    for (const device of [
      { id: 'AAECAwQFBgcICQoLDA0O', name: 'calm heron', appVersion: '0.1.8' },
      { id: 'AAECAwQFBgcICQoLDA0ODw', name: ' ', appVersion: '0.1.8' },
      { id: 'AAECAwQFBgcICQoLDA0ODw', name: 'calm heron', appVersion: '' },
    ]) {
      const { session, sent, seenInit } = makeSession();

      await session.handle({ id: 14, type: 'connect', mnemonic: M, device });

      expect(seenInit(), JSON.stringify(device)).toBeUndefined();
      expect(sent.at(-1)).toMatchObject({ id: 14, ok: false, code: 'protocol' });
    }
  });

  it('passes the DAITA flag through to the tunnel factory', async () => {
    const { session, seenInit } = makeSession();
    await session.handle({ id: 12, type: 'connect', mnemonic: M, daita: true });
    expect(seenInit()).toEqual({ daita: true });
  });

  it('lists exit locations from the discovery source', async () => {
    const locations = [
      { country: 'NL', city: 'Amsterdam', active: true },
      { country: 'SG', city: 'Singapore', active: true },
    ];
    const { session, sent } = makeSession(new FakeTunnel(), {
      listExits: async () => locations,
    });
    await session.handle({ id: 7, type: 'exits' });
    expect(sent[0]).toEqual({ id: 7, ok: true, type: 'exits', locations });
  });

  it('maps an exits discovery failure to a typed error', async () => {
    const { session, sent } = makeSession(new FakeTunnel(), {
      listExits: async () => {
        throw Object.assign(new Error('list expired'), { code: 'expired' });
      },
    });
    await session.handle({ id: 8, type: 'exits' });
    expect(sent[0]).toMatchObject({ id: 8, ok: false, code: 'expired' });
  });

  it('rejects exits when the host has no discovery source', async () => {
    const { session, sent } = makeSession();
    await session.handle({ id: 9, type: 'exits' });
    expect(sent[0]).toMatchObject({ id: 9, ok: false, code: 'protocol' });
  });

  it('reports the account subscription using the per-request mnemonic', async () => {
    let seen: string | undefined;
    const { session, sent } = makeSession(new FakeTunnel(), {
      accountStatus: async (mnemonic) => {
        seen = mnemonic;
        return { expiresAt: 1790000000 };
      },
    });
    await session.handle({ id: 10, type: 'account', mnemonic: M });
    expect(seen).toBe(M);
    expect(sent[0]).toEqual({ id: 10, ok: true, type: 'account', expiresAt: 1790000000 });
  });

  it('maps an account failure to a typed error', async () => {
    const { session, sent } = makeSession(new FakeTunnel(), {
      accountStatus: async () => {
        throw Object.assign(new Error('no sub'), { code: 'api' });
      },
    });
    await session.handle({ id: 11, type: 'account', mnemonic: M });
    expect(sent[0]).toMatchObject({ id: 11, ok: false, code: 'api' });
  });

  it('close() tears down a live tunnel (browser gone means fail-closed)', async () => {
    const { session, tunnel } = makeSession();
    await session.handle({ id: 1, type: 'connect', mnemonic: M });
    await session.close();
    expect(tunnel.shutdownCalls).toBe(1);
  });

  // A connect answers once its first session is up, which can take its whole
  // bound. The addon ends that wait when the tunnel is shut down, as
  // `ProxyTunnel.shutdown` does; the session must ask for it.
  it('a disconnect ends a connect still waiting for its first session at once', async () => {
    const tunnel = new WaitingTunnel();
    const { session, sent } = makeSession(tunnel);
    const connecting = session.handle({ id: 1, type: 'connect', mnemonic: M });
    await tunnel.dialing;
    await session.handle({ id: 2, type: 'disconnect' });
    await connecting;

    expect(sent.find((m) => 'id' in m && m.id === 1)).toMatchObject({ ok: false, code: 'tunnel' });
    expect(tunnel.shutdownCalls).toBeGreaterThanOrEqual(1);
    await session.handle({ id: 3, type: 'status' });
    expect(sent.at(-1)).toEqual({ id: 3, ok: true, type: 'status', state: 'disconnected' });
  });

  it('the browser leaving ends a connect still waiting for its first session at once', async () => {
    const tunnel = new WaitingTunnel();
    const { session, sent } = makeSession(tunnel);
    const connecting = session.handle({ id: 1, type: 'connect', mnemonic: M });
    await tunnel.dialing;
    await session.close();
    await connecting;

    expect(sent.find((m) => 'id' in m && m.id === 1)).toMatchObject({ ok: false });
    expect(tunnel.shutdownCalls).toBeGreaterThanOrEqual(1);
  });

  it('a tunnel that comes up after a disconnect is shut down, never kept', async () => {
    // A tunnel that ignores the shutdown asked while it dials, and lands.
    const tunnel = new WaitingTunnel({ landsAnyway: true });
    const { session, sent } = makeSession(tunnel);
    const connecting = session.handle({ id: 1, type: 'connect', mnemonic: M });
    await tunnel.dialing;
    await session.handle({ id: 2, type: 'disconnect' });
    tunnel.land();
    await connecting;

    expect(sent.find((m) => 'id' in m && m.id === 1)).toMatchObject({ ok: false, code: 'tunnel' });
    expect(tunnel.shutdownCalls).toBeGreaterThanOrEqual(1);
    await session.handle({ id: 3, type: 'status' });
    expect(sent.at(-1)).toEqual({ id: 3, ok: true, type: 'status', state: 'disconnected' });
  });
});

/** A tunnel whose connect waits for its first session: a shutdown ends the
 * wait with the addon's `tunnel` refusal, unless `landsAnyway`, where only
 * {@link land} ends it, with listeners. */
class WaitingTunnel extends FakeTunnel {
  readonly dialing: Promise<void>;
  private dialed!: () => void;
  private settle: ((outcome: Error | undefined) => void) | undefined;
  constructor(private readonly options: { landsAnyway?: boolean } = {}) {
    super();
    this.dialing = new Promise((resolve) => {
      this.dialed = resolve;
    });
  }
  override async connect(options?: unknown) {
    const outcome = await new Promise<Error | undefined>((resolve) => {
      this.settle = resolve;
      this.dialed();
    });
    if (outcome) throw outcome;
    return super.connect(options);
  }
  land(): void {
    this.settle?.(undefined);
  }
  override async shutdown(): Promise<void> {
    await super.shutdown();
    if (!this.options.landsAnyway) {
      this.settle?.(Object.assign(new Error('shut down while connecting'), { code: 'tunnel' }));
    }
  }
}

describe('callerAllowed', () => {
  const argv = ['/usr/bin/node', 'run-host.mjs', 'chrome-extension://abcdefghijklmnop/'];

  it('accepts any caller when no allowlist is configured', () => {
    expect(callerAllowed(argv, [])).toBe(true);
  });

  it('matches by bare extension id or full origin', () => {
    expect(callerAllowed(argv, ['abcdefghijklmnop'])).toBe(true);
    expect(callerAllowed(argv, ['chrome-extension://abcdefghijklmnop/'])).toBe(true);
    expect(callerAllowed(argv, ['otherextensionid'])).toBe(false);
  });

  it('matches a Firefox gecko id passed verbatim in argv', () => {
    // Firefox hands the host the manifest path plus the extension id, not an origin.
    const firefoxArgv = [
      '/usr/bin/node',
      'run-host.mjs',
      '/path/to/manifest.json',
      'warren@warrenbrowse.com',
    ];
    expect(callerAllowed(firefoxArgv, ['warren@warrenbrowse.com'])).toBe(true);
    expect(callerAllowed(firefoxArgv, ['other@example.com'])).toBe(false);
  });
});

describe('hostApiBase', () => {
  it("follows the channel the extension named, whatever the host's own build", () => {
    expect(hostApiBase({}, 'beta')).toBe(API_BASE_URL_BY_CHANNEL.beta);
    expect(hostApiBase({}, 'prod')).toBe(API_BASE_URL_BY_CHANNEL.prod);
  });

  it('keeps an explicit WARREN_API_BASE over the channel', () => {
    const config = configFromEnv({ WARREN_API_BASE: 'https://api.example.test' });
    expect(hostApiBase(config, 'beta')).toBe('https://api.example.test');
  });

  it('falls back to the compiled channel when the extension named none', () => {
    expect(hostApiBase(configFromEnv({}), undefined)).toBe(apiBaseUrl);
  });
});

/**
 * The native addon is built apart from the host's scripts, so a host can run
 * on one from an older SDK. The hello says so before the extension asks for a
 * tunnel, so the setup page can name the one command that fixes it.
 */
describe('HostSession native datapath', () => {
  it('reports the state of its native datapath at hello', async () => {
    const { session, sent } = makeSession(new FakeTunnel(), { datapathStatus: () => 'outdated' });
    await session.handle({ id: 1, type: 'hello', protocol: EXTENSION_PROTOCOL_VERSION });
    expect(sent[0]).toEqual({
      id: 1,
      ok: true,
      type: 'hello',
      protocol: EXTENSION_PROTOCOL_VERSION,
      datapath: 'outdated',
    });
  });

  it('reads the datapath at each hello rather than once', async () => {
    let status: HostDatapath = 'outdated';
    const { session, sent } = makeSession(new FakeTunnel(), { datapathStatus: () => status });
    await session.handle({ id: 1, type: 'hello', protocol: EXTENSION_PROTOCOL_VERSION });
    status = 'ready';
    await session.handle({ id: 2, type: 'hello', protocol: EXTENSION_PROTOCOL_VERSION });
    expect(sent.map((m) => (m as { datapath?: HostDatapath }).datapath)).toEqual([
      'outdated',
      'ready',
    ]);
  });

  it('answers a connect on an outdated datapath with its own code', async () => {
    const { sent } = makeSession();
    const session = new HostSession({
      createTunnel: async () => {
        throw Object.assign(new Error('rebuild the addon'), { code: 'outdated' });
      },
      send: (m) => sent.push(m),
    });
    await session.handle({ id: 1, type: 'connect', mnemonic: M });
    expect(sent.at(-1)).toMatchObject({ id: 1, ok: false, code: 'outdated' });
  });
});
