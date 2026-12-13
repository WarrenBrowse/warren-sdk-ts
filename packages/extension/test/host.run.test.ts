import { mkdirSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { dirname, join } from 'node:path';
import {
  API_BASE_URL_BY_CHANNEL,
  type HttpTransport,
  MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL,
  SERVER_PUBKEYS_HEX_BY_CHANNEL,
  WarrenApiClient,
  WarrenEnvelopeError,
  parseDeviceIdentity,
} from '@warrenbrowse/sdk-core';
import {
  type NativeProxyEndpoints,
  type NativeProxyOptions,
  type NativeWarrenProxy,
  type ProxyFatalCause,
  type ProxyMetrics,
  fileGenerationStore,
  fileV3MarkStore,
  v3MarkFileName,
} from '@warrenbrowse/sdk-node';
import { describe, expect, it, vi } from 'vitest';
import {
  hostRelayList,
  hostTunnelFactory,
  hostV3MarkPath,
  relayListFloorPath,
  resolveServerPins,
} from '../src/host/run.js';
import { HostSession } from '../src/host/session.js';
import { EXTENSION_PROTOCOL_VERSION, type HostMessage } from '../src/protocol.js';

/** The beta extension's hello: the host pins the keys of the channel it names. */
const BETA_HELLO = {
  id: 0,
  type: 'hello',
  protocol: EXTENSION_PROTOCOL_VERSION,
  channel: 'beta',
} as const;

/** The native addon at its boundary: its connect reports `reported`. */
class ReportingNative implements NativeWarrenProxy {
  readonly address = 'wbTEST';
  constructor(private readonly reported: NativeProxyEndpoints) {}
  onState(): void {}
  async connect(): Promise<NativeProxyEndpoints> {
    return this.reported;
  }
  async shutdown(): Promise<void> {}
  async metrics(): Promise<ProxyMetrics | null> {
    return null;
  }
  async fatalCause(): Promise<ProxyFatalCause | null> {
    return null;
  }
  async verifyEgress(): Promise<void> {}
  async forwardPort(): Promise<never> {
    throw new Error('unused');
  }
}

const LISTENER = { socks5: '127.0.0.1:1080', username: 'warren', password: 'session-secret' };

async function hostOver(reported: NativeProxyEndpoints): Promise<HostMessage[]> {
  const sent: HostMessage[] = [];
  const session = new HostSession({
    // A configured pin keeps the factory offline (no TOFU fetch).
    createTunnel: hostTunnelFactory(
      { serverPubkeyPin: '00'.repeat(32) },
      () => new ReportingNative(reported),
    ),
    send: (message) => sent.push(message),
  });
  await session.handle(BETA_HELLO);
  sent.length = 0;
  await session.handle({ id: 1, type: 'connect', mnemonic: 'test mnemonic' });
  await session.handle({ id: 2, type: 'status' });
  return sent;
}

describe('the Node host tunnel factory', () => {
  it('keeps the extension device where the engine registers it, as a browser', async () => {
    const stateDir = mkdtempSync(join(tmpdir(), 'warren-host-'));
    let handed: NativeProxyOptions | null = null;
    const session = new HostSession({
      createTunnel: hostTunnelFactory({ serverPubkeyPin: '00'.repeat(32), stateDir }, (options) => {
        handed = options;
        return new ReportingNative(LISTENER);
      }),
      send: () => undefined,
    });
    const device = { id: 'AAECAwQFBgcICQoLDA0ODw', name: 'calm heron', appVersion: '0.1.8' };

    await session.handle(BETA_HELLO);
    await session.handle({ id: 1, type: 'connect', mnemonic: 'test mnemonic', device });

    const identityPath = join(stateDir, 'devices', 'AAECAwQFBgcICQoLDA0ODw.json');
    expect(handed).toMatchObject({
      device: { identityPath, platform: 'browser', appVersion: '0.1.8' },
    });
    expect(parseDeviceIdentity(readFileSync(identityPath, 'utf8'))).toEqual({
      deviceId: 'AAECAwQFBgcICQoLDA0ODw',
      name: 'calm heron',
    });
  });

  it('registers no device for an extension that names none', async () => {
    let handed: NativeProxyOptions | null = null;
    const session = new HostSession({
      createTunnel: hostTunnelFactory({ serverPubkeyPin: '00'.repeat(32) }, (options) => {
        handed = options;
        return new ReportingNative(LISTENER);
      }),
      send: () => undefined,
    });

    await session.handle(BETA_HELLO);
    await session.handle({ id: 1, type: 'connect', mnemonic: 'test mnemonic' });

    expect(handed).not.toHaveProperty('device');
  });

  it('pins the directory root and every server key of the channel the extension names', async () => {
    let handed: NativeProxyOptions | null = null;
    let pin: string | undefined;
    const session = new HostSession({
      createTunnel: hostTunnelFactory({}, (options, serverPubkeyPin) => {
        handed = options;
        pin = serverPubkeyPin;
        return new ReportingNative(LISTENER);
      }),
      send: () => undefined,
    });

    await session.handle(BETA_HELLO);
    await session.handle({ id: 1, type: 'connect', mnemonic: 'test mnemonic' });

    expect(handed).toMatchObject({
      multihopRootPinsHex: [...MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL.beta],
    });
    expect([pin, ...((handed as NativeProxyOptions | null)?.serverPubkeyPins ?? [])]).toEqual([
      ...SERVER_PUBKEYS_HEX_BY_CHANNEL.beta,
    ]);
  });

  it('hands the exit the engine names to the connect and status answers', async () => {
    const exit = { country: 'RO', city: 'Bucharest' };
    const [connected, status] = await hostOver({ ...LISTENER, exit });
    expect(connected).toMatchObject({ id: 1, ok: true, type: 'connect', exit });
    expect(status).toMatchObject({ id: 2, ok: true, state: 'connected', exit });
  });

  it('names no exit when the engine reports none, as on the failover datapath', async () => {
    const [connected, status] = await hostOver({ ...LISTENER, exit: null });
    expect(connected).toMatchObject({ id: 1, ok: true, type: 'connect' });
    expect(connected).not.toHaveProperty('exit');
    expect(status).not.toHaveProperty('exit');
  });
});

describe('the Node host server pin', () => {
  it('pins every key of the channel when none is configured, without trusting the first signer', () => {
    expect(resolveServerPins({}, 'beta')).toEqual([...SERVER_PUBKEYS_HEX_BY_CHANNEL.beta]);
  });

  it('pins each channel its own keys rather than borrow another', () => {
    expect(resolveServerPins({}, 'prod')).toEqual([...SERVER_PUBKEYS_HEX_BY_CHANNEL.prod]);
    expect(resolveServerPins({}, 'prod')).not.toEqual(resolveServerPins({}, 'beta'));
  });

  it('keeps a configured pin', () => {
    expect(resolveServerPins({ serverPubkeyPin: 'ab'.repeat(32) }, 'prod')).toEqual([
      'ab'.repeat(32),
    ]);
  });
});

describe('the Node host relay list', () => {
  const legacy = (() => {
    const vector = JSON.parse(
      readFileSync(new URL('../../../vectors/relays.json', import.meta.url), 'utf8'),
    ) as { signed_json: unknown };
    return typeof vector.signed_json === 'string'
      ? vector.signed_json
      : JSON.stringify(vector.signed_json);
  })();
  const legacyPin = (JSON.parse(legacy) as { server_pubkey_hex: string }).server_pubkey_hex;

  function api(routes: Record<string, { status: number; body: string }>) {
    const asked: string[] = [];
    const transport: HttpTransport = {
      async send(request) {
        const path = new URL(request.url).pathname;
        asked.push(path);
        return routes[path] ?? { status: 404, body: '' };
      },
    };
    return {
      client: new WarrenApiClient({
        baseUrl: 'https://api.example.com',
        transport,
      }),
      asked,
    };
  }
  const stateDir = () => mkdtempSync(join(tmpdir(), 'warren-host-anchors-'));

  it('asks /v3 under the channel anchor first, and /v1 only on its 404', async () => {
    const { client, asked } = api({
      '/v1/exits': { status: 200, body: legacy },
    });
    // The vector list is not signed by a beta key: reaching /v1 is what is checked.
    await expect(hostRelayList({ stateDir: stateDir() }, 'beta', client)).rejects.toMatchObject({
      code: 'server_pubkey_mismatch',
    });
    expect(asked).toEqual([
      '/v3/anchors/server/succession',
      '/v3/anchors/multihop_root/succession',
      '/v3/exits',
      '/v1/exits',
    ]);
  });

  it('never reads /v1 when the /v3 list is refused', async () => {
    const forged = JSON.stringify({
      schema: 'warren/relay-list/v3',
      body: '{}',
      signatures: [],
    });
    const { client, asked } = api({
      '/v3/exits': { status: 200, body: forged },
      '/v1/exits': { status: 200, body: legacy },
    });
    await expect(hostRelayList({ stateDir: stateDir() }, 'beta', client)).rejects.toBeInstanceOf(
      WarrenEnvelopeError,
    );
    expect(asked).not.toContain('/v1/exits');
  });

  /** Before the legacy vector's `expires_at`, 1784083112. */
  const beforeExpiry = () => 1_784_000_000;

  it('reads the frozen list under a configured pin', async () => {
    const { client, asked } = api({
      '/v1/exits': { status: 200, body: legacy },
    });
    const list = await hostRelayList(
      { serverPubkeyPin: legacyPin, stateDir: stateDir() },
      'beta',
      client,
      beforeExpiry,
    );
    expect(list.serverPubkeyHex).toBe(legacyPin);
    expect(asked).toEqual(['/v1/exits']);
  });

  it('refuses an expired list under a configured pin', async () => {
    const { client } = api({ '/v1/exits': { status: 200, body: legacy } });
    await expect(
      hostRelayList(
        { serverPubkeyPin: legacyPin, stateDir: stateDir() },
        'beta',
        client,
        () => 1_784_083_112,
      ),
    ).rejects.toMatchObject({ code: 'expired' });
  });

  it('keeps the floor in its state directory, so a restarted host refuses an older list', async () => {
    const config = { serverPubkeyPin: legacyPin, stateDir: stateDir() };
    const { client } = api({ '/v1/exits': { status: 200, body: legacy } });
    await hostRelayList(config, 'beta', client, beforeExpiry);
    const kept = fileGenerationStore(relayListFloorPath(config, 'beta'));
    expect(kept.loadFloor()).toBe(1);
    kept.storeFloor(2);
    await expect(hostRelayList(config, 'beta', client, beforeExpiry)).rejects.toMatchObject({
      code: 'rolled_back',
    });
  });

  it('keeps the /v3 marks in its state directory, so a restarted host refuses a 404 on a marked route', async () => {
    const config = { stateDir: stateDir() };
    // What a host that verified a /v3 list under the beta anchor left behind.
    fileV3MarkStore(hostV3MarkPath(config, 'beta')).storeRoutes(['/v3/exits']);
    const { client, asked } = api({ '/v1/exits': { status: 200, body: legacy } });
    await expect(hostRelayList(config, 'beta', client, beforeExpiry)).rejects.toMatchObject({
      name: 'WarrenApiError',
      status: 404,
    });
    expect(asked).not.toContain('/v1/exits');
  });

  it.each([
    ['does not parse', '{"routes":["/v3/exits"]}'],
    ['is empty', ''],
  ])(
    'starts when its /v3 marks file %s, healed to every route marked: a 404 on /v3 never reaches /v1',
    async (_, content) => {
      // Read as no mark, the file would let a 404 on a marked route reach /v1.
      const config = { stateDir: stateDir() };
      const marks = hostV3MarkPath(config, 'beta');
      mkdirSync(dirname(marks), { recursive: true });
      writeFileSync(marks, content);
      const { client, asked } = api({ '/v1/exits': { status: 200, body: legacy } });
      const emitted = vi.spyOn(process, 'emitWarning').mockImplementation(() => undefined);
      try {
        await expect(hostRelayList(config, 'beta', client, beforeExpiry)).rejects.toMatchObject({
          name: 'WarrenApiError',
          status: 404,
        });
        expect(emitted).toHaveBeenCalledTimes(1);
      } finally {
        emitted.mockRestore();
      }
      expect(asked).toContain('/v3/exits');
      expect(asked).not.toContain('/v1/exits');
      expect(JSON.parse(readFileSync(marks, 'utf8'))).toEqual({ all_routes_marked: true });
    },
  );

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'refuses its state directory when it takes no new /v3 marks file',
    async () => {
      const config = { stateDir: stateDir() };
      mkdirSync(dirname(hostV3MarkPath(config, 'beta')), { mode: 0o500 });
      const { client, asked } = api({ '/v1/exits': { status: 200, body: legacy } });
      await expect(hostRelayList(config, 'beta', client, beforeExpiry)).rejects.toMatchObject({
        code: 'config',
        message: 'the helper state directory is not usable',
      });
      expect(asked).toEqual([]);
    },
  );

  it('keeps the /v3 marks of each API apart, beside the anchors', () => {
    const config = { stateDir: stateDir() };
    expect(hostV3MarkPath(config, 'prod')).not.toBe(hostV3MarkPath(config, 'beta'));
    expect(hostV3MarkPath(config, 'beta')).toBe(
      join(config.stateDir, 'v3-marks', v3MarkFileName(API_BASE_URL_BY_CHANNEL.beta)),
    );
    expect(hostV3MarkPath({ ...config, apiBase: 'https://api.example.com' }, 'beta')).toBe(
      hostV3MarkPath({ ...config, apiBase: 'https://api.example.com' }, 'prod'),
    );
  });

  it('keeps one floor per API, so a list of the beta API never holds the prod list back', async () => {
    // Each API counts its own generations: the beta one may run far ahead.
    const config = { serverPubkeyPin: legacyPin, stateDir: stateDir() };
    const { client } = api({ '/v1/exits': { status: 200, body: legacy } });
    fileGenerationStore(relayListFloorPath(config, 'beta')).storeFloor(5);
    const list = await hostRelayList(config, 'prod', client, beforeExpiry);
    expect(list.generation).toBe(1);
    expect(relayListFloorPath(config, 'prod')).not.toBe(relayListFloorPath(config, 'beta'));
    expect(relayListFloorPath({ ...config, apiBase: 'https://api.example.com' }, 'beta')).toBe(
      relayListFloorPath({ ...config, apiBase: 'https://api.example.com' }, 'prod'),
    );
  });
});
