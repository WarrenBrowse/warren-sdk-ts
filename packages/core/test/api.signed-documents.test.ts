import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  BROWSER_PROXY_DIRECTORY_PATH,
  ENVELOPE_SCHEMAS,
  type HttpRequest,
  type HttpResponse,
  type HttpTransport,
  InMemoryAnchorStore,
  InMemoryGenerationStore,
  InMemoryV3MarkStore,
  MAX_ENVELOPE_LEN,
  SESSION_TOKEN_DIRECTORY_PATH,
  SignedDocumentReader,
  type SignedDocumentReaderOptions,
  V3_ALL_ROUTES_MARKED,
  WarrenApiClient,
  WarrenApiError,
  WarrenDirectoryError,
  WarrenDiscoveryError,
  WarrenDocumentError,
  WarrenEnvelopeError,
  markedByAll,
  parseV3Marks,
} from '../src/index.js';
import { type VectorAnchor, anchorOf as vectorAnchorOf } from './fixtures/sig-vectors.js';
import { directoryMinter } from './fixtures/v3-directory.js';
import { anchorOf, envelope, holder } from './fixtures/v3-documents.js';

/**
 * The `/v3` reads: a `404` sends a read to the legacy route; any other
 * failure, a refused signature included, throws without touching it; a
 * document refused under the held anchor follows the succession chain and is
 * verified once more, and the anchor reached is persisted.
 */
function load<T>(name: string): T {
  return JSON.parse(
    readFileSync(fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url)), 'utf8'),
  ) as T;
}

const legacyVector = load<{ signed_json: unknown }>('relays.json');
const legacyList =
  typeof legacyVector.signed_json === 'string'
    ? legacyVector.signed_json
    : JSON.stringify(legacyVector.signed_json);
const legacyPin = (JSON.parse(legacyList) as { server_pubkey_hex: string }).server_pubkey_hex;
const listBody = JSON.stringify(load<{ body: unknown }>('relays_v3.json').body);
const succession = load<{
  signed_statements: Record<string, string>;
  cases: { name: string; start: VectorAnchor }[];
}>('succession_v1.json');
const generationZero = succession.cases[0]?.start;
if (generationZero === undefined) throw new Error('the succession corpus has a start anchor');
const st = (name: string) => succession.signed_statements[name] ?? '';

type Route = (count: number) => HttpResponse;

/** A transport answering each path from `routes`, `404` otherwise, recording every path asked. */
function api(routes: Record<string, Route>) {
  const asked: string[] = [];
  const transport: HttpTransport = {
    async send(request: HttpRequest): Promise<HttpResponse> {
      const path = new URL(request.url).pathname;
      asked.push(path);
      const route = routes[path];
      return route ? route(asked.filter((p) => p === path).length) : { status: 404, body: '' };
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

const ok =
  (body: string): Route =>
  () => ({ status: 200, body });
const server = holder('v3-test-server');

/** Before both lists expire: the legacy vector's `expires_at` is 1784083112, the `/v3` one's 1800086400. */
const LIST_NOW = 1_784_000_000;

function reader(
  client: WarrenApiClient,
  store = new InMemoryAnchorStore(),
  extra: Partial<SignedDocumentReaderOptions> = {},
) {
  return new SignedDocumentReader({
    client,
    channel: 'beta',
    anchors: { server: anchorOf([server]) },
    serverPins: [legacyPin],
    anchorStore: store,
    now: () => LIST_NOW,
    ...extra,
  });
}

/** A floor already at `generation`. */
function floorAt(generation: number): InMemoryGenerationStore {
  const store = new InMemoryGenerationStore();
  store.storeFloor(generation);
  return store;
}

describe('SignedDocumentReader: the /v3 route and its fallback', () => {
  it('reads the relay list from /v3 under the server anchor', async () => {
    const { client, asked } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server])),
    });
    const list = await reader(client).relayList();
    expect(list.generation).toBe(42);
    expect(asked).not.toContain('/v1/exits');
  });

  it('falls back to the legacy route when /v3 answers 404', async () => {
    const { client, asked } = api({ '/v1/exits': ok(legacyList) });
    const list = await reader(client).relayList();
    expect(list.serverPubkeyHex).toBe(legacyPin);
    expect(asked).toContain('/v3/exits');
    expect(asked).toContain('/v1/exits');
  });

  it('does not fall back on a 500', async () => {
    const { client, asked } = api({
      '/v3/exits': () => ({ status: 500, body: '' }),
      '/v1/exits': ok(legacyList),
    });
    await expect(reader(client).relayList()).rejects.toBeInstanceOf(WarrenApiError);
    expect(asked).not.toContain('/v1/exits');
  });

  it('does not fall back on a bad signature', async () => {
    const forged = JSON.parse(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]));
    forged.body = forged.body.replace('"generation":42', '"generation":43');
    const { client, asked } = api({
      '/v3/exits': ok(JSON.stringify(forged)),
      '/v1/exits': ok(legacyList),
    });
    await expect(reader(client).relayList()).rejects.toBeInstanceOf(WarrenEnvelopeError);
    expect(asked).not.toContain('/v1/exits');
  });

  it('asks /v3 first on prod, which ships its anchors, and falls back on an unmarked 404', async () => {
    const { client, asked } = api({ '/v1/tokens/keys': ok('{"keys":[]}') });
    const prod = new SignedDocumentReader({ client, channel: 'prod' });
    expect(await prod.tokenDirectory()).toEqual({ keys: [] });
    expect(asked.slice(-2)).toEqual(['/v3/tokens/keys', '/v1/tokens/keys']);
  });

  it('reads an issuer directory from /v3 and hands back the text the plain route serves', async () => {
    const body = JSON.stringify({
      path: SESSION_TOKEN_DIRECTORY_PATH,
      directory: '{"keys":[1]}',
      signed_at: 1,
      expires_at: 901,
    });
    const { client } = api({
      '/v3/tokens/keys': ok(envelope(ENVELOPE_SCHEMAS.issuerDirectoryV3, body, [server])),
      '/v1/tokens/keys': ok('{"keys":[]}'),
    });
    expect(await reader(client).tokenTransport().getDirectory()).toEqual({
      keys: [1],
    });
  });
});

describe('SignedDocumentReader: the anchor succession', () => {
  const c1 = holder('succ-c1');
  const c2 = holder('succ-c2');
  const atGenerationZero = (client: WarrenApiClient, store: InMemoryAnchorStore) =>
    new SignedDocumentReader({
      client,
      channel: 'beta',
      anchors: { server: vectorAnchorOf(generationZero) },
      anchorStore: store,
      now: () => LIST_NOW,
    });
  const chain = (...names: string[]) =>
    JSON.stringify({
      subject: 'warren/test-anchor',
      statements_hex: names.map(st),
    });

  it('follows the chain when a document is refused under the held anchor, then verifies it again', async () => {
    const store = new InMemoryAnchorStore();
    const { client, asked } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [c1])),
      // Empty at start, published by the time the document is refused.
      '/v3/anchors/server/succession': (n) => ({
        status: 200,
        body: n === 1 ? chain() : chain('st1'),
      }),
    });
    const docs = atGenerationZero(client, store);
    expect((await docs.relayList()).generation).toBe(42);
    expect(docs.anchorGeneration('server')).toBe(1);
    expect(asked.filter((p) => p === '/v3/anchors/server/succession').length).toBe(2);
    expect(store.loadStatements('warren/test-anchor')).toEqual([st('st1')]);
  });

  it('verifies two reads refused at once under the generation both started from', async () => {
    const { client } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [c1])),
      '/v3/anchors/server/succession': (n) => ({
        status: 200,
        body: n === 1 ? chain() : chain('st1'),
      }),
    });
    const docs = atGenerationZero(client, new InMemoryAnchorStore());
    const [first, second] = await Promise.all([docs.relayList(), docs.relayList()]);
    expect([first.generation, second.generation]).toEqual([42, 42]);
  });

  it('follows no chain that names another subject', async () => {
    const { client } = api({
      '/v3/anchors/server/succession': ok(
        JSON.stringify({ subject: 'warren/beta/server', statements_hex: [st('st1')] }),
      ),
    });
    const docs = atGenerationZero(client, new InMemoryAnchorStore());
    await docs.start();
    expect(docs.anchorGeneration('server')).toBe(0);
  });

  it('reads no chain longer than an envelope may be', async () => {
    const { client } = api({
      '/v3/anchors/server/succession': ok(`${chain('st1')}${' '.repeat(MAX_ENVELOPE_LEN)}`),
    });
    const docs = atGenerationZero(client, new InMemoryAnchorStore());
    await docs.start();
    expect(docs.anchorGeneration('server')).toBe(0);
  });

  it('restores the persisted anchor at start', async () => {
    const store = new InMemoryAnchorStore();
    store.storeStatements('warren/test-anchor', [st('st1'), st('st2')]);
    const { client } = api({});
    expect(atGenerationZero(client, store).anchorGeneration('server')).toBe(2);
  });

  it('keeps the newest generation when a shorter chain is served later', async () => {
    const store = new InMemoryAnchorStore();
    store.storeStatements('warren/test-anchor', [st('st1'), st('st2')]);
    const { client } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [c1])),
      '/v3/anchors/server/succession': ok(chain('st1')),
    });
    const docs = atGenerationZero(client, store);
    await expect(docs.relayList()).rejects.toMatchObject({ code: 'refused' });
    expect(docs.anchorGeneration('server')).toBe(2);
    const { client: next } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [c2])),
      '/v3/anchors/server/succession': ok(chain('st1')),
    });
    expect((await atGenerationZero(next, store).relayList()).generation).toBe(42);
  });
});

describe('SignedDocumentReader: a /v3 route answers 200 or 404, nothing else', () => {
  it('refuses a document served under another 2xx status, and does not fall back', async () => {
    const { client, asked } = api({
      '/v3/exits': () => ({
        status: 203,
        body: envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]),
      }),
      '/v1/exits': ok(legacyList),
    });
    await expect(reader(client).relayList()).rejects.toMatchObject({
      name: 'WarrenApiError',
      status: 203,
    });
    expect(asked).not.toContain('/v1/exits');
  });
});

describe('SignedDocumentReader: the relay list is held to its expiry and its floor on every route', () => {
  const v3List = () => ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]));

  it('raises the floor to the generation of an accepted /v3 list', async () => {
    const floor = new InMemoryGenerationStore();
    const { client } = api({ '/v3/exits': v3List() });
    await reader(client, undefined, { generationStores: { relayList: floor } }).relayList();
    expect(floor.loadFloor()).toBe(42);
  });

  it('refuses an expired /v3 list and records nothing', async () => {
    const floor = new InMemoryGenerationStore();
    const { client } = api({ '/v3/exits': v3List() });
    const docs = reader(client, undefined, {
      generationStores: { relayList: floor },
      now: () => 1_800_086_400,
    });
    await expect(docs.relayList()).rejects.toMatchObject({
      name: 'WarrenDiscoveryError',
      code: 'expired',
    });
    expect(floor.loadFloor()).toBe(0);
  });

  it('refuses a /v3 list below the floor', async () => {
    const floor = floorAt(43);
    const { client } = api({ '/v3/exits': v3List() });
    const docs = reader(client, undefined, { generationStores: { relayList: floor } });
    await expect(docs.relayList()).rejects.toBeInstanceOf(WarrenDiscoveryError);
    await expect(docs.relayList()).rejects.toMatchObject({ code: 'rolled_back' });
    expect(floor.loadFloor()).toBe(43);
  });

  it('holds the legacy list to the same expiry and floor', async () => {
    const { client } = api({ '/v1/exits': ok(legacyList) });
    await expect(
      reader(client, undefined, { now: () => 1_784_083_112 }).relayList(),
    ).rejects.toMatchObject({ code: 'expired' });
    await expect(
      reader(client, undefined, { generationStores: { relayList: floorAt(2) } }).relayList(),
    ).rejects.toMatchObject({ code: 'rolled_back' });
  });

  it('keeps a floor of its own across reads when none is handed to it', async () => {
    // The second list is an older generation the same anchor signed.
    const older = listBody.replace('"generation":42', '"generation":41');
    const { client } = api({
      '/v3/exits': (n) => ({
        status: 200,
        body: envelope(ENVELOPE_SCHEMAS.relayListV3, n === 1 ? listBody : older, [server]),
      }),
    });
    const docs = reader(client);
    expect((await docs.relayList()).generation).toBe(42);
    await expect(docs.relayList()).rejects.toMatchObject({ code: 'rolled_back' });
  });

  it('holds one read to the floor handed to it, and leaves its own', async () => {
    const own = new InMemoryGenerationStore();
    const { client } = api({ '/v3/exits': v3List() });
    const docs = reader(client, undefined, { generationStores: { relayList: own } });
    await expect(docs.relayList({ generationStore: floorAt(50) })).rejects.toMatchObject({
      code: 'rolled_back',
    });
    expect(own.loadFloor()).toBe(0);
  });
});

describe('SignedDocumentReader: the multi-hop directory', () => {
  const root = holder('v3-test-root');
  const operational = holder('v3-test-operational');
  const stranger = holder('v3-test-stranger');
  const { node, mint } = directoryMinter({ server, root, operational });
  const nodes = [node(10, 'RO', { pq: true }), node(20, 'NL')];
  const legacy = load<{ signed_json: string; server_pubkey_hex: string; root_pubkey_hex: string }>(
    'multihop_directory.json',
  );
  /** Before both directories expire: the minted one's `expires_at` is 200, the legacy one's 22600. */
  const DIRECTORY_NOW = 150;
  const directoryReader = (
    client: WarrenApiClient,
    extra: Partial<SignedDocumentReaderOptions> = {},
  ) =>
    new SignedDocumentReader({
      client,
      channel: 'beta',
      anchors: { server: anchorOf([server]), multihopRoot: anchorOf([root]) },
      serverPins: [legacy.server_pubkey_hex],
      rootPins: [legacy.root_pubkey_hex],
      now: () => DIRECTORY_NOW,
      ...extra,
    });
  const v3 = '/v3/multihop/directory';
  const v2 = '/v2/multihop/directory';
  const v1 = '/v1/multihop/directory';
  /** The directory routes asked, the succession chains left out. */
  const documentsAsked = (asked: string[]) => asked.filter((p) => !p.includes('/anchors/'));

  it('reads the directory from /v3 under the server and root anchors', async () => {
    const { client, asked } = api({ [v3]: ok(mint(nodes)), [v2]: ok(legacy.signed_json) });
    const dir = await directoryReader(client).multihopDirectory();
    expect(dir?.exits.map((e) => e.country)).toEqual(['RO', 'NL']);
    expect(dir?.generation).toBe(5);
    expect(asked).not.toContain(v2);
  });

  it('falls back to /v2 when /v3 answers 404', async () => {
    const { client, asked } = api({ [v2]: ok(legacy.signed_json), [v1]: ok('{}') });
    const dir = await directoryReader(client).multihopDirectory();
    expect(dir?.generation).toBe(7);
    expect(documentsAsked(asked)).toEqual([v3, v2]);
  });

  it('falls back to /v1 when /v3 and /v2 both answer 404', async () => {
    const { client, asked } = api({ [v1]: ok(legacy.signed_json) });
    const dir = await directoryReader(client).multihopDirectory();
    expect(dir?.generation).toBe(7);
    expect(documentsAsked(asked)).toEqual([v3, v2, v1]);
  });

  it('is null when no route publishes one', async () => {
    const { client } = api({});
    expect(await directoryReader(client).multihopDirectory()).toBeNull();
  });

  it('does not fall back on a 500', async () => {
    const { client, asked } = api({
      [v3]: () => ({ status: 500, body: '' }),
      [v2]: ok(legacy.signed_json),
    });
    await expect(directoryReader(client).multihopDirectory()).rejects.toBeInstanceOf(
      WarrenApiError,
    );
    expect(asked).not.toContain(v2);
  });

  const changedBody = () => {
    const forged = JSON.parse(mint(nodes));
    forged.body = forged.body.replace('"generation":5', '"generation":6');
    return JSON.stringify(forged);
  };
  const otherSchema = () =>
    envelope(ENVELOPE_SCHEMAS.relayListV3, JSON.parse(mint(nodes)).body, [server]);
  it.each([
    ['a body changed after signing', changedBody],
    ['a signer outside the server anchor', () => mint(nodes, { signers: [stranger] })],
    ['another schema signed by the anchor', otherSchema],
    ['an operational key set another root certified', () => mint(nodes, { certifiedBy: stranger })],
  ])('refuses %s, and does not fall back', async (_case, forged) => {
    const { client, asked } = api({ [v3]: ok(forged()), [v2]: ok(legacy.signed_json) });
    const read = directoryReader(client).multihopDirectory();
    await expect(read).rejects.toSatisfy(
      (e) => e instanceof WarrenEnvelopeError || e instanceof WarrenDocumentError,
    );
    expect(asked).not.toContain(v2);
  });

  it('follows the root succession when the operational certificate is refused, then verifies again', async () => {
    const c1 = holder('succ-c1');
    const chain = (...names: string[]) =>
      JSON.stringify({ subject: 'warren/test-anchor', statements_hex: names.map(st) });
    const store = new InMemoryAnchorStore();
    const { client } = api({
      [v3]: ok(directoryMinter({ server, root: c1, operational }).mint(nodes)),
      '/v3/anchors/multihop_root/succession': (n) => ({
        status: 200,
        body: n === 1 ? chain() : chain('st1'),
      }),
    });
    const docs = directoryReader(client, {
      anchors: { server: anchorOf([server]), multihopRoot: vectorAnchorOf(generationZero) },
      anchorStore: store,
    });
    expect((await docs.multihopDirectory())?.generation).toBe(5);
    expect(docs.anchorGeneration('multihopRoot')).toBe(1);
    expect(store.loadStatements('warren/test-anchor')).toEqual([st('st1')]);
  });

  it('refuses an expired /v3 directory and records nothing', async () => {
    const floor = new InMemoryGenerationStore();
    const { client } = api({ [v3]: ok(mint(nodes)) });
    const docs = directoryReader(client, {
      now: () => 200,
      generationStores: { multihopDirectory: floor },
    });
    await expect(docs.multihopDirectory()).rejects.toMatchObject({
      name: 'WarrenDirectoryError',
      code: 'expired',
    });
    expect(floor.loadFloor()).toBe(0);
  });

  it('refuses a /v3 directory below the floor, and raises it past an accepted one', async () => {
    const { client } = api({ [v3]: ok(mint(nodes)) });
    await expect(
      directoryReader(client, {
        generationStores: { multihopDirectory: floorAt(6) },
      }).multihopDirectory(),
    ).rejects.toBeInstanceOf(WarrenDirectoryError);
    const floor = floorAt(5);
    await directoryReader(client, {
      generationStores: { multihopDirectory: floor },
    }).multihopDirectory();
    expect(floor.loadFloor()).toBe(5);
    const fresh = new InMemoryGenerationStore();
    await directoryReader(client, {
      generationStores: { multihopDirectory: fresh },
    }).multihopDirectory();
    expect(fresh.loadFloor()).toBe(5);
  });

  it('refuses a 404 on /v3 once it served a verified directory, and reads neither /v2 nor /v1', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client, asked } = api({
      [v3]: (n) => (n === 1 ? { status: 200, body: mint(nodes) } : { status: 404, body: '' }),
      [v2]: ok(legacy.signed_json),
      [v1]: ok(legacy.signed_json),
    });
    const docs = directoryReader(client, { v3MarkStore: marks });
    expect((await docs.multihopDirectory())?.generation).toBe(5);
    await expect(docs.multihopDirectory()).rejects.toMatchObject({
      name: 'WarrenApiError',
      status: 404,
    });
    expect(documentsAsked(asked)).toEqual([v3, v3]);
    expect(marks.loadRoutes()).toEqual([v3]);
  });

  it('marks no route for a directory refused by its expiry, so a later 404 still falls back', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client, asked } = api({
      [v3]: (n) => (n === 1 ? { status: 200, body: mint(nodes) } : { status: 404, body: '' }),
      [v2]: ok(legacy.signed_json),
    });
    const docs = directoryReader(client, { v3MarkStore: marks, now: () => 200 });
    await expect(docs.multihopDirectory()).rejects.toMatchObject({ code: 'expired' });
    expect(marks.loadRoutes()).toBeUndefined();
    expect((await docs.multihopDirectory())?.generation).toBe(7);
    expect(documentsAsked(asked)).toEqual([v3, v3, v2]);
  });

  it('holds the legacy directory to the same expiry and floor', async () => {
    const { client } = api({ [v2]: ok(legacy.signed_json) });
    await expect(
      directoryReader(client, { now: () => 22_600 }).multihopDirectory(),
    ).rejects.toMatchObject({ code: 'expired' });
    await expect(
      directoryReader(client, {
        generationStores: { multihopDirectory: floorAt(8) },
      }).multihopDirectory(),
    ).rejects.toMatchObject({ code: 'rolled_back' });
  });
});

describe('SignedDocumentReader: a /v3 route that served a verified document never falls back again', () => {
  const v3ListBody = () => envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]);
  /** `/v3/exits` answers each read in turn: a verified list, a 404, or the body given. */
  const exitsInTurn =
    (...answers: (string | 404)[]): Route =>
    (n) => {
      const answer = answers[n - 1] ?? 404;
      return answer === 404 ? { status: 404, body: '' } : { status: 200, body: answer };
    };
  const issuerBody = (path: string) =>
    envelope(
      ENVELOPE_SCHEMAS.issuerDirectoryV3,
      JSON.stringify({ path, directory: '{"keys":[1]}', signed_at: 1, expires_at: 901 }),
      [server],
    );

  it('refuses a 404 on /v3/exits after a verified list, and reads no legacy route', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client, asked } = api({
      '/v3/exits': exitsInTurn(v3ListBody(), 404),
      '/v1/exits': ok(legacyList),
    });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    expect((await docs.relayList()).generation).toBe(42);
    await expect(docs.relayList()).rejects.toMatchObject({ name: 'WarrenApiError', status: 404 });
    expect(asked).not.toContain('/v1/exits');
    expect(marks.loadRoutes()).toEqual(['/v3/exits']);
  });

  it.each([
    [
      '/v3/tokens/keys',
      SESSION_TOKEN_DIRECTORY_PATH,
      (d: SignedDocumentReader) => d.tokenDirectory(),
    ],
    [
      '/v3/browser-proxy/keys',
      BROWSER_PROXY_DIRECTORY_PATH,
      (d: SignedDocumentReader) => d.browserProxyDirectory(),
    ],
  ])(
    'refuses a 404 on %s after a verified directory, and reads no legacy route',
    async (route, legacyPath, read) => {
      const { client, asked } = api({
        [route]: exitsInTurn(issuerBody(legacyPath), 404),
        [legacyPath]: ok('{"keys":[]}'),
      });
      const docs = reader(client);
      expect(await read(docs)).toEqual({ keys: [1] });
      await expect(read(docs)).rejects.toMatchObject({ name: 'WarrenApiError', status: 404 });
      expect(asked).not.toContain(legacyPath);
    },
  );

  it('still falls back on a 404 before any verified /v3 document, and marks nothing', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client, asked } = api({ '/v1/exits': ok(legacyList) });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    expect((await docs.relayList()).generation).toBe(1);
    expect((await docs.relayList()).generation).toBe(1);
    expect(asked.filter((p) => p === '/v1/exits').length).toBe(2);
    expect(marks.loadRoutes()).toBeUndefined();
  });

  it('keeps the mark across a restart through its store', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client } = api({ '/v3/exits': ok(v3ListBody()) });
    await reader(client, undefined, { v3MarkStore: marks }).relayList();
    const { client: restarted, asked } = api({ '/v1/exits': ok(legacyList) });
    await expect(
      reader(restarted, undefined, { v3MarkStore: marks }).relayList(),
    ).rejects.toMatchObject({ name: 'WarrenApiError', status: 404 });
    expect(asked).not.toContain('/v1/exits');
  });

  const forged = () => {
    const doc = JSON.parse(v3ListBody());
    doc.body = doc.body.replace('"generation":42', '"generation":43');
    return JSON.stringify(doc);
  };
  it.each([
    ['a forged list', forged, {}],
    ['an expired list', v3ListBody, { now: () => 1_800_086_400 }],
    ['a list below the floor', v3ListBody, { generationStores: { relayList: floorAt(43) } }],
  ] as const)(
    'marks no route for %s, so a later 404 still falls back',
    async (_case, body, extra) => {
      const marks = new InMemoryV3MarkStore();
      const { client, asked } = api({
        '/v3/exits': exitsInTurn(body(), 404),
        '/v1/exits': ok(legacyList),
      });
      const docs = reader(client, undefined, { v3MarkStore: marks, ...extra });
      await expect(docs.relayList()).rejects.toBeInstanceOf(Error);
      expect(marks.loadRoutes()).toBeUndefined();
      // The legacy list may be refused in turn (expired, below the floor): reading it is what counts.
      await docs.relayList().catch(() => undefined);
      expect(asked).toContain('/v1/exits');
    },
  );

  it('keeps the mark of each route to that route', async () => {
    const { client, asked } = api({
      '/v3/exits': ok(v3ListBody()),
      '/v1/tokens/keys': ok('{"keys":[]}'),
    });
    const docs = reader(client);
    await docs.relayList();
    expect(await docs.tokenDirectory()).toEqual({ keys: [] });
    expect(asked).toContain('/v1/tokens/keys');
  });

  it('stores every route it marked, sorted, with the ones it does not know', async () => {
    const marks = new InMemoryV3MarkStore();
    marks.storeRoutes(['/v9/later', '/v3/tokens/keys']);
    const { client, asked } = api({
      '/v3/exits': ok(v3ListBody()),
      '/v1/tokens/keys': ok('{"keys":[]}'),
    });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    await docs.relayList();
    expect(marks.loadRoutes()).toEqual(['/v3/exits', '/v3/tokens/keys', '/v9/later']);
    await expect(docs.tokenDirectory()).rejects.toMatchObject({ status: 404 });
    expect(asked).not.toContain('/v1/tokens/keys');
  });

  it('reads a store it cannot read as every route marked, so no mark it held is lost', async () => {
    const broken = {
      loadRoutes(): readonly string[] {
        throw new Error('EACCES: permission denied, open /home/someone/marks.json');
      },
      storeRoutes(): void {
        throw new Error('EROFS: read-only file system');
      },
    };
    const { client, asked } = api({
      '/v3/exits': exitsInTurn(404, v3ListBody()),
      '/v1/exits': ok(legacyList),
    });
    const docs = reader(client, undefined, { v3MarkStore: broken });
    await expect(docs.relayList()).rejects.toMatchObject({ status: 404 });
    expect((await docs.relayList()).generation).toBe(42);
    expect(asked).not.toContain('/v1/exits');
  });

  it.each([
    ['a list holding a number', [7, '/v3/exits']],
    ['an object', { routes: ['/v3/exits'] }],
    ['a string', '/v3/exits'],
  ])('reads a store holding %s as every route marked', async (_, held) => {
    const stored: (readonly string[])[] = [];
    const marks = {
      loadRoutes: () => held as never,
      storeRoutes: (routes: readonly string[]) => {
        stored.push(routes);
      },
    };
    const { client, asked } = api({
      '/v1/tokens/keys': ok('{"keys":[]}'),
      '/v3/exits': ok(v3ListBody()),
    });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    await expect(docs.tokenDirectory()).rejects.toMatchObject({ status: 404 });
    await docs.relayList();
    expect(asked).not.toContain('/v1/tokens/keys');
    expect(stored).toEqual([]);
  });

  it.each([
    ['/v3/exits', '/v1/exits', (d: SignedDocumentReader) => d.relayList()],
    [
      '/v3/tokens/keys',
      SESSION_TOKEN_DIRECTORY_PATH,
      (d: SignedDocumentReader) => d.tokenDirectory(),
    ],
    [
      '/v3/browser-proxy/keys',
      BROWSER_PROXY_DIRECTORY_PATH,
      (d: SignedDocumentReader) => d.browserProxyDirectory(),
    ],
  ])(
    'refuses a 404 on %s from a store that marks every route, and reads no legacy route',
    async (_route, legacyPath, read) => {
      const marks = new InMemoryV3MarkStore();
      marks.markAllRoutes();
      const { client, asked } = api({ [legacyPath]: ok(legacyList) });
      await expect(read(reader(client, undefined, { v3MarkStore: marks }))).rejects.toMatchObject({
        name: 'WarrenApiError',
        status: 404,
      });
      expect(asked).not.toContain(legacyPath);
    },
  );

  it('reads a served /v3 document past a succession route that answers 404 under a store that marks every route, and changes nothing in it', async () => {
    const marks = new InMemoryV3MarkStore();
    marks.markAllRoutes();
    const { client, asked } = api({ '/v3/exits': ok(v3ListBody()) });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    expect((await docs.relayList()).generation).toBe(42);
    expect(asked).toContain('/v3/anchors/server/succession');
    expect(marks.loadRoutes()).toBeUndefined();
    expect(marks.allRoutesMarked()).toBe(true);
  });

  it('refuses a 404 on an unmarked route once its store marks every route, after the reader was built', async () => {
    const marks = new InMemoryV3MarkStore();
    const { client, asked } = api({
      '/v3/exits': exitsInTurn(v3ListBody(), 404),
      '/v1/tokens/keys': ok('{"keys":[]}'),
    });
    const docs = reader(client, undefined, { v3MarkStore: marks });
    await docs.relayList();
    // Another holder of the store healed it since.
    marks.markAllRoutes();
    await expect(docs.tokenDirectory()).rejects.toMatchObject({ status: 404 });
    expect(asked).not.toContain('/v1/tokens/keys');
  });

  it('takes every /v3 document route for marked under the all mark, never a succession route', () => {
    for (const route of [
      '/v3/exits',
      '/v3/multihop/directory',
      '/v3/tokens/keys',
      '/v3/browser-proxy/keys',
    ]) {
      expect(markedByAll(route)).toBe(true);
    }
    for (const route of [
      '/v3/anchors/server/succession',
      '/v3/anchors/multihop_root/succession',
      '/v1/exits',
      '/v3',
    ]) {
      expect(markedByAll(route)).toBe(false);
    }
  });

  it('accepts a list of route paths or the all mark as stored marks, and nothing else', () => {
    expect(parseV3Marks(['/v3/exits', '/v9/later'])).toEqual({
      routes: ['/v3/exits', '/v9/later'],
    });
    expect(parseV3Marks([])).toEqual({ routes: [] });
    expect(parseV3Marks({ all_routes_marked: true })).toBe('all');
    expect(V3_ALL_ROUTES_MARKED).toEqual({ all_routes_marked: true });
    for (const damaged of [
      { all_routes_marked: false },
      { all_routes_marked: 'true' },
      { all_routes_marked: true, routes: [] },
      {},
      [7, '/v3/exits'],
      '/v3/exits',
      null,
      undefined,
      7,
    ]) {
      expect(parseV3Marks(damaged)).toBe('damaged');
    }
  });

  it('keeps the all mark of an in-memory store through a later mark', () => {
    const marks = new InMemoryV3MarkStore();
    marks.storeRoutes(['/v3/exits']);
    marks.markAllRoutes();
    marks.storeRoutes(['/v3/exits', '/v3/tokens/keys']);
    expect(marks.allRoutesMarked()).toBe(true);
    expect(marks.loadRoutes()).toEqual(['/v3/exits']);
  });

  it('marks no succession route it followed', async () => {
    const marks = new InMemoryV3MarkStore();
    const chain = (...names: string[]) =>
      JSON.stringify({ subject: 'warren/test-anchor', statements_hex: names.map(st) });
    const { client } = api({
      '/v3/exits': ok(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [holder('succ-c1')])),
      '/v3/anchors/server/succession': (n) => ({
        status: 200,
        body: n === 1 ? chain() : chain('st1'),
      }),
    });
    const docs = new SignedDocumentReader({
      client,
      channel: 'beta',
      anchors: { server: vectorAnchorOf(generationZero) },
      v3MarkStore: marks,
      now: () => LIST_NOW,
    });
    expect((await docs.relayList()).generation).toBe(42);
    expect(docs.anchorGeneration('server')).toBe(1);
    expect(marks.loadRoutes()).toEqual(['/v3/exits']);
  });
});
