import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  ENVELOPE_SCHEMAS,
  type HttpRequest,
  type HttpResponse,
  type HttpTransport,
  InMemoryAnchorStore,
  MAX_ENVELOPE_LEN,
  SESSION_TOKEN_DIRECTORY_PATH,
  SignedDocumentReader,
  WarrenApiClient,
  WarrenApiError,
  WarrenEnvelopeError,
} from '../src/index.js';
import { type VectorAnchor, anchorOf as vectorAnchorOf } from './fixtures/sig-vectors.js';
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

function reader(client: WarrenApiClient, store = new InMemoryAnchorStore()) {
  return new SignedDocumentReader({
    client,
    channel: 'beta',
    anchors: { server: anchorOf([server]) },
    serverPins: [legacyPin],
    anchorStore: store,
  });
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

  it('reads the legacy route only, for a channel that ships no anchor', async () => {
    const { client, asked } = api({ '/v1/tokens/keys': ok('{"keys":[]}') });
    const prod = new SignedDocumentReader({ client, channel: 'prod' });
    expect(await prod.tokenDirectory()).toEqual({ keys: [] });
    expect(asked).toEqual(['/v1/tokens/keys']);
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
