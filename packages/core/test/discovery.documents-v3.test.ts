import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ANCHOR_OBJECT_ROW,
  BROWSER_PROXY_DIRECTORY_PATH,
  ENVELOPE_SCHEMAS,
  SESSION_TOKEN_DIRECTORY_PATH,
  SIG_SUITE_FROZEN_FORMATS,
  verifyIssuerDirectoryV3,
  verifyMultihopDirectoryV3,
  verifyRelayListV3,
} from '../src/index.js';
import { directoryMinter } from './fixtures/v3-directory.js';
import { anchorOf, envelope, holder } from './fixtures/v3-documents.js';

/**
 * The `/v3` documents past their envelope: a forged document is refused
 * (a body changed after signing, a key outside the anchor, another schema),
 * and the multi-hop directory chain is verified link by link.
 */
const server = holder('v3-test-server');
const root = holder('v3-test-root');
const operational = holder('v3-test-operational');
const stranger = holder('v3-test-stranger');
const serverTrust = { anchor: anchorOf([server]), row: ANCHOR_OBJECT_ROW };
const rootTrust = { anchor: anchorOf([root]), row: ANCHOR_OBJECT_ROW };

const relaysBody = (
  JSON.parse(
    readFileSync(
      fileURLToPath(new URL('../../../vectors/relays_v3.json', import.meta.url)),
      'utf8',
    ),
  ) as { body: unknown }
).body;
const listBody = JSON.stringify(relaysBody);

function codeOf(fn: () => unknown): string {
  try {
    fn();
  } catch (e) {
    return (e as { code?: string }).code ?? String(e);
  }
  return 'ok';
}

describe('relay list /v3', () => {
  it('reads a list the server anchor signed, unknown node fields ignored', () => {
    const list = verifyRelayListV3(
      envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]),
      serverTrust,
    );
    expect(list.generation).toBe(42);
    expect(list.relays.length).toBeGreaterThan(0);
  });

  it('carries the exits the list names as evicted, as hex keys', () => {
    const evicted = '22'.repeat(32);
    const body = JSON.stringify({ ...(relaysBody as object), evicted: [evicted] });

    const list = verifyRelayListV3(
      envelope(ENVELOPE_SCHEMAS.relayListV3, body, [server]),
      serverTrust,
    );

    expect(list.evictedKeysHex).toEqual([evicted]);
  });

  it('carries the seal rotation statements as bytes, a non-hex one dropped', () => {
    const body = JSON.stringify({
      ...(relaysBody as object),
      seal_rotations: ['0a0b', 'not hex', 'FF'],
    });

    const list = verifyRelayListV3(
      envelope(ENVELOPE_SCHEMAS.relayListV3, body, [server]),
      serverTrust,
    );

    expect(list.sealRotations?.map((s) => bytesToHex(s))).toEqual(['0a0b', 'ff']);
  });

  it('reads a list an older API signed without seal rotations as carrying none', () => {
    const list = verifyRelayListV3(
      envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]),
      serverTrust,
    );

    expect(list.sealRotations).toEqual([]);
  });

  it('refuses a list naming an evicted exit by a malformed id', () => {
    const body = JSON.stringify({ ...(relaysBody as object), evicted: ['not-an-id'] });

    expect(
      codeOf(() =>
        verifyRelayListV3(envelope(ENVELOPE_SCHEMAS.relayListV3, body, [server]), serverTrust),
      ),
    ).toBe('invalid_node_id');
  });

  it('refuses a body changed after signing', () => {
    const signed = JSON.parse(envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [server]));
    signed.body = signed.body.replace('"generation":42', '"generation":43');
    expect(codeOf(() => verifyRelayListV3(JSON.stringify(signed), serverTrust))).toBe('refused');
  });

  it('refuses a list signed by a key outside the anchor', () => {
    const forged = envelope(ENVELOPE_SCHEMAS.relayListV3, listBody, [stranger]);
    expect(codeOf(() => verifyRelayListV3(forged, serverTrust))).toBe('refused');
  });

  it('refuses a document of another schema, even signed by the anchor', () => {
    const notices = envelope(ENVELOPE_SCHEMAS.noticesV3, listBody, [server]);
    expect(codeOf(() => verifyRelayListV3(notices, serverTrust))).toBe('schema_mismatch');
  });
});

describe('issuer directory /v3', () => {
  const body = (path: string) =>
    JSON.stringify({
      path,
      directory: '{"keys":[]}',
      signed_at: 10,
      expires_at: 910,
    });

  it('returns the directory text of the class asked for', () => {
    const raw = envelope(ENVELOPE_SCHEMAS.issuerDirectoryV3, body(SESSION_TOKEN_DIRECTORY_PATH), [
      server,
    ]);
    expect(verifyIssuerDirectoryV3(raw, SESSION_TOKEN_DIRECTORY_PATH, serverTrust)).toEqual({
      directory: '{"keys":[]}',
      signedAt: 10,
      expiresAt: 910,
    });
  });

  it('refuses a directory of one class replayed on another route', () => {
    const raw = envelope(ENVELOPE_SCHEMAS.issuerDirectoryV3, body(BROWSER_PROXY_DIRECTORY_PATH), [
      server,
    ]);
    expect(
      codeOf(() => verifyIssuerDirectoryV3(raw, SESSION_TOKEN_DIRECTORY_PATH, serverTrust)),
    ).toBe('path_mismatch');
  });
});

describe('multi-hop directory /v3', () => {
  const fill = (n: number, b: number) => new Uint8Array(n).fill(b);
  const { node, mint, keys } = directoryMinter({ server, root, operational });
  const trust = { server: serverTrust, root: rootTrust };
  const a = node(10, 'RO', { pq: true });
  const b = node(20, 'NL');

  it('keeps every node the chain and its /v2 descriptors vouch for', () => {
    expect(keys.length).toBe(2);
    const dir = verifyMultihopDirectoryV3(mint([a, b]), trust);
    expect(dir.exits.map((e) => e.country)).toEqual(['RO', 'NL']);
    expect(dir.dropped).toBe(0);
    expect(dir.generation).toBe(5);
  });

  it('drops and counts a node whose /v2 descriptor signature fails', () => {
    const bad = node(30, 'FI', { badRelay: true });
    const dir = verifyMultihopDirectoryV3(mint([a, bad]), trust);
    expect(dir.exits.map((e) => e.country)).toEqual(['RO']);
    expect(dir.dropped).toBe(1);
  });

  it('refuses the whole directory when a node changed after the list was signed', () => {
    const moved = { ...b, wire: { ...b.wire, country: 'DE' } };
    expect(
      codeOf(() => verifyMultihopDirectoryV3(mint([a, moved], { listed: [a, b] }), trust)),
    ).toBe('node_list');
  });

  it('refuses an operational key set certified by another root', () => {
    expect(
      codeOf(() => verifyMultihopDirectoryV3(mint([a, b], { certifiedBy: stranger }), trust)),
    ).toBe('operational_certificate');
  });

  it('refuses a key set with no key of the frozen formats', () => {
    const only = keys.filter((k) => k.id !== SIG_SUITE_FROZEN_FORMATS.id);
    expect(codeOf(() => verifyMultihopDirectoryV3(mint([a, b], { keys: only }), trust))).toBe(
      'no_legacy_operational_key',
    );
  });

  it('refuses a node whose relay and exit name two nodes', () => {
    const exit = {
      ...(b.wire.exit as Record<string, unknown>),
      exit_id: bytesToHex(fill(16, 99)),
    };
    const split = { ...b, wire: { ...b.wire, exit } };
    expect(codeOf(() => verifyMultihopDirectoryV3(mint([a, split]), trust))).toBe('node_mismatch');
  });
});
