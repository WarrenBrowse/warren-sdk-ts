import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ANCHOR_OBJECT_ROW,
  BROWSER_PROXY_DIRECTORY_PATH,
  ENVELOPE_SCHEMAS,
  KEM_SUITE_FROZEN_CLASSICAL,
  KEM_SUITE_FROZEN_HYBRID,
  type NodeDescriptorV3,
  SESSION_TOKEN_DIRECTORY_PATH,
  SIG_SUITE_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  nodeDigest,
  nodeListPayload,
  operationalCertPayload,
  verifyIssuerDirectoryV3,
  verifyMultihopDirectoryV3,
  verifyRelayListV3,
} from '../src/index.js';
import { anchorOf, envelope, holder, setEntry } from './fixtures/v3-documents.js';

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
  const frozenSecret = new Uint8Array(32).fill(7);
  const frozenPublic = ed25519.getPublicKey(frozenSecret);
  const sign = (...parts: Uint8Array[]) =>
    bytesToHex(ed25519.sign(concatBytes(...parts), frozenSecret));
  const ctx = (s: string) => utf8ToBytes(`warren/multihop/${s}`);
  const fill = (n: number, b: number) => new Uint8Array(n).fill(b);
  const pqHalfLen = KEM_SUITE_FROZEN_HYBRID.publicKeyLen - KEM_SUITE_FROZEN_CLASSICAL.publicKeyLen;

  interface Node {
    wire: Record<string, unknown>;
    descriptor: NodeDescriptorV3;
  }

  /** A `/v2` node whose relay and exit name one node, and what the chain vouches for. */
  function node(tag: number, country: string, opts: { pq?: boolean; badRelay?: boolean } = {}) {
    const id = fill(16, tag);
    const identity = ed25519.getPublicKey(fill(32, tag + 1));
    const seal = fill(32, tag + 2);
    const half = opts.pq ? fill(pqHalfLen, tag + 3) : undefined;
    const asn = 64500 + tag;
    const asnBe = new Uint8Array(4);
    new DataView(asnBe.buffer).setUint32(0, asn, false);
    const exit: Record<string, unknown> = {
      exit_id: bytesToHex(id),
      exit_ed25519_pubkey: bytesToHex(identity),
      exit_x25519_multihop_pubkey: bytesToHex(seal),
      signature: sign(ctx('v2/operational-signs-exit'), id, seal, Uint8Array.of(0)),
    };
    if (half !== undefined) exit.exit_mlkem768_pubkey = bytesToHex(half);
    const wire = {
      relay: {
        relay_id: bytesToHex(id),
        relay_ed25519_pubkey: bytesToHex(identity),
        endpoint: `198.51.100.${tag}:443`,
        signature: opts.badRelay
          ? '00'.repeat(64)
          : sign(ctx('v1/operational-signs-relay'), id, identity),
        a_field_this_build_does_not_know: true,
      },
      exit,
      country,
      city: 'City',
      asn,
      weight: 100,
      attestation_hex: sign(
        ctx('v1/operational-signs-node'),
        id,
        identity,
        asnBe,
        utf8ToBytes(country),
      ),
    };
    const descriptor: NodeDescriptorV3 = {
      nodeId: id,
      identityKeys: [{ id: SIG_SUITE_FROZEN_FORMATS.id, publicKey: identity }],
      sealKeys: [
        ...(half !== undefined
          ? [
              {
                id: KEM_SUITE_FROZEN_HYBRID.id,
                publicKey: concatBytes(half, seal),
              },
            ]
          : []),
        { id: KEM_SUITE_FROZEN_CLASSICAL.id, publicKey: seal },
      ],
      dnsDisabled: false,
      asn,
      country,
    };
    return { wire, descriptor } satisfies Node;
  }

  const keys = [
    {
      id: SIG_SUITE_ANCHOR.id,
      public_key_hex: bytesToHex(operational.key.bytes),
    },
    {
      id: SIG_SUITE_FROZEN_FORMATS.id,
      public_key_hex: bytesToHex(frozenPublic),
    },
  ];
  const typed = keys.map((k) => ({
    id: k.id,
    publicKey: hexToBytes(k.public_key_hex),
  }));

  function mint(
    nodes: Node[],
    o: { certifiedBy?: typeof root; listed?: Node[]; keys?: typeof keys } = {},
  ): string {
    const certKeys = o.keys ?? keys;
    const certTyped = certKeys.map((k) => ({
      id: k.id,
      publicKey: hexToBytes(k.public_key_hex),
    }));
    const listed = (o.listed ?? nodes).map((n) => nodeDigest(n.descriptor));
    const body = {
      nodes: nodes.map((n) => ({ node: n.wire })),
      operational_keys: certKeys,
      operational_cert: [setEntry(o.certifiedBy ?? root, operationalCertPayload(certTyped))],
      node_list_signatures: [setEntry(operational, nodeListPayload(listed))],
      generation: 5,
      signed_at: 100,
      expires_at: 200,
    };
    return envelope(ENVELOPE_SCHEMAS.multihopDirectoryV3, JSON.stringify(body), [server]);
  }
  const trust = { server: serverTrust, root: rootTrust };
  const a = node(10, 'RO', { pq: true });
  const b = node(20, 'NL');

  it('keeps every node the chain and its /v2 descriptors vouch for', () => {
    expect(typed.length).toBe(2);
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
