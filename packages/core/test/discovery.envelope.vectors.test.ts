import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ENVELOPE_SCHEMAS,
  MAX_ENVELOPE_LEN,
  TrustAnchor,
  WarrenEnvelopeError,
  envelopeMessage,
  openEnvelope,
  parseEnvelope,
  verifyRelayListV3,
} from '../src/index.js';
import { type VectorKey, type VectorRow, anchorKeysOf, rowOf } from './fixtures/sig-vectors.js';

/**
 * The signed envelope of the `/v3` routes, replayed from
 * `vectors/signed_envelope_v1.json` and `vectors/relays_v3.json` as
 * warren-contract `tests/` replays them: every case is opened as a document
 * of the corpus's expected schema under its anchor and row, and its verdict
 * compared.
 */
interface EnvelopeCorpus {
  schema: string;
  expected_schema: string;
  anchor: VectorKey[];
  message?: { schema: string; body: string; message_hex: string };
  body?: {
    nodes: unknown[];
    generation: number;
    signed_at: number;
    expires_at: number;
  };
  cases: {
    name: string;
    row: VectorRow;
    envelope_json: string;
    verdict: string;
  }[];
}

function load(name: string): EnvelopeCorpus {
  return JSON.parse(
    readFileSync(fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url)), 'utf8'),
  ) as EnvelopeCorpus;
}

const envelopes = load('signed_envelope_v1.json');
const relays = load('relays_v3.json');

function verdictOf(corpus: EnvelopeCorpus, c: EnvelopeCorpus['cases'][number]): string {
  const trust = {
    anchor: new TrustAnchor(new Uint8Array(), 1, anchorKeysOf(corpus.anchor)),
    row: rowOf(c.row),
  };
  try {
    openEnvelope(c.envelope_json, corpus.expected_schema, trust);
    return 'ok';
  } catch (e) {
    if (!(e instanceof WarrenEnvelopeError)) throw e;
    if (e.code !== 'refused') return e.code;
    return `refused:${(e.refusal?.reason ?? '').split(':')[0]}`;
  }
}

describe('signed envelope (signed_envelope_v1.json, relays_v3.json)', () => {
  it('covers the domain, the schema length, the schema and the body', () => {
    expect(envelopes.schema).toBe('signed_envelope/v1');
    const message = envelopes.message;
    if (message === undefined) throw new Error('the corpus names its message');
    expect(bytesToHex(envelopeMessage(message.schema, message.body))).toBe(message.message_hex);
  });

  it('returns the verdict of every case', () => {
    let seen = 0;
    for (const corpus of [envelopes, relays]) {
      for (const c of corpus.cases) {
        expect(verdictOf(corpus, c), c.name).toBe(c.verdict);
        seen += 1;
      }
    }
    expect(seen).toBeGreaterThanOrEqual(14);
  });

  it('reads the relay list the envelope carries, as /v2 reads its nodes', () => {
    expect(relays.expected_schema).toBe(ENVELOPE_SCHEMAS.relayListV3);
    const ok = relays.cases.find((c) => c.verdict === 'ok');
    const body = relays.body;
    if (ok === undefined || body === undefined) throw new Error('the corpus has a valid list');
    const list = verifyRelayListV3(ok.envelope_json, {
      anchor: new TrustAnchor(new Uint8Array(), 1, anchorKeysOf(relays.anchor)),
      row: rowOf(ok.row),
    });
    expect(list.generation).toBe(body.generation);
    expect(list.signedAt).toBe(body.signed_at);
    expect(list.expiresAt).toBe(body.expires_at);
    expect(list.relays.length).toBe(body.nodes.length);
    expect(list.serverPubkeyHex).toBe(
      (JSON.parse(ok.envelope_json) as { signatures: { key_id_hex: string }[] }).signatures[0]
        ?.key_id_hex,
    );
  });

  it('refuses an input past the size gate before parsing it', () => {
    const oversized = `{"schema":"${'a'.repeat(MAX_ENVELOPE_LEN)}"}`;
    expect(() => parseEnvelope(oversized)).toThrow(
      expect.objectContaining({ code: 'input_too_large' }),
    );
    // A multi-byte body counts in UTF-8 bytes, as the contract counts them.
    const wide = `{"schema":"s","body":"${'é'.repeat(MAX_ENVELOPE_LEN / 2 + 1)}","signatures":[]}`;
    expect(utf8ToBytes(wide).length).toBeGreaterThan(MAX_ENVELOPE_LEN);
    expect(() => parseEnvelope(wide)).toThrow(expect.objectContaining({ code: 'input_too_large' }));
  });

  it('refuses a body holding a lone surrogate, which the contract cannot parse', () => {
    const raw = JSON.stringify({
      schema: 's',
      body: 'x',
      signatures: [],
    }).replace('"x"', '"\\ud800"');
    expect(() => parseEnvelope(raw)).toThrow(expect.objectContaining({ code: 'json' }));
  });
});
