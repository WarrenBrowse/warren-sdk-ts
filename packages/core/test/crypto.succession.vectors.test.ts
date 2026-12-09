import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  WarrenSuccessionError,
  decodeSignatureSet,
  decodeSignedSuccession,
  decodeSuccessionStatement,
  encodeSignedSuccession,
  encodeSuccessionStatement,
  refusalText,
} from '../src/index.js';
import { type VectorAnchor, type VectorRow, anchorOf, rowOf } from './fixtures/sig-vectors.js';

/**
 * Succession statements of `vectors/succession_v1.json`: a three-generation
 * chain, each refusal, and objects verified after a succession, as the
 * engine's `tests/succession_vectors_v1.rs` replays them.
 */
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/succession_v1.json', import.meta.url)),
    'utf8',
  ),
) as {
  schema: string;
  signed_statements: Record<string, string>;
  cases: {
    name: string;
    start: VectorAnchor;
    row: VectorRow;
    chain: string[];
    verdict: 'valid' | 'refused';
    refusal: string | null;
    reached_generation: number;
    reached: VectorAnchor;
  }[];
  objects: {
    name: string;
    anchor: VectorAnchor;
    row: VectorRow;
    body_hex: string;
    set_hex: string;
    verdict: 'valid' | 'refused';
    requirement?: string;
    reason?: string;
  }[];
};

function statement(name: string): Uint8Array {
  const hex = corpus.signed_statements[name];
  if (hex === undefined) throw new Error(`no statement ${name}`);
  return hexToBytes(hex);
}

describe('succession statements (succession_v1.json)', () => {
  it('replays every chain to its verdict and keeps the anchor reached', () => {
    expect(corpus.schema).toBe('succession/v1');
    expect(corpus.cases.length).toBeGreaterThanOrEqual(16);
    for (const c of corpus.cases) {
      const held = anchorOf(c.start);
      let refusal: string | null = null;
      try {
        held.replay(rowOf(c.row), c.chain.map(statement));
      } catch (e) {
        if (!(e instanceof WarrenSuccessionError)) throw e;
        refusal = e.refusal;
      }
      expect(c.verdict === 'valid' ? null : c.refusal, c.name).toBe(refusal);
      expect(held.generation, c.name).toBe(c.reached_generation);
      const reached = anchorOf(c.reached);
      expect(bytesToHex(held.subject), c.name).toBe(bytesToHex(reached.subject));
      expect(
        held.keys.map((k) => [k.key.alg, k.purpose, bytesToHex(k.key.bytes)]),
        c.name,
      ).toEqual(reached.keys.map((k) => [k.key.alg, k.purpose, bytesToHex(k.key.bytes)]));
    }
  });

  it('round-trips every signed statement, or refuses it as malformed', () => {
    for (const [name, hex] of Object.entries(corpus.signed_statements)) {
      const encoded = hexToBytes(hex);
      let decoded: ReturnType<typeof decodeSignedSuccession>;
      try {
        decoded = decodeSignedSuccession(encoded);
      } catch (e) {
        expect((e as WarrenSuccessionError).refusal, name).toBe('malformed');
        expect(name).toBe('st1_truncated');
        continue;
      }
      expect(bytesToHex(encodeSignedSuccession(decoded)), name).toBe(hex);
      if (name === 'bad_key') {
        expect(() => decodeSuccessionStatement(decoded.statement)).toThrow(WarrenSuccessionError);
      } else if (name === 'unknown_suite_only') {
        expect(decodeSuccessionStatement(decoded.statement).keys.length).toBe(0);
      } else {
        const st = decodeSuccessionStatement(decoded.statement);
        expect(bytesToHex(encodeSuccessionStatement(st)), name).toBe(bytesToHex(decoded.statement));
      }
    }
  });

  it('refuses an object signed by a replaced generation', () => {
    for (const c of corpus.objects) {
      const held = anchorOf(c.anchor);
      const set = decodeSignatureSet(hexToBytes(c.set_hex));
      const got = held.verifyObject(rowOf(c.row), hexToBytes(c.body_hex), set);
      if (c.verdict === 'valid') {
        expect(got, c.name).toBeNull();
      } else {
        expect(got === null ? null : refusalText(got), c.name).toBe(
          `uncovered:${c.requirement}:${c.reason}`,
        );
      }
    }
  });
});
