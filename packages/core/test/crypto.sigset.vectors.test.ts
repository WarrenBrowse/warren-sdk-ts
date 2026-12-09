import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  type JsonSignatureEntry,
  type SetRefusal,
  WarrenSigSetError,
  decodeSignatureSet,
  encodeSignatureSet,
  evaluateSignatureSet,
  refusalText,
  signatureSetFromJson,
  signatureSetToJson,
} from '../src/index.js';
import { type VectorRow, anchorKeysOf, rowOf } from './fixtures/sig-vectors.js';

/**
 * Signature sets of `vectors/sigset_v1.json` in both forms, and the verdict of
 * each set against an anchor and a policy row, refusal reason included, as the
 * engine's `tests/sigset_vectors_v1.rs` replays them.
 */
const corpus = JSON.parse(
  readFileSync(fileURLToPath(new URL('../../../vectors/sigset_v1.json', import.meta.url)), 'utf8'),
) as {
  schema: string;
  body_hex: string;
  anchor: { alg: string; purpose: string; public_key_hex: string }[];
  cases: {
    name: string;
    row: VectorRow;
    verify_as: 'objects' | 'succession';
    set_hex: string;
    set_json?: unknown[];
    verdict: 'valid' | { refused: string; requirement: string; reason: string };
  }[];
  json_entry_cases: { name: string; entry: unknown; verdict: 'malformed' | 'ignored' }[];
  binary_cases: { name: string; set_hex: string; verdict: 'decodes' | 'malformed' }[];
};

function checkVerdict(
  name: string,
  got: SetRefusal | null,
  verdict: (typeof corpus.cases)[0]['verdict'],
) {
  if (verdict === 'valid') {
    expect(got, name).toBeNull();
    return;
  }
  expect(verdict.refused).toBe('uncovered');
  expect(got, name).not.toBeNull();
  expect(got?.requirement, name).toBe(verdict.requirement);
  expect(got?.reason, name).toBe(verdict.reason);
  if (got !== null) {
    expect(refusalText(got)).toBe(`uncovered:${verdict.requirement}:${verdict.reason}`);
  }
}

describe('signature sets (sigset_v1.json)', () => {
  const body = hexToBytes(corpus.body_hex);
  const anchor = anchorKeysOf(corpus.anchor);

  it('returns the verdict of every set, and re-encodes each byte for byte', () => {
    expect(corpus.schema).toBe('sigset/v1');
    expect(corpus.cases.length).toBeGreaterThanOrEqual(16);
    for (const c of corpus.cases) {
      const encoded = hexToBytes(c.set_hex);
      const set = decodeSignatureSet(encoded);
      expect(bytesToHex(encodeSignatureSet(set)), c.name).toBe(c.set_hex);
      const got = evaluateSignatureSet(anchor, rowOf(c.row), body, set, c.verify_as);
      checkVerdict(c.name, got, c.verdict);
    }
  });

  it('reads the JSON form as the same set', () => {
    let seen = 0;
    for (const c of corpus.cases) {
      if (c.set_json === undefined) continue;
      const set = signatureSetFromJson(c.set_json);
      expect(signatureSetToJson(set)).toEqual(c.set_json as JsonSignatureEntry[]);
      checkVerdict(
        c.name,
        evaluateSignatureSet(anchor, rowOf(c.row), body, set, c.verify_as),
        c.verdict,
      );
      seen += 1;
    }
    expect(seen).toBe(1);
  });

  it('refuses a JSON entry with no suite and keeps an unknown one, ignored', () => {
    for (const c of corpus.json_entry_cases) {
      if (c.verdict === 'malformed') {
        expect(() => signatureSetFromJson([c.entry]), c.name).toThrow(WarrenSigSetError);
      } else {
        const set = signatureSetFromJson([c.entry]);
        expect(set.entries[0]?.alg.kind, c.name).toBe('unknown_text');
      }
    }
  });

  it('decodes the binary cases as the corpus says', () => {
    for (const c of corpus.binary_cases) {
      if (c.verdict === 'decodes') {
        expect(() => decodeSignatureSet(hexToBytes(c.set_hex)), c.name).not.toThrow();
      } else {
        expect(() => decodeSignatureSet(hexToBytes(c.set_hex)), c.name).toThrow(WarrenSigSetError);
      }
    }
  });

  it('refuses arbitrary bytes with a typed error and never another exception', () => {
    let state = 0x2545f491;
    for (let round = 0; round < 500; round++) {
      const length = round % 64;
      const bytes = new Uint8Array(length);
      for (let i = 0; i < length; i++) {
        state = (state * 1103515245 + 12345) >>> 0;
        bytes[i] = state >>> 24;
      }
      try {
        const set = decodeSignatureSet(bytes);
        evaluateSignatureSet(
          anchor,
          rowOf(corpus.cases[0]?.row as VectorRow),
          body,
          set,
          'objects',
        );
      } catch (e) {
        expect(e).toBeInstanceOf(WarrenSigSetError);
      }
    }
  });
});
