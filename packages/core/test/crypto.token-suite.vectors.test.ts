import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  AUTHENTICATOR_LEN,
  TOKEN_LEN,
  TOKEN_SUITES,
  TOKEN_TYPE_BLIND_RSA,
  tokenSuiteForType,
} from '../src/index.js';

/**
 * The `TokenSuite` registry of `warren-vectors/token_suite_v1.json`, which the
 * Rust engine (`warrenguard-suite`) replays too. A suite id is the Privacy
 * Pass token type on the wire, so a mismatch is a wire break.
 */
const vectorPath = fileURLToPath(new URL('../../../vectors/token_suite_v1.json', import.meta.url));

interface Entry {
  id: number;
  text_id: string | null;
  status: 'implemented' | 'reserved';
  families: string[] | null;
  modulus_bits: number | null;
  authenticator_len: number | null;
  token_len: number | null;
  token_type_be_hex: string;
}

const corpus = JSON.parse(readFileSync(vectorPath, 'utf8')) as {
  schema: string;
  registry: Entry[];
  unknown_ids: number[];
};

describe('token suite registry (token_suite_v1.json)', () => {
  it('mirrors every implemented suite and refuses every reserved one', () => {
    expect(corpus.schema).toBe('token_suite/v1');
    const implemented = corpus.registry.filter((e) => e.status === 'implemented');
    expect(TOKEN_SUITES.map((s) => s.id)).toEqual(implemented.map((e) => e.id));
    for (const entry of corpus.registry) {
      const suite = tokenSuiteForType(entry.id);
      if (entry.status === 'reserved') {
        expect(suite).toBeUndefined();
        continue;
      }
      expect(suite).toEqual({
        id: entry.id,
        textId: entry.text_id,
        families: entry.families,
        modulusBits: entry.modulus_bits,
        authenticatorLen: entry.authenticator_len,
        tokenLen: entry.token_len,
      });
    }
  });

  it('refuses every unknown id of the corpus', () => {
    for (const id of corpus.unknown_ids) {
      expect(tokenSuiteForType(id)).toBeUndefined();
    }
  });

  it('sizes the blind-RSA token as the corpus sizes its suite', () => {
    const entry = corpus.registry.find((e) => e.id === TOKEN_TYPE_BLIND_RSA);
    expect(entry?.status).toBe('implemented');
    expect(AUTHENTICATOR_LEN).toBe(entry?.authenticator_len);
    expect(TOKEN_LEN).toBe(entry?.token_len);
  });
});
