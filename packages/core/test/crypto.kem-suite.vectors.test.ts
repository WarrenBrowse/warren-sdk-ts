import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import { KEM_SUITES, KEM_SUITE_STRONGEST, kemSuiteById } from '../src/index.js';

/**
 * The `KemSuite` registry of `vectors/kem_suite_v1.json`, which the engine
 * (`warrenguard-suite`, `tests/kem_suite_vectors_v1.rs`) replays too: every
 * implementation agrees on the ids, text ids, families and lengths.
 */
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/kem_suite_v1.json', import.meta.url)),
    'utf8',
  ),
) as {
  schema: string;
  registry: {
    id: number;
    text_id: string | null;
    status: 'implemented' | 'reserved';
    families: string[] | null;
    public_key_len: number | null;
    ciphertext_len: number | null;
    frame_version: number | null;
  }[];
  unknown_ids: number[];
  strongest_implemented: number;
};

describe('seal suite registry (kem_suite_v1.json)', () => {
  it('mirrors every implemented suite, weakest first, and refuses every reserved one', () => {
    expect(corpus.schema).toBe('kem_suite/v1');
    const implemented = corpus.registry.filter((e) => e.status === 'implemented');
    expect(KEM_SUITES.map((s) => s.id)).toEqual(implemented.map((e) => e.id));
    for (const entry of implemented) {
      const suite = kemSuiteById(entry.id);
      expect(suite?.textId).toBe(entry.text_id);
      expect(suite?.families).toEqual(entry.families);
      expect(suite?.publicKeyLen).toBe(entry.public_key_len);
      expect(suite?.ciphertextLen).toBe(entry.ciphertext_len);
      expect(suite?.frameVersion).toBe(entry.frame_version);
    }
    for (const entry of corpus.registry.filter((e) => e.status === 'reserved')) {
      expect(kemSuiteById(entry.id)).toBeUndefined();
    }
    expect(KEM_SUITE_STRONGEST.id).toBe(corpus.strongest_implemented);
  });

  it('refuses every unknown id', () => {
    for (const id of corpus.unknown_ids) expect(kemSuiteById(id)).toBeUndefined();
  });
});
