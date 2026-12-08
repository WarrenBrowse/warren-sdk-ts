import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import { WarrenMnemonicError, keyPairFromSeed, seedFromMnemonic } from '../src/index.js';

/**
 * Replays vectors/bip39_wordlists_v1.json: a recovery phrase written in any of
 * the ten BIP-39 wordlists opens its wallet with the seed BIP-39 takes from the
 * phrase text, and the phrases every reader refuses are refused here too.
 */
const vectorsPath = fileURLToPath(
  new URL('../../../vectors/bip39_wordlists_v1.json', import.meta.url),
);
const vectors = JSON.parse(readFileSync(vectorsPath, 'utf8'));

describe('BIP-39 wordlists golden vectors', () => {
  it('a phrase in any BIP-39 wordlist opens the wallet its text seeds', () => {
    expect(vectors.accept.length).toBeGreaterThanOrEqual(10);
    for (const v of vectors.accept) {
      const seed = seedFromMnemonic(v.mnemonic);
      expect(Buffer.from(seed).toString('hex'), v.name).toBe(v.seed_hex);
      const { publicKey } = keyPairFromSeed(hexToBytes(v.seed_hex));
      expect(Buffer.from(publicKey).toString('hex'), v.name).toBe(v.pubkey_hex);
    }
  });

  it('a phrase no single wordlist holds with its checksum is refused', () => {
    expect(vectors.refuse.length).toBeGreaterThan(0);
    for (const v of vectors.refuse) {
      expect(() => seedFromMnemonic(v.mnemonic), v.name).toThrow(WarrenMnemonicError);
    }
  });
});
