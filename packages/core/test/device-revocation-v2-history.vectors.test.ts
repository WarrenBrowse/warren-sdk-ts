import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  AccountKeys,
  type KeySet,
  type TrustAnchorKey,
  decodeAddress,
  decodePublicKey,
  parseDeviceId,
  seedFromMnemonic,
  verifyRevocationV2,
} from '../src/index.js';

/**
 * Replays `vectors/device_revocation_v2_history.json`: a revocation signed
 * after a key succession, verified through the key history it carries.
 */
const vectorsPath = (name: string) =>
  fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url));
const history = JSON.parse(readFileSync(vectorsPath('device_revocation_v2_history.json'), 'utf8'));
const accountKeys = JSON.parse(readFileSync(vectorsPath('account_keys_v1.json'), 'utf8'));

const SUITES: Record<string, number> = { mldsa65_ed25519_sha512: 2, slh_dsa_sha2_192s: 5 };

function keySetOf(v: {
  kind: string;
  subject: string;
  generation: number;
  keys: { alg: string; purpose: string; public_key_hex: string }[];
}): KeySet {
  return {
    kind: v.kind,
    subject: v.subject,
    accountId: decodeAddress(v.subject),
    generation: v.generation,
    keys: v.keys.map(
      (k): TrustAnchorKey => ({
        key: decodePublicKey(SUITES[k.alg]!, hexToBytes(k.public_key_hex)),
        purpose: k.purpose as TrustAnchorKey['purpose'],
      }),
    ),
  };
}

describe('device revocation /v2 after a succession (device_revocation_v2_history.json)', () => {
  it('every_case_gets_its_vector_verdict', () => {
    expect(history.cases.length).toBe(6);
    for (const c of history.cases) {
      const verdict = verifyRevocationV2(
        keySetOf(c.key_set),
        parseDeviceId(c.device_id),
        JSON.parse(c.statement_json),
      );
      expect([c.name, verdict]).toEqual([c.name, c.verdict === 'valid' ? 'valid' : c.refusal]);
    }
  });

  it('a_revocation_signed_after_a_succession_verifies_on_the_revoked_device', () => {
    const seed = seedFromMnemonic(accountKeys.phrases.twenty_four_words);
    const keys = AccountKeys.fromWalletSeed(seed);
    seed.fill(0);
    const refusal = JSON.parse(history.refusal_json);
    expect(
      verifyRevocationV2(keys.keySet(), parseDeviceId(history.device_id), refusal.revocation_v2),
    ).toBe('valid');
    keys.dispose();
  });

  it('a_key_history_that_is_not_a_list_of_strings_is_malformed', () => {
    const statement = { ...JSON.parse(history.statement_json), key_history: [7] };
    expect(
      verifyRevocationV2(keySetOf(history.account), parseDeviceId(history.device_id), statement),
    ).toBe('malformed');
  });
});
