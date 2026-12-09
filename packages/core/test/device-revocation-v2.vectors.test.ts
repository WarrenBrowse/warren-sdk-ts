import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  AccountKeys,
  type KeySet,
  type TrustAnchorKey,
  decodeAddress,
  decodePublicKey,
  parseDeviceId,
  revocationMessageV2,
  seedFromMnemonic,
  verifyRevocationV2,
} from '../src/index.js';

/** Replays `vectors/device_revocation_v2.json`: the revocation the account's key set signs. */
const vectorsPath = (name: string) =>
  fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url));
const revocation = JSON.parse(readFileSync(vectorsPath('device_revocation_v2.json'), 'utf8'));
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

describe('device revocation /v2 (device_revocation_v2.json)', () => {
  it('the_signed_message_is_the_vector_bytes', () => {
    const account = keySetOf(revocation.account);
    const message = revocationMessageV2(
      account.accountId,
      parseDeviceId(revocation.device_id),
      revocation.revoked_at_unix_secs,
    );
    expect(bytesToHex(message)).toBe(revocation.message_hex);
  });

  it('every_case_gets_its_vector_verdict', () => {
    expect(revocation.cases.length).toBe(8);
    for (const c of revocation.cases) {
      const verdict = verifyRevocationV2(
        keySetOf(c.key_set),
        parseDeviceId(c.device_id),
        JSON.parse(c.statement_json),
      );
      expect([c.name, verdict]).toEqual([c.name, c.verdict === 'valid' ? 'valid' : c.refusal]);
    }
  });

  it('a_revoked_device_verifies_the_refusal_against_the_key_set_its_own_seed_derives', () => {
    const seed = seedFromMnemonic(accountKeys.phrases.twenty_four_words);
    const keys = AccountKeys.fromWalletSeed(seed);
    seed.fill(0);
    const refusal = JSON.parse(revocation.refusal_json);
    expect(
      verifyRevocationV2(keys.keySet(), parseDeviceId(revocation.device_id), refusal.revocation_v2),
    ).toBe('valid');
    expect(verifyRevocationV2(keys.keySet(), parseDeviceId(revocation.device_id), null)).toBe(
      'malformed',
    );
    keys.dispose();
  });
});
