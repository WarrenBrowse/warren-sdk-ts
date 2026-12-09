import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ACCOUNT_LOGIN_ROW,
  AccountKeys,
  SIG_SUITE_ACCOUNT_HASH_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  SIG_SUITE_WALLET,
  type SignatureSet,
  type SuccessionStatement,
  type TrustAnchorKey,
  decodeAddress,
  decodeSignedSuccession,
  decodeSuccessionStatement,
  encodeSuccessionStatement,
  evaluateSignatureSet,
  keyIdOf,
  seedFromMnemonic,
  signatureSetMessage,
} from '../src/index.js';
import { synth } from './fixtures/synth.js';

/**
 * Replays `vectors/key_derivation_v1.json` (frozen, decision D15) and the
 * account registrations of `vectors/account_keys_v1.json`.
 */
const vectorsPath = (name: string) =>
  fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url));
const derivation = JSON.parse(readFileSync(vectorsPath('key_derivation_v1.json'), 'utf8'));
const accountKeys = JSON.parse(readFileSync(vectorsPath('account_keys_v1.json'), 'utf8'));

const LEGACY_PREFIX = 13295;
const KEYSET_PREFIX = 16369;

function registrationCase(name: string) {
  const found = accountKeys.registrations.find((c: { name: string }) => c.name === name);
  if (!found) throw new Error(`no vector ${name}`);
  return found;
}

function keysOf(phrase: string): AccountKeys {
  const seed = seedFromMnemonic(phrase);
  const keys = AccountKeys.fromWalletSeed(seed);
  seed.fill(0);
  return keys;
}

function equal(a: Uint8Array, b: Uint8Array): boolean {
  return bytesToHex(a) === bytesToHex(b);
}

/**
 * The account registration rule of `identity_v2_ref.verify_registration`, on
 * the SDK's decoders and its login-row check, so the bytes the SDK signs are
 * judged by the reference's order of checks.
 */
function verifyAccountRegistration(subject: string, signedHex: string): string | null {
  const form = subject.startsWith('wq') ? 'keyset' : 'legacy';
  const accountId = decodeAddress(subject, form === 'keyset' ? KEYSET_PREFIX : LEGACY_PREFIX);
  let statement: Uint8Array;
  let signatures: SignatureSet;
  let decoded: SuccessionStatement;
  try {
    ({ statement, signatures } = decodeSignedSuccession(hexToBytes(signedHex)));
    decoded = decodeSuccessionStatement(statement);
  } catch {
    return 'malformed';
  }
  if (!equal(decoded.subject, accountId)) return 'wrong_subject';
  if (decoded.generation !== 1) return 'wrong_generation';
  const objects = decoded.keys.filter((k) => k.purpose === 'objects');
  const anchors = decoded.keys.filter((k) => k.purpose === 'succession_only');
  const shapeOk =
    objects.length === 1 &&
    objects[0]!.key.alg === SIG_SUITE_WALLET.id &&
    anchors.length === 1 &&
    anchors[0]!.key.alg === SIG_SUITE_ACCOUNT_HASH_ANCHOR.id;
  if (!shapeOk) return 'bad_key_set';
  if (form === 'legacy') {
    const frozen = SIG_SUITE_FROZEN_FORMATS.id;
    const addressId = keyIdOf({ alg: frozen, bytes: accountId });
    const signedByAddress = signatures.entries.some(
      (e) =>
        e.alg.kind === 'known' &&
        e.alg.id === frozen &&
        equal(e.keyId, addressId) &&
        ed25519.verify(e.signature, signatureSetMessage(statement), accountId),
    );
    if (!signedByAddress) return 'missing_address_signature';
  } else if (!equal(keysetAccountId(decoded.keys), accountId)) {
    return 'wrong_subject';
  }
  if (evaluateSignatureSet(decoded.keys, ACCOUNT_LOGIN_ROW, statement, signatures, 'objects')) {
    return 'missing_proof_of_possession';
  }
  return null;
}

function keysetAccountId(keys: readonly TrustAnchorKey[]): Uint8Array {
  return sha256(
    concatBytes(
      utf8ToBytes('warren/account-id/v2'),
      encodeSuccessionStatement({ subject: new Uint8Array(0), generation: 1, keys }),
    ),
  );
}

describe('account keys (key_derivation_v1.json)', () => {
  it('one_mnemonic_derives_the_vector_composite_and_anchor_public_keys', () => {
    expect(derivation.vectors.length).toBe(2);
    for (const v of derivation.vectors) {
      const seed = seedFromMnemonic(v.mnemonic);
      expect(bytesToHex(seed)).toBe(v.wallet_seed_hex);
      const keys = AccountKeys.fromWalletSeed(seed);
      expect(bytesToHex(keys.addressPublicKey())).toBe(v.address_key_public_hex);
      expect(bytesToHex(keys.loginPublicKey())).toBe(v.composite.public_key_hex);
      expect(bytesToHex(keys.anchorPublicKey())).toBe(v.account_anchor.public_key_hex);
      keys.dispose();
    }
  });
});

describe('account registration (account_keys_v1.json)', () => {
  it('a_wb_registration_is_the_vector_request_byte_for_byte_and_verifies', () => {
    for (const [phrase, name, tag] of [
      [
        accountKeys.phrases.twenty_four_words,
        'an_account_registers_its_key_set_signed_by_the_address_key_and_the_new_key',
        'reg-a-1',
      ],
      [accountKeys.phrases.twelve_words, 'a_twelve_word_account_registers_the_same_way', 'reg-b-1'],
    ] as const) {
      const v = registrationCase(name);
      const keys = keysOf(phrase);
      const request = keys.registration(synth(tag));
      expect(JSON.stringify(request)).toBe(v.request_json);
      expect(verifyAccountRegistration(request.subject, request.statement_hex)).toBeNull();
      keys.dispose();
    }
  });

  it('a_registration_signed_with_a_fresh_hedge_still_verifies', () => {
    const keys = keysOf(accountKeys.phrases.twelve_words);
    const request = keys.registration();
    expect(request.statement_hex).not.toBe(
      registrationCase('a_twelve_word_account_registers_the_same_way').signed_hex,
    );
    expect(verifyAccountRegistration(request.subject, request.statement_hex)).toBeNull();
    keys.dispose();
  });

  it('the_decoders_and_the_login_row_give_every_account_registration_its_vector_verdict', () => {
    const cases = accountKeys.registrations.filter((c: { kind: string }) => c.kind === 'account');
    expect(cases.length).toBe(14);
    for (const c of cases) {
      expect([c.name, verifyAccountRegistration(c.subject, c.signed_hex)]).toEqual([
        c.name,
        c.refusal,
      ]);
    }
  });

  it('disposed_keys_refuse_to_sign_rather_than_sign_with_wiped_secrets', () => {
    const keys = keysOf(accountKeys.phrases.twelve_words);
    keys.dispose();
    expect(() => keys.registration()).toThrow(/disposed/);
    expect(() => keys.signObject(new Uint8Array(1))).toThrow(/disposed/);
    expect(() => keys.addressKeyPair()).toThrow(/disposed/);
    expect(() => keys.keySet()).toThrow(/disposed/);
  });

  it('the_secrets_never_show_in_a_serialization_of_the_keys', () => {
    const keys = keysOf(accountKeys.phrases.twelve_words);
    keys.loginPublicKey();
    expect(Object.keys(keys)).toEqual([]);
    expect(JSON.stringify(keys)).toBe('{}');
    keys.dispose();
  });
});
