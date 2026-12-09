import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { p384 } from '@noble/curves/p384';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import { slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa';
import { describe, expect, it } from 'vitest';
import {
  FAMILY_CLASS,
  SIG_POLICIES,
  SIG_SUITES,
  decodePublicKey,
  keyIdOf,
  requirementText,
  sigPolicyById,
  sigSuiteById,
  sigSuiteByTextId,
  signatureSetMessage,
} from '../src/index.js';

/**
 * The signature registries of `vectors/sig_suite_v1.json`, which the engine
 * (`warrenguard-suite`, `tests/sig_suite_vectors_v1.rs`) replays too: ids,
 * text ids, families, lengths, policies, key ids and the bound message.
 */
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/sig_suite_v1.json', import.meta.url)),
    'utf8',
  ),
) as {
  schema: string;
  families: { text_id: string; class: string }[];
  registry: {
    id: number;
    text_id: string;
    status: string;
    families: string[];
    public_key_len: number;
    max_signature_len: number;
    fixed_signature_len: boolean;
    key_material_len: number;
    rfc10073_label?: string;
  }[];
  unknown_ids: number[];
  unknown_text_ids: string[];
  policies: { id: number; text_id: string; clauses: string[][] }[];
  unknown_policy_ids: number[];
  key_ids: { alg: string; public_key_hex: string; key_id_hex: string }[];
  bound_message: { domain: string; body_hex: string; bound_message_hex: string };
  holder_key_derivation: {
    key_class: string;
    alg: string;
    purpose: string;
    seed_hex: string;
    hkdf_salt: string;
    hkdf_info: string;
    key_material_hex: string;
    public_key_hex: string;
  }[];
};

describe('signature registry (sig_suite_v1.json)', () => {
  it('holds every suite of the corpus with its id, families and lengths', () => {
    expect(corpus.schema).toBe('sig_suite/v1');
    expect(SIG_SUITES.length).toBe(corpus.registry.length);
    for (const entry of corpus.registry) {
      expect(entry.status).toBe('implemented');
      const suite = sigSuiteById(entry.id);
      expect(suite?.textId).toBe(entry.text_id);
      expect(sigSuiteByTextId(entry.text_id)).toBe(suite);
      expect(suite?.families).toEqual(entry.families);
      expect(suite?.publicKeyLen).toBe(entry.public_key_len);
      expect(suite?.maxSignatureLen).toBe(entry.max_signature_len);
      expect(suite?.fixedSignatureLen).toBe(entry.fixed_signature_len);
      expect(suite?.keyMaterialLen).toBe(entry.key_material_len);
      expect(suite?.compositeLabel).toBe(entry.rfc10073_label);
    }
  });

  it('gives every family its class', () => {
    for (const family of corpus.families) {
      expect(FAMILY_CLASS[family.text_id as keyof typeof FAMILY_CLASS]).toBe(family.class);
    }
  });

  it('refuses every unknown id and text id, never mapping one to a default', () => {
    for (const id of corpus.unknown_ids) expect(sigSuiteById(id)).toBeUndefined();
    for (const text of corpus.unknown_text_ids) expect(sigSuiteByTextId(text)).toBeUndefined();
  });

  it('holds every policy with its clauses', () => {
    expect(SIG_POLICIES.length).toBe(corpus.policies.length);
    for (const entry of corpus.policies) {
      const policy = sigPolicyById(entry.id);
      expect(policy?.textId).toBe(entry.text_id);
      expect(policy?.clauses.map((clause) => clause.map(requirementText))).toEqual(entry.clauses);
    }
    for (const id of corpus.unknown_policy_ids) expect(sigPolicyById(id)).toBeUndefined();
  });

  it('computes the key ids and the bound message of the corpus', () => {
    for (const entry of corpus.key_ids) {
      const suite = sigSuiteByTextId(entry.alg);
      expect(suite).toBeDefined();
      const key = decodePublicKey(suite?.id ?? 0, hexToBytes(entry.public_key_hex));
      expect(bytesToHex(keyIdOf(key))).toBe(entry.key_id_hex);
    }
    const bound = corpus.bound_message;
    expect(bytesToHex(signatureSetMessage(hexToBytes(bound.body_hex)))).toBe(
      bound.bound_message_hex,
    );
    expect(bound.bound_message_hex.startsWith(bytesToHex(utf8ToBytes(bound.domain)))).toBe(true);
  });

  it('names each derivation label from the registry text id, and the corpus keys decode', () => {
    // A client derives no anchor key; this replays the labels and checks the
    // registry lengths against what an operator's derivation yields, with the
    // libraries as the oracle.
    const order = p384.CURVE.n;
    for (const entry of corpus.holder_key_derivation) {
      const suite = sigSuiteByTextId(entry.alg);
      if (suite === undefined) throw new Error(`unknown suite ${entry.alg}`);
      const anchor = entry.purpose === 'succession_only' ? 'anchor/' : '';
      expect(entry.hkdf_salt).toBe(`warren/${entry.key_class}/v1`);
      expect(entry.hkdf_info).toBe(`warren/${entry.key_class}/${anchor}${suite.textId}/v1`);
      const material = hkdf(
        sha256,
        hexToBytes(entry.seed_hex),
        utf8ToBytes(entry.hkdf_salt),
        utf8ToBytes(entry.hkdf_info),
        suite.keyMaterialLen,
      );
      expect(bytesToHex(material)).toBe(entry.key_material_hex);
      let publicKey: Uint8Array;
      if (suite.compositeLabel !== undefined) {
        const c = BigInt(`0x${bytesToHex(material.subarray(32))}`);
        const d = (c % (order - 1n)) + 1n;
        publicKey = new Uint8Array([
          ...ml_dsa87.keygen(material.subarray(0, 32)).publicKey,
          ...p384.getPublicKey(d, false),
        ]);
      } else {
        publicKey = slh_dsa_sha2_256s.keygen(material).publicKey;
      }
      expect(bytesToHex(publicKey)).toBe(entry.public_key_hex);
      expect(decodePublicKey(suite.id, publicKey).bytes.length).toBe(suite.publicKeyLen);
    }
  });
});
