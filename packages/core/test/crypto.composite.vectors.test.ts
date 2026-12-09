import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { p384 } from '@noble/curves/p384';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import { base64 } from '@scure/base';
import { describe, expect, it } from 'vitest';
import { decodePublicKey, sigSuiteByTextId, verifySignature } from '../src/index.js';

/**
 * RFC 10073 composites as Warren calls them, replayed from
 * `vectors/composite_sig_v1.json` (Warren's cases with their negative ones)
 * and `vectors/rfc10073_composite_v1.json` (the RFC's Appendix E, unmodified),
 * as the engine's `tests/composite_vectors_v1.rs` does. The verifier under
 * test is the SDK's; the signer that reproduces the hedged signatures is
 * written here from the libraries, as the oracle of the bytes.
 */
function load<T>(name: string): T {
  return JSON.parse(
    readFileSync(fileURLToPath(new URL(`../../../vectors/${name}`, import.meta.url)), 'utf8'),
  ) as T;
}

interface Combination {
  alg: string;
  key_material_hex: string;
  public_key_hex: string;
  cases: {
    name: string;
    message_hex: string;
    rnd_hex?: string;
    signature_hex: string;
    valid: boolean;
  }[];
  component_cases: {
    name: string;
    component: string;
    public_key_hex: string;
    message_hex: string;
    ctx_hex: string;
    signature_hex: string;
    valid: boolean;
  }[];
}

const warren = load<{ schema: string; combinations: Combination[] }>('composite_sig_v1.json');
const rfc = load<{
  schema: string;
  m: string;
  ctx: string;
  tests: { tcId: string; pk: string; sk: string; s: string; sWithContext: string }[];
}>('rfc10073_composite_v1.json');

const PREFIX = utf8ToBytes('CompositeAlgorithmSignatures2025');

/** FIPS 204 algorithm 2's message: 0 || len(ctx) || ctx || M. */
function mldsaMessage(message: Uint8Array, ctx: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0, ctx.length), ctx, message);
}

/** The oracle signer of a combination, from its key material. */
function oracleSign(alg: string, material: Uint8Array, message: Uint8Array, rnd: Uint8Array) {
  const suite = sigSuiteByTextId(alg);
  if (suite?.compositeLabel === undefined) throw new Error(`not a composite: ${alg}`);
  const label = utf8ToBytes(suite.compositeLabel);
  const mp = concatBytes(PREFIX, label, Uint8Array.of(0), sha512(message));
  const seed = material.subarray(0, 32);
  if (alg === 'mldsa65_ed25519_sha512') {
    const { secretKey } = ml_dsa65.keygen(seed);
    return concatBytes(
      ml_dsa65.internal.sign(secretKey, mldsaMessage(mp, label), rnd),
      ed25519.sign(mp, material.subarray(32)),
    );
  }
  const { secretKey } = ml_dsa87.keygen(seed);
  const d = (BigInt(`0x${bytesToHex(material.subarray(32))}`) % (p384.CURVE.n - 1n)) + 1n;
  const ecdsa = p384.sign(mp, d, { prehash: true, lowS: false }).toDERRawBytes();
  return concatBytes(ml_dsa87.internal.sign(secretKey, mldsaMessage(mp, label), rnd), ecdsa);
}

describe('composite signatures (composite_sig_v1.json)', () => {
  it('returns the verdict of every case of both combinations', () => {
    expect(warren.schema).toBe('composite_sig/v1');
    let seen = 0;
    for (const combination of warren.combinations) {
      const suite = sigSuiteByTextId(combination.alg);
      if (suite === undefined) throw new Error(`unknown suite ${combination.alg}`);
      const key = decodePublicKey(suite.id, hexToBytes(combination.public_key_hex));
      for (const c of combination.cases) {
        const got = verifySignature(key, hexToBytes(c.message_hex), hexToBytes(c.signature_hex));
        expect(got, `${combination.alg} ${c.name}`).toBe(c.valid);
        seen += 1;
      }
    }
    expect(seen).toBeGreaterThanOrEqual(28);
  });

  it('reproduces every hedged signature byte for byte', () => {
    for (const combination of warren.combinations) {
      const material = hexToBytes(combination.key_material_hex);
      let reproduced = 0;
      for (const c of combination.cases) {
        if (c.rnd_hex === undefined) continue;
        const signature = oracleSign(
          combination.alg,
          material,
          hexToBytes(c.message_hex),
          hexToBytes(c.rnd_hex),
        );
        expect(bytesToHex(signature), c.name).toBe(c.signature_hex);
        reproduced += 1;
      }
      expect(reproduced, combination.alg).toBe(2);
    }
  });

  it('verifies an ML-DSA half only with its label over the representative', () => {
    for (const combination of warren.combinations) {
      for (const c of combination.component_cases) {
        const variant =
          c.component === 'ML-DSA-65' ? ml_dsa65 : c.component === 'ML-DSA-87' ? ml_dsa87 : null;
        if (variant === null) continue;
        let got: boolean;
        try {
          got = variant.internal.verify(
            hexToBytes(c.public_key_hex),
            mldsaMessage(hexToBytes(c.message_hex), hexToBytes(c.ctx_hex)),
            hexToBytes(c.signature_hex),
          );
        } catch {
          got = false;
        }
        expect(got, c.name).toBe(c.valid);
      }
    }
  });
});

describe('the composite Edwards half', () => {
  it('refuses a small-order R even when the equation holds', () => {
    // R the identity and s = k * a make sB = R + kA hold under both the
    // cofactored and the cofactorless equation; only the strict rule refuses.
    const combination = warren.combinations.find((c) => c.alg === 'mldsa65_ed25519_sha512');
    if (combination === undefined) throw new Error('no composite of the wallet suite');
    const material = hexToBytes(combination.key_material_hex);
    const key = decodePublicKey(
      sigSuiteByTextId(combination.alg)?.id ?? 0,
      hexToBytes(combination.public_key_hex),
    );
    const message = utf8ToBytes('a small-order R');
    const label = utf8ToBytes(sigSuiteByTextId(combination.alg)?.compositeLabel ?? '');
    const mp = concatBytes(PREFIX, label, Uint8Array.of(0), sha512(message));
    const { secretKey } = ml_dsa65.keygen(material.subarray(0, 32));
    const mldsa = ml_dsa65.internal.sign(secretKey, mldsaMessage(mp, label), new Uint8Array(32));
    const { scalar, pointBytes } = ed25519.utils.getExtendedPublicKey(material.subarray(32));
    const identity = new Uint8Array(32);
    identity[0] = 1;
    const order = ed25519.CURVE.n;
    const le = (bytes: Uint8Array) => BigInt(`0x${bytesToHex(Uint8Array.from(bytes).reverse())}`);
    const k = le(sha512(concatBytes(identity, pointBytes, mp))) % order;
    const s = (k * scalar) % order;
    const sBytes = hexToBytes(s.toString(16).padStart(64, '0')).reverse();
    const forged = concatBytes(mldsa, identity, sBytes);
    expect(ed25519.verify(concatBytes(identity, sBytes), mp, pointBytes, { zip215: false })).toBe(
      true,
    );
    expect(verifySignature(key, message, forged)).toBe(false);
  });
});

describe('RFC 10073 Appendix E (rfc10073_composite_v1.json)', () => {
  it('verifies the RFC signatures, and refuses the one made with a context', () => {
    expect(rfc.schema).toBe('rfc10073_composite/v1');
    const m = base64.decode(rfc.m);
    const ctx = base64.decode(rfc.ctx);
    let seen = 0;
    for (const test of rfc.tests) {
      const pk = base64.decode(test.pk);
      const s = base64.decode(test.s);
      const sCtx = base64.decode(test.sWithContext);
      if (
        test.tcId === 'id-MLDSA65-Ed25519-SHA512' ||
        test.tcId === 'id-MLDSA87-ECDSA-P384-SHA512'
      ) {
        const alg =
          test.tcId === 'id-MLDSA65-Ed25519-SHA512'
            ? 'mldsa65_ed25519_sha512'
            : 'mldsa87_ecdsa_p384_sha512';
        const key = decodePublicKey(sigSuiteByTextId(alg)?.id ?? 0, pk);
        expect(verifySignature(key, m, s), alg).toBe(true);
        // Warren calls the composite with an empty context.
        expect(verifySignature(key, m, sCtx), alg).toBe(false);
        expect(verifySignature(key, concatBytes(m, utf8ToBytes('.')), s), alg).toBe(false);
      } else {
        const variant = test.tcId === 'id-ML-DSA-65' ? ml_dsa65 : ml_dsa87;
        expect(bytesToHex(variant.keygen(base64.decode(test.sk)).publicKey)).toBe(bytesToHex(pk));
        expect(variant.internal.verify(pk, mldsaMessage(m, new Uint8Array()), s)).toBe(true);
        expect(variant.internal.verify(pk, mldsaMessage(m, ctx), sCtx)).toBe(true);
        expect(variant.internal.verify(pk, mldsaMessage(m, new Uint8Array()), sCtx)).toBe(false);
      }
      seen += 1;
    }
    expect(seen).toBe(4);
  });
});
