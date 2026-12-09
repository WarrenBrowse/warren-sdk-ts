import { ed25519 } from '@noble/curves/ed25519';
import { p384 } from '@noble/curves/p384';
import { expand, extract } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { concatBytes, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa65, ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import { slh_dsa_sha2_192s, slh_dsa_sha2_256s } from '@noble/post-quantum/slh-dsa';
import type { AnchorKeyPurpose } from '../product.js';
import {
  SIG_SUITE_ACCOUNT_HASH_ANCHOR,
  SIG_SUITE_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  SIG_SUITE_OPERATOR_HASH_ANCHOR,
  SIG_SUITE_WALLET,
  type SigSuite,
  sigSuiteById,
} from './sig-registry.js';

/**
 * The one module per signature suite of the registry (plan rules R1 and R4):
 * a public key is decoded once, under its suite, and every signature is
 * verified through {@link verifySignature}, which returns a verdict and never
 * throws. The rules are the engine's (`warrenguard-suite` `signature/`),
 * replayed against `vectors/composite_sig_v1.json`,
 * `rfc10073_composite_v1.json`, `sigset_v1.json` and `succession_v1.json`.
 *
 * A client signs only with the keys its wallet derives (plan rule R7,
 * `vectors/key_derivation_v1.json`): the composite login key of the wallet
 * suite, and the hash-based account anchor, whose public key alone is
 * derived here. It holds no anchor or server key.
 */

/** A public key, decoded under its suite. */
export interface SignaturePublicKey {
  /** The registry id of its suite. */
  readonly alg: number;
  readonly bytes: Uint8Array;
}

/** A key, a signature or a set this build refuses to read. */
export class WarrenSigSetError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WarrenSigSetError';
  }
}

const COMPOSITE_PREFIX = utf8ToBytes('CompositeAlgorithmSignatures2025');
const KEY_ID_DOMAIN = utf8ToBytes('warren/key-id/v1');

/** The ML-DSA half of a composite: its parameter set and its lengths. */
interface MlDsaHalf {
  readonly signer: typeof ml_dsa65;
  readonly publicKeyLen: number;
  readonly signatureLen: number;
}

const MLDSA65: MlDsaHalf = { signer: ml_dsa65, publicKeyLen: 1952, signatureLen: 3309 };
const MLDSA87: MlDsaHalf = { signer: ml_dsa87, publicKeyLen: 2592, signatureLen: 4627 };

/** The composite of a suite id: its ML-DSA half and how its other half verifies. */
interface Composite {
  readonly mldsa: MlDsaHalf;
  readonly label: Uint8Array;
  readonly classicalKeyIsValid: (key: Uint8Array) => boolean;
  readonly classicalVerify: (key: Uint8Array, message: Uint8Array, sig: Uint8Array) => boolean;
}

function compositeOf(alg: number): Composite | undefined {
  if (alg === SIG_SUITE_WALLET.id) {
    return {
      mldsa: MLDSA65,
      label: utf8ToBytes(SIG_SUITE_WALLET.compositeLabel ?? ''),
      classicalKeyIsValid: (key) => strictEdwardsPoint(key) !== null,
      classicalVerify: verifyEdwardsStrict,
    };
  }
  if (alg === SIG_SUITE_ANCHOR.id) {
    return {
      mldsa: MLDSA87,
      label: utf8ToBytes(SIG_SUITE_ANCHOR.compositeLabel ?? ''),
      classicalKeyIsValid: (key) => weierstrassPoint(key) !== null,
      classicalVerify: verifyWeierstrass,
    };
  }
  return undefined;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

function bytesToBigInt(bytes: Uint8Array): bigint {
  let out = 0n;
  for (const byte of bytes) out = (out << 8n) | BigInt(byte);
  return out;
}

function littleEndianToBigInt(bytes: Uint8Array): bigint {
  return bytesToBigInt(Uint8Array.from(bytes).reverse());
}

type EdwardsPoint = ReturnType<typeof ed25519.ExtendedPoint.fromHex>;

/** A point that re-encodes to its own bytes and is not of small order, or null. */
function strictEdwardsPoint(bytes: Uint8Array): EdwardsPoint | null {
  if (bytes.length !== 32) return null;
  try {
    const point = ed25519.ExtendedPoint.fromHex(bytes, false);
    if (!equalBytes(point.toRawBytes(), bytes) || point.isSmallOrder()) return null;
    return point;
  } catch {
    return null;
  }
}

/**
 * The strict rule of the composite's Edwards half: canonical encodings of the
 * key and of R, neither of small order, a canonical s, and the cofactored
 * equation (noble's).
 */
function verifyEdwardsStrict(key: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  if (strictEdwardsPoint(key) === null || strictEdwardsPoint(sig.subarray(0, 32)) === null) {
    return false;
  }
  try {
    return ed25519.verify(sig, message, key, { zip215: false });
  } catch {
    return false;
  }
}

/**
 * The rule of the frozen formats inside a set, as ed25519-dalek's
 * `verify_strict`: neither the key nor R of small order, a canonical s, and
 * the cofactorless equation compared on the encoding of R.
 */
function verifyEdwardsLegacy(key: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (sig.length !== 64) return false;
  const a = strictEdwardsPoint(key);
  const rBytes = sig.subarray(0, 32);
  if (a === null || strictEdwardsPoint(rBytes) === null) return false;
  const order = ed25519.CURVE.n;
  const s = littleEndianToBigInt(sig.subarray(32));
  if (s >= order) return false;
  const k = littleEndianToBigInt(sha512(concatBytes(rBytes, key, message))) % order;
  const base = ed25519.ExtendedPoint.BASE;
  const r = base.multiplyUnsafe(s).subtract(a.multiplyUnsafe(k));
  return equalBytes(r.toRawBytes(), rBytes);
}

/** An uncompressed point on the curve, or null. */
function weierstrassPoint(bytes: Uint8Array) {
  if (bytes.length !== 97 || bytes[0] !== 0x04) return null;
  try {
    const point = p384.ProjectivePoint.fromHex(bytes);
    point.assertValidity();
    return point;
  } catch {
    return null;
  }
}

/** One minimal DER INTEGER of at most 48 bytes at `at`, with the offset after it. */
function derInteger(input: Uint8Array, at: number): [bigint, number] | null {
  if (input[at] !== 0x02) return null;
  const len = input[at + 1];
  if (len === undefined || at + 2 + len > input.length || len === 0) return null;
  const body = input.subarray(at + 2, at + 2 + len);
  const first = body[0] ?? 0;
  const second = body[1];
  if ((first & 0x80) !== 0) return null;
  if (first === 0 && (second === undefined || (second & 0x80) === 0)) return null;
  const digits = first === 0 ? body.subarray(1) : body;
  if (digits.length > 48) return null;
  return [bytesToBigInt(digits), at + 2 + len];
}

/** The strict DER signature of the engine: a short-form SEQUENCE of two minimal INTEGERs. */
function derSignature(input: Uint8Array): [bigint, bigint] | null {
  if (input.length < 2 || input[0] !== 0x30) return null;
  const len = input[1] ?? 0;
  if (len >= 0x80 || len !== input.length - 2) return null;
  const r = derInteger(input, 2);
  if (r === null) return null;
  const s = derInteger(input, r[1]);
  if (s === null || s[1] !== input.length) return null;
  return [r[0], s[0]];
}

/** The composite's Weierstrass half: SHA-384 of the message, strict DER, s high or low. */
function verifyWeierstrass(key: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (weierstrassPoint(key) === null) return false;
  const rs = derSignature(sig);
  if (rs === null) return false;
  const [r, s] = rs;
  const order = p384.CURVE.n;
  if (r < 1n || r >= order || s < 1n || s >= order) return false;
  const compact = hexToBytes(r.toString(16).padStart(96, '0') + s.toString(16).padStart(96, '0'));
  try {
    return p384.verify(compact, message, key, { prehash: true, lowS: false, format: 'compact' });
  } catch {
    return false;
  }
}

/** FIPS 204 algorithm 3's message: 0 || len(ctx) || ctx || M. */
function mldsaMessage(message: Uint8Array, ctx: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0, ctx.length), ctx, message);
}

/** RFC 10073 section 3.2 with an empty context: Prefix || Label || 0 || SHA-512(M). */
function representative(label: Uint8Array, message: Uint8Array): Uint8Array {
  return concatBytes(COMPOSITE_PREFIX, label, Uint8Array.of(0), sha512(message));
}

function verifyComposite(
  composite: Composite,
  key: Uint8Array,
  message: Uint8Array,
  sig: Uint8Array,
): boolean {
  const { mldsa, label } = composite;
  if (sig.length <= mldsa.signatureLen) return false;
  const mp = representative(label, message);
  try {
    if (
      !mldsa.signer.internal.verify(
        key.subarray(0, mldsa.publicKeyLen),
        mldsaMessage(mp, label),
        sig.subarray(0, mldsa.signatureLen),
      )
    ) {
      return false;
    }
  } catch {
    return false;
  }
  return composite.classicalVerify(
    key.subarray(mldsa.publicKeyLen),
    mp,
    sig.subarray(mldsa.signatureLen),
  );
}

/**
 * Decodes a public key under the suite `alg`: the registry length, and for a
 * composite an Edwards half that re-encodes to its bytes and is not of small
 * order, or an uncompressed point on the curve.
 * @throws {WarrenSigSetError} for a suite this build does not know or a key
 * its decoder refuses.
 */
export function decodePublicKey(alg: number, bytes: Uint8Array): SignaturePublicKey {
  const suite = sigSuiteById(alg);
  if (suite === undefined) throw new WarrenSigSetError('a suite this build does not know');
  if (bytes.length !== suite.publicKeyLen)
    throw new WarrenSigSetError('a public key of a wrong length');
  const composite = compositeOf(alg);
  if (
    composite !== undefined &&
    !composite.classicalKeyIsValid(bytes.subarray(composite.mldsa.publicKeyLen))
  ) {
    throw new WarrenSigSetError('a public key its decoder refuses');
  }
  return Object.freeze({ alg, bytes: Uint8Array.from(bytes) });
}

/** Whether `sig` is a valid signature of `message` by `key`. Never throws. */
export function verifySignature(
  key: SignaturePublicKey,
  message: Uint8Array,
  sig: Uint8Array,
): boolean {
  const suite = sigSuiteById(key.alg);
  if (suite === undefined || sig.length > suite.maxSignatureLen) return false;
  if (key.alg === SIG_SUITE_FROZEN_FORMATS.id) return verifyEdwardsLegacy(key.bytes, message, sig);
  const composite = compositeOf(key.alg);
  if (composite !== undefined) return verifyComposite(composite, key.bytes, message, sig);
  const hashBased =
    key.alg === SIG_SUITE_OPERATOR_HASH_ANCHOR.id
      ? slh_dsa_sha2_256s
      : key.alg === SIG_SUITE_ACCOUNT_HASH_ANCHOR.id
        ? slh_dsa_sha2_192s
        : undefined;
  if (hashBased === undefined) return false;
  try {
    return hashBased.verify(key.bytes, message, sig);
  } catch {
    return false;
  }
}

/** The 8-byte key id: SHA-256("warren/key-id/v1" || u16 BE suite || public key), cut. */
export function keyIdOf(key: SignaturePublicKey): Uint8Array {
  return sha256(
    concatBytes(KEY_ID_DOMAIN, Uint8Array.of(key.alg >> 8, key.alg & 0xff), key.bytes),
  ).slice(0, 8);
}

/** Length of the seed a wallet holds and every account key derives from. */
export const HOLDER_SEED_LEN = 32;

/** Length of the hedge each hedged signature takes. */
export const HEDGE_LEN = 32;

/**
 * The key material of a wallet-derived suite from a 32-byte holder seed
 * (plan rule R7): HKDF-SHA256 with the salt naming the key class and the info
 * naming class, purpose and suite, cut to the suite's material length (the
 * ML-DSA-65 seed then the Ed25519 seed for the wallet composite; SK.seed,
 * SK.prf and PK.seed for the account anchor). Frozen by
 * `vectors/key_derivation_v1.json`.
 * @throws {RangeError} for a seed that is not 32 bytes, or a suite no wallet derives.
 */
export function deriveKeyMaterial(
  seed32: Uint8Array,
  keyClass: string,
  suite: SigSuite,
  purpose: AnchorKeyPurpose,
): Uint8Array {
  if (seed32.length !== HOLDER_SEED_LEN) throw new RangeError('a holder seed is 32 bytes');
  if (suite.id !== SIG_SUITE_WALLET.id && suite.id !== SIG_SUITE_ACCOUNT_HASH_ANCHOR.id) {
    throw new RangeError('a suite no wallet derives');
  }
  const salt = utf8ToBytes(`warren/${keyClass}/v1`);
  const info = utf8ToBytes(
    purpose === 'succession_only'
      ? `warren/${keyClass}/anchor/${suite.textId}/v1`
      : `warren/${keyClass}/${suite.textId}/v1`,
  );
  // Extract and expand apart so the pseudorandom key, from which every key of
  // the class derives, is wiped rather than left to the collector.
  const prk = extract(sha256, seed32, salt);
  const material = expand(sha256, prk, info, suite.keyMaterialLen);
  prk.fill(0);
  return material;
}

/** A wallet composite signing key: its material, expanded once. */
export interface CompositeKey {
  readonly publicKey: Uint8Array;
  /** The ML-DSA-65 expanded secret key. Secret. */
  readonly mldsaSecret: Uint8Array;
  /** The Ed25519 seed. Secret. */
  readonly ed25519Seed: Uint8Array;
}

/** Expands the wallet composite's key material (RFC 10073 section 4.2). */
export function compositeKeyFromMaterial(material: Uint8Array): CompositeKey {
  if (material.length !== SIG_SUITE_WALLET.keyMaterialLen) {
    throw new RangeError('composite key material is 64 bytes');
  }
  const { publicKey: mldsaPublic, secretKey: mldsaSecret } = MLDSA65.signer.keygen(
    material.subarray(0, 32),
  );
  const ed25519Seed = material.slice(32);
  return {
    publicKey: concatBytes(mldsaPublic, ed25519.getPublicKey(ed25519Seed)),
    mldsaSecret,
    ed25519Seed,
  };
}

/** Zeroizes the secret halves of a composite key. */
export function wipeCompositeKey(key: CompositeKey): void {
  key.mldsaSecret.fill(0);
  key.ed25519Seed.fill(0);
}

/**
 * Signs with the wallet composite: ML-DSA-65 over M' with the label as its
 * context, hedged with the 32 bytes `hedge` (fresh CSPRNG bytes when absent),
 * then Ed25519 over M'. The signature is the ML-DSA one followed by the
 * Ed25519 one, the form {@link verifySignature} reads.
 */
export function compositeSign(
  key: CompositeKey,
  message: Uint8Array,
  hedge?: Uint8Array,
): Uint8Array {
  const rnd = hedge ?? randomBytes(HEDGE_LEN);
  if (rnd.length !== HEDGE_LEN) throw new RangeError('a hedge is 32 bytes');
  const label = utf8ToBytes(SIG_SUITE_WALLET.compositeLabel ?? '');
  const mp = representative(label, message);
  const mldsa = MLDSA65.signer.internal.sign(key.mldsaSecret, mldsaMessage(mp, label), rnd);
  return concatBytes(mldsa, ed25519.sign(mp, key.ed25519Seed));
}

/**
 * The account anchor's public key from its key material (FIPS 205
 * `slh_keygen_internal`). A hash-based key generation: slow, so derive it
 * when a statement needs it.
 */
export function anchorPublicKeyFromMaterial(material: Uint8Array): Uint8Array {
  if (material.length !== SIG_SUITE_ACCOUNT_HASH_ANCHOR.keyMaterialLen) {
    throw new RangeError('anchor key material is 72 bytes');
  }
  const { publicKey, secretKey } = slh_dsa_sha2_192s.keygen(material);
  secretKey.fill(0);
  return publicKey;
}
