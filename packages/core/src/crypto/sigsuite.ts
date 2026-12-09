import { ed25519 } from '@noble/curves/ed25519';
import { expand, extract } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes, hexToBytes, randomBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa65 } from '@noble/post-quantum/ml-dsa';
import { slh_dsa_sha2_192s } from '@noble/post-quantum/slh-dsa';

/**
 * The part of the Warren signature-suite registry an account client needs
 * (warrenguard-suite, pinned by `vectors/key_derivation_v1.json`,
 * `account_keys_v1.json` and `auth_v2.json`): the labelled seed derivation,
 * the RFC 10073 `MLDSA65-Ed25519-SHA512` composite, the SLH-DSA-SHA2-192s
 * account anchor's key generation, key ids, the signature set in its binary
 * and JSON forms, and the succession statement.
 */

/** Suite id of the legacy Ed25519 address key. */
export const ALG_ED25519_LEGACY = 1;
/** Suite id of the `MLDSA65-Ed25519-SHA512` composite, the account's login key. */
export const ALG_MLDSA65_ED25519 = 2;
/** Suite id of SLH-DSA-SHA2-192s, the account anchor. */
export const ALG_SLH_DSA_SHA2_192S = 5;

/** The suite of keys derived from a wallet phrase: the account's login key
 * (the engine's `SigAlg::WALLET`). Code outside this registry names it so. */
export const SUITE_WALLET = ALG_MLDSA65_ED25519;
/** The rule of the frozen formats that carry no suite id: the account's
 * address key (the engine's `SigAlg::FROZEN_FORMATS`). */
export const SUITE_FROZEN_FORMATS = ALG_ED25519_LEGACY;
/** The hash-based key an account derives from its phrase, that signs the
 * succession of its login key only (the engine's `SigAlg::ACCOUNT_HASH_ANCHOR`). */
export const SUITE_ACCOUNT_HASH_ANCHOR = ALG_SLH_DSA_SHA2_192S;

/** Length of the seed a wallet holds and every account key derives from. */
export const HOLDER_SEED_LEN = 32;

/** Text ids of the suites, as the JSON forms carry them. */
const TEXT_IDS: Readonly<Record<number, string>> = {
  1: 'ed25519_legacy',
  2: 'mldsa65_ed25519_sha512',
  3: 'mldsa87_ecdsa_p384_sha512',
  4: 'slh_dsa_sha2_256s',
  5: 'slh_dsa_sha2_192s',
};
const BY_TEXT: ReadonlyMap<string, number> = new Map(
  Object.entries(TEXT_IDS).map(([id, text]) => [text, Number(id)]),
);

/** The text id of a suite, `undefined` for one this build does not know. */
export function suiteTextId(alg: number): string | undefined {
  return TEXT_IDS[alg];
}

/** Public key length of every suite the registry knows. */
const PUBLIC_KEY_LEN: Readonly<Record<number, number>> = {
  1: 32,
  2: 1984,
  3: 2689,
  4: 64,
  5: 48,
};

/** Longest composite signature: ML-DSA-65 (3309) then Ed25519 (64). */
const COMPOSITE_SIG_LEN = 3373;
const MLDSA65_PK_LEN = 1952;
const MLDSA65_SIG_LEN = 3309;

/** Length of the hedge each hedged signature takes. */
export const HEDGE_LEN = 32;

/** What a key of a key set may sign. */
export type KeyPurpose = 'objects' | 'succession_only';
const PURPOSE_IDS: Readonly<Record<KeyPurpose, number>> = { objects: 0, succession_only: 1 };

/** One public key of a key set. */
export interface KeySetKey {
  readonly alg: number;
  readonly purpose: KeyPurpose;
  readonly publicKey: Uint8Array;
}

/** One entry of a signature set. */
export interface SetEntry {
  readonly alg: number;
  readonly keyId: Uint8Array;
  readonly signature: Uint8Array;
}

/** A signature-set entry as the JSON forms carry it (keys in this order). */
export interface JsonSetEntry {
  alg: string;
  key_id_hex: string;
  sig_hex: string;
}

/** Bytes a reader refuses: truncated, overlong, trailing, or a field of the wrong size. */
export class WarrenSigSuiteError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WarrenSigSuiteError';
  }
}

const KEY_ID_DOMAIN = utf8ToBytes('warren/key-id/v1');
const SIGSET_DOMAIN = utf8ToBytes('warren/sigset/v1');
const SUCCESSION_DOMAIN = utf8ToBytes('warren/succession/v1');
const COMPOSITE_PREFIX = utf8ToBytes('CompositeAlgorithmSignatures2025');
const COMPOSITE_LABEL = utf8ToBytes('COMPSIG-MLDSA65-Ed25519-SHA512');

/**
 * The key material of a suite from a 32-byte holder seed (plan rule R7):
 * HKDF-SHA256 with the salt naming the key class and the info naming class,
 * purpose and suite. 64 bytes for the composite (the ML-DSA-65 seed then the
 * Ed25519 seed), 72 for the anchor (SK.seed, SK.prf, PK.seed). Frozen by
 * `vectors/key_derivation_v1.json`.
 */
export function deriveKeyMaterial(
  seed32: Uint8Array,
  keyClass: string,
  alg: typeof ALG_MLDSA65_ED25519 | typeof ALG_SLH_DSA_SHA2_192S,
  purpose: KeyPurpose,
): Uint8Array {
  if (seed32.length !== HOLDER_SEED_LEN) throw new RangeError('a holder seed is 32 bytes');
  const text = TEXT_IDS[alg];
  const salt = utf8ToBytes(`warren/${keyClass}/v1`);
  const info = utf8ToBytes(
    purpose === 'succession_only'
      ? `warren/${keyClass}/anchor/${text}/v1`
      : `warren/${keyClass}/${text}/v1`,
  );
  // Extract and expand apart so the pseudorandom key, from which every key of
  // the class derives, is wiped rather than left to the collector.
  const prk = extract(sha256, seed32, salt);
  const material = expand(sha256, prk, info, alg === ALG_MLDSA65_ED25519 ? 64 : 72);
  prk.fill(0);
  return material;
}

/** A composite signing key: its 64-byte material, expanded once. */
export interface CompositeKey {
  readonly publicKey: Uint8Array;
  /** The ML-DSA-65 expanded secret key. Secret. */
  readonly mldsaSecret: Uint8Array;
  /** The Ed25519 seed. Secret. */
  readonly ed25519Seed: Uint8Array;
}

/** Expands the 64 bytes of composite key material (RFC 10073 section 4.2). */
export function compositeKeyFromMaterial(material: Uint8Array): CompositeKey {
  if (material.length !== 64) throw new RangeError('composite key material is 64 bytes');
  const { publicKey: mldsaPublic, secretKey: mldsaSecret } = ml_dsa65.keygen(
    material.subarray(0, 32),
  );
  const ed25519Seed = material.slice(32, 64);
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

/** RFC 10073 section 3.2 step 2 with an empty context: M' = Prefix || Label || 0 || SHA-512(M). */
function compositeMessage(message: Uint8Array): Uint8Array {
  return concatBytes(COMPOSITE_PREFIX, COMPOSITE_LABEL, Uint8Array.of(0), sha512(message));
}

/**
 * The message pure ML-DSA signs for M' under the label as its context (FIPS
 * 204 algorithm 2, step 10: 0 || len(ctx) || ctx || M'). Built here and handed
 * to the internal signer, whose typed interface takes it as it is.
 */
function mldsaMessage(mp: Uint8Array): Uint8Array {
  return concatBytes(Uint8Array.of(0, COMPOSITE_LABEL.length), COMPOSITE_LABEL, mp);
}

/**
 * Signs with the composite: ML-DSA-65 over M' with the label as its context,
 * hedged with the 32 bytes `hedge` (fresh CSPRNG bytes when absent), then
 * Ed25519 over M'. The signature is the ML-DSA one followed by the Ed25519 one.
 */
export function compositeSign(
  key: CompositeKey,
  message: Uint8Array,
  hedge?: Uint8Array,
): Uint8Array {
  const rnd = hedge ?? randomBytes(HEDGE_LEN);
  if (rnd.length !== HEDGE_LEN) throw new RangeError('a hedge is 32 bytes');
  const mp = compositeMessage(message);
  const ml = ml_dsa65.internal.sign(key.mldsaSecret, mldsaMessage(mp), rnd);
  return concatBytes(ml, ed25519.sign(mp, key.ed25519Seed));
}

/**
 * Whether `pk` is a public key the composite's decoder takes: its length, and
 * an Ed25519 half that re-encodes to its own bytes and is not of small order.
 */
function compositePublicKeyIsValid(pk: Uint8Array): boolean {
  if (pk.length !== PUBLIC_KEY_LEN[ALG_MLDSA65_ED25519]) return false;
  try {
    const point = ed25519.ExtendedPoint.fromHex(pk.subarray(MLDSA65_PK_LEN));
    return (
      bytesToHex(point.toRawBytes()) === bytesToHex(pk.subarray(MLDSA65_PK_LEN)) &&
      !point.isSmallOrder()
    );
  } catch {
    return false;
  }
}

/**
 * Verifies a composite signature. The Ed25519 half follows the strict rule
 * (canonical encodings, no small-order point).
 */
export function compositeVerify(pk: Uint8Array, message: Uint8Array, sig: Uint8Array): boolean {
  if (!compositePublicKeyIsValid(pk) || sig.length !== COMPOSITE_SIG_LEN) return false;
  const mp = compositeMessage(message);
  try {
    const mlPublic = pk.subarray(0, MLDSA65_PK_LEN);
    if (!ml_dsa65.internal.verify(mlPublic, mldsaMessage(mp), sig.subarray(0, MLDSA65_SIG_LEN))) {
      return false;
    }
    const tradSig = sig.subarray(MLDSA65_SIG_LEN);
    const r = ed25519.ExtendedPoint.fromHex(tradSig.subarray(0, 32));
    if (r.isSmallOrder()) return false;
    return ed25519.verify(tradSig, mp, pk.subarray(MLDSA65_PK_LEN), { zip215: false });
  } catch {
    return false;
  }
}

/**
 * The SLH-DSA-SHA2-192s public key of 72 bytes of anchor material (FIPS 205
 * `slh_keygen_internal`). A hash-based key generation: slow, so derive it when
 * a statement needs it.
 */
export function anchorPublicKeyFromMaterial(material: Uint8Array): Uint8Array {
  if (material.length !== 72) throw new RangeError('anchor key material is 72 bytes');
  const { publicKey, secretKey } = slh_dsa_sha2_192s.keygen(material);
  secretKey.fill(0);
  return publicKey;
}

/** The 8-byte key id: SHA-256("warren/key-id/v1" || u16 BE suite || public key), cut. */
export function keyId(alg: number, publicKey: Uint8Array): Uint8Array {
  return sha256(concatBytes(KEY_ID_DOMAIN, Uint8Array.of(alg >> 8, alg & 0xff), publicKey)).slice(
    0,
    8,
  );
}

/** The bytes a signature-set entry signs over `body`. */
export function boundMessage(body: Uint8Array): Uint8Array {
  return concatBytes(SIGSET_DOMAIN, body);
}

// postcard: unsigned integers as LEB128 varints, u8 as one raw byte, a byte
// vector as its varint length then its bytes.

/** The LEB128 varint of a non-negative safe integer. */
export function varint(value: number): Uint8Array {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError('varint out of range');
  const out: number[] = [];
  let rest = value;
  while (rest >= 0x80) {
    out.push((rest % 0x80) | 0x80);
    rest = Math.floor(rest / 0x80);
  }
  out.push(rest);
  return Uint8Array.from(out);
}

/** A postcard reader that refuses truncated, overlong and trailing input. */
class Reader {
  private pos = 0;
  constructor(private readonly data: Uint8Array) {}

  varint(maxBits: number): number {
    let value = 0;
    for (let index = 0; index < Math.ceil(maxBits / 7); index++) {
      const byte = this.data[this.pos];
      if (byte === undefined) throw new WarrenSigSuiteError('truncated varint');
      this.pos += 1;
      value += (byte & 0x7f) * 2 ** (7 * index);
      if (value >= 2 ** Math.min(maxBits, 53)) throw new WarrenSigSuiteError('varint overflow');
      if ((byte & 0x80) === 0) return value;
    }
    throw new WarrenSigSuiteError('varint too long');
  }

  take(count: number): Uint8Array {
    if (this.pos + count > this.data.length) throw new WarrenSigSuiteError('truncated');
    const out = this.data.slice(this.pos, this.pos + count);
    this.pos += count;
    return out;
  }

  bytes(): Uint8Array {
    return this.take(this.varint(64));
  }

  end(): void {
    if (this.pos !== this.data.length) throw new WarrenSigSuiteError('trailing bytes');
  }
}

function lengthPrefixed(bytes: Uint8Array): Uint8Array {
  return concatBytes(varint(bytes.length), bytes);
}

/** The binary signature set: a count, then per entry the suite, key id and signature. */
export function encodeSet(entries: readonly SetEntry[]): Uint8Array {
  return concatBytes(
    varint(entries.length),
    ...entries.flatMap((e) => [varint(e.alg), e.keyId, lengthPrefixed(e.signature)]),
  );
}

function readSet(r: Reader): SetEntry[] {
  const entries: SetEntry[] = [];
  const count = r.varint(64);
  for (let i = 0; i < count; i++) {
    const alg = r.varint(16);
    const id = r.take(8);
    entries.push({ alg, keyId: id, signature: r.bytes() });
  }
  return entries;
}

/** The succession statement body a signature set covers: the domain, then postcard. */
export function encodeStatement(
  subject: Uint8Array,
  generation: number,
  keys: readonly KeySetKey[],
): Uint8Array {
  return concatBytes(
    SUCCESSION_DOMAIN,
    lengthPrefixed(subject),
    varint(generation),
    varint(keys.length),
    ...keys.flatMap((k) => [
      varint(k.alg),
      Uint8Array.of(PURPOSE_IDS[k.purpose]),
      lengthPrefixed(k.publicKey),
    ]),
  );
}

/** A decoded succession statement. Keys of a suite this build does not know are kept out. */
export interface Statement {
  readonly subject: Uint8Array;
  readonly generation: number;
  readonly keys: readonly KeySetKey[];
}

/** Decodes a statement body. @throws WarrenSigSuiteError for bytes a reader refuses. */
export function decodeStatement(body: Uint8Array): Statement {
  if (!startsWith(body, SUCCESSION_DOMAIN)) {
    throw new WarrenSigSuiteError('not a succession statement');
  }
  const r = new Reader(body.subarray(SUCCESSION_DOMAIN.length));
  const subject = r.bytes();
  const generation = r.varint(64);
  const keys: KeySetKey[] = [];
  const count = r.varint(64);
  for (let i = 0; i < count; i++) {
    const alg = r.varint(16);
    const purposeId = r.take(1)[0];
    if (purposeId !== 0 && purposeId !== 1) throw new WarrenSigSuiteError('unknown key purpose');
    const publicKey = r.bytes();
    if (TEXT_IDS[alg] === undefined) continue;
    if (publicKey.length !== PUBLIC_KEY_LEN[alg]) {
      throw new WarrenSigSuiteError('a key its suite decoder refuses');
    }
    if (alg === ALG_MLDSA65_ED25519 && !compositePublicKeyIsValid(publicKey)) {
      throw new WarrenSigSuiteError('a key its suite decoder refuses');
    }
    keys.push({ alg, purpose: purposeId === 0 ? 'objects' : 'succession_only', publicKey });
  }
  r.end();
  return { subject, generation, keys };
}

/** The signed form of a statement: its length-prefixed body, then its signature set. */
export function encodeSigned(statement: Uint8Array, entries: readonly SetEntry[]): Uint8Array {
  return concatBytes(lengthPrefixed(statement), encodeSet(entries));
}

/** Decodes a signed statement. @throws WarrenSigSuiteError for bytes a reader refuses. */
export function decodeSigned(data: Uint8Array): {
  statement: Uint8Array;
  entries: SetEntry[];
} {
  const r = new Reader(data);
  const statement = r.bytes();
  const entries = readSet(r);
  r.end();
  return { statement, entries };
}

/** The JSON form of a signature set. */
export function entriesToJson(entries: readonly SetEntry[]): JsonSetEntry[] {
  return entries.map((e) => {
    const alg = TEXT_IDS[e.alg];
    if (alg === undefined) throw new WarrenSigSuiteError('a suite this build does not know');
    return { alg, key_id_hex: bytesToHex(e.keyId), sig_hex: bytesToHex(e.signature) };
  });
}

/**
 * Reads the JSON form of a signature set. An entry of a suite this build does
 * not know is left out, as the reader ignores it.
 *
 * @throws WarrenSigSuiteError for an entry with no suite, a key id that is not
 * 8 bytes, or a field that is not hex.
 */
export function entriesFromJson(items: unknown): SetEntry[] {
  if (!Array.isArray(items)) throw new WarrenSigSuiteError('a signature set is a list');
  const out: SetEntry[] = [];
  for (const item of items) {
    if (typeof item !== 'object' || item === null) throw new WarrenSigSuiteError('an entry');
    const { alg, key_id_hex, sig_hex } = item as Record<string, unknown>;
    if (typeof alg !== 'string' || alg === '')
      throw new WarrenSigSuiteError('an entry with no suite');
    if (typeof key_id_hex !== 'string' || typeof sig_hex !== 'string') {
      throw new WarrenSigSuiteError('an entry field is not text');
    }
    const id = hexField(key_id_hex);
    if (id.length !== 8) throw new WarrenSigSuiteError('a key id is 8 bytes');
    const signature = hexField(sig_hex);
    const known = BY_TEXT.get(alg);
    if (known !== undefined) out.push({ alg: known, keyId: id, signature });
  }
  return out;
}

function hexField(text: string): Uint8Array {
  try {
    return hexToBytes(text);
  } catch {
    throw new WarrenSigSuiteError('not hex');
  }
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i++) if (data[i] !== prefix[i]) return false;
  return true;
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= (a[i] ?? 0) ^ (b[i] ?? 0);
  return diff === 0;
}

/**
 * Whether `entries` cover the hybrid login row of an account or a node over
 * `body` (plan rule R3): one valid composite signature by the key set's key
 * that signs objects. That one signature meets the row's only clause (a
 * post-quantum and a classical family); no other suite is accepted there.
 */
export function coversLoginRow(
  keys: readonly KeySetKey[],
  body: Uint8Array,
  entries: readonly SetEntry[],
): boolean {
  const login = keys.find((k) => k.alg === ALG_MLDSA65_ED25519 && k.purpose === 'objects');
  if (login === undefined) return false;
  const id = keyId(ALG_MLDSA65_ED25519, login.publicKey);
  const message = boundMessage(body);
  return entries.some(
    (e) =>
      e.alg === ALG_MLDSA65_ED25519 &&
      equalBytes(e.keyId, id) &&
      compositeVerify(login.publicKey, message, e.signature),
  );
}

/**
 * Whether `entries` cover an account's succession row over `body` (policy
 * `hybrid_with_hash_anchor`, plan rule R13): the composite signature of
 * {@link coversLoginRow} and a valid SLH-DSA-SHA2-192s signature by the
 * account anchor, the set's key that signs successions only. Neither alone
 * moves the set.
 */
export function coversAccountSuccessionRow(
  keys: readonly KeySetKey[],
  body: Uint8Array,
  entries: readonly SetEntry[],
): boolean {
  if (!coversLoginRow(keys, body, entries)) return false;
  const anchor = keys.find(
    (k) => k.alg === SUITE_ACCOUNT_HASH_ANCHOR && k.purpose === 'succession_only',
  );
  if (anchor === undefined) return false;
  const id = keyId(SUITE_ACCOUNT_HASH_ANCHOR, anchor.publicKey);
  const message = boundMessage(body);
  return entries.some(
    (e) =>
      e.alg === SUITE_ACCOUNT_HASH_ANCHOR &&
      equalBytes(e.keyId, id) &&
      anchorVerify(anchor.publicKey, message, e.signature),
  );
}

/** An account anchor's signature (FIPS 205, empty context), false on any throw. */
function anchorVerify(publicKey: Uint8Array, message: Uint8Array, signature: Uint8Array): boolean {
  try {
    return slh_dsa_sha2_192s.verify(publicKey, message, signature);
  } catch {
    return false;
  }
}
