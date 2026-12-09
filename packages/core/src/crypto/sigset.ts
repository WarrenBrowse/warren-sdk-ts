import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { PostcardError, PostcardReader, postcardBytes, postcardVarint } from '../postcard.js';
import type { AnchorKeyPurpose } from '../product.js';
import {
  type Family,
  type PolicyRow,
  requirementMetBy,
  requirementText,
  sigSuiteById,
  sigSuiteByTextId,
} from './sig-registry.js';
import {
  type SignaturePublicKey,
  WarrenSigSetError,
  keyIdOf,
  verifySignature,
} from './signature.js';

/**
 * Signature sets (plan rule R3), the engine's `signature/set.rs`: a list of
 * `{alg, key_id, sig}` entries, each over `"warren/sigset/v1" || body`. What a
 * valid set needs is the verifier's anchor and policy row, never a field of
 * the set: an entry of a suite the build does not know is kept and ignored,
 * so a later suite reaches every object as one more entry. Frozen by
 * `vectors/sigset_v1.json`.
 */

const SIGSET_DOMAIN = utf8ToBytes('warren/sigset/v1');

/** The suite of an entry: a registry id this build knows, or one it ignores. */
export type EntryAlg =
  | { readonly kind: 'known'; readonly id: number }
  | { readonly kind: 'unknown_id'; readonly id: number }
  | { readonly kind: 'unknown_text'; readonly text: string };

/** One entry of a signature set. */
export interface SignatureEntry {
  readonly alg: EntryAlg;
  readonly keyId: Uint8Array;
  readonly signature: Uint8Array;
}

/** A signature set. */
export interface SignatureSet {
  readonly entries: readonly SignatureEntry[];
}

/** An entry in the JSON form documents carry it in. */
export interface JsonSignatureEntry {
  alg: string;
  key_id_hex: string;
  sig_hex: string;
}

/** One key of a trust anchor, with what it may sign. */
export interface TrustAnchorKey {
  readonly key: SignaturePublicKey;
  readonly purpose: AnchorKeyPurpose;
}

/** What a set is verified as: an object (objects keys only), or a succession (every key). */
export type Verification = 'objects' | 'succession';

/** Why a set leaves a policy uncovered: the requirement, and the first reason found. */
export interface SetRefusal {
  /** `family:<id>` or `class:<id>`. */
  readonly requirement: string;
  /** `no_signature`, `bad_signature:<suite>`, `suite_not_accepted:<suite>` or `family_retired:<family>`. */
  readonly reason: string;
}

/** The refusal as the engine prints it: `uncovered:<requirement>:<reason>`. */
export function refusalText(refusal: SetRefusal): `uncovered:${string}:${string}` {
  return `uncovered:${refusal.requirement}:${refusal.reason}`;
}

/** The bytes every entry of a set signs for `body`. */
export function signatureSetMessage(body: Uint8Array): Uint8Array {
  return concatBytes(SIGSET_DOMAIN, body);
}

function entryAlg(id: number): EntryAlg {
  return sigSuiteById(id) === undefined ? { kind: 'unknown_id', id } : { kind: 'known', id };
}

/** Reads a binary set from `reader`, leaving what follows it. */
export function readSignatureSet(reader: PostcardReader): SignatureSet {
  const entries: SignatureEntry[] = [];
  const count = reader.varint(64);
  for (let i = 0; i < count; i++) {
    const alg = entryAlg(reader.varint(16));
    const keyId = reader.take(8);
    entries.push({ alg, keyId, signature: reader.bytes() });
  }
  return { entries };
}

/**
 * Decodes the binary form: a varint count, then per entry the suite as a
 * varint `u16`, the 8-byte key id and the signature's varint length and bytes.
 * @throws {WarrenSigSetError} for bytes postcard refuses, trailing ones included.
 */
export function decodeSignatureSet(bytes: Uint8Array): SignatureSet {
  try {
    const reader = new PostcardReader(bytes);
    const set = readSignatureSet(reader);
    reader.end();
    return set;
  } catch (e) {
    if (e instanceof PostcardError) throw new WarrenSigSetError('malformed signature set');
    throw e;
  }
}

/** The binary form. @throws {WarrenSigSetError} for an entry known only by its text id. */
export function encodeSignatureSet(set: SignatureSet): Uint8Array {
  return concatBytes(
    postcardVarint(set.entries.length),
    ...set.entries.flatMap((entry) => {
      if (entry.alg.kind === 'unknown_text') {
        throw new WarrenSigSetError('an entry of an unknown text id has no binary form');
      }
      return [postcardVarint(entry.alg.id), entry.keyId, postcardBytes(entry.signature)];
    }),
  );
}

function hexField(value: unknown): Uint8Array {
  if (typeof value !== 'string') throw new WarrenSigSetError('malformed signature set');
  try {
    return hexToBytes(value);
  } catch {
    throw new WarrenSigSetError('malformed signature set');
  }
}

/**
 * Reads the JSON form. An entry whose suite is absent, null, empty or not a
 * string is malformed and refuses the set (a reader takes no suite by
 * default, plan rule R18); an unknown text id is kept and ignored.
 * @throws {WarrenSigSetError}
 */
export function signatureSetFromJson(items: unknown): SignatureSet {
  if (!Array.isArray(items)) throw new WarrenSigSetError('a signature set is a list');
  const entries: SignatureEntry[] = items.map((item: unknown) => {
    if (typeof item !== 'object' || item === null || Array.isArray(item)) {
      throw new WarrenSigSetError('malformed signature set');
    }
    const { alg, key_id_hex, sig_hex } = item as Record<string, unknown>;
    if (typeof alg !== 'string' || alg === '') {
      throw new WarrenSigSetError('malformed signature set');
    }
    const keyId = hexField(key_id_hex);
    if (keyId.length !== 8) throw new WarrenSigSetError('malformed signature set');
    const signature = hexField(sig_hex);
    const known = sigSuiteByTextId(alg);
    return {
      alg:
        known === undefined ? { kind: 'unknown_text', text: alg } : { kind: 'known', id: known.id },
      keyId,
      signature,
    };
  });
  return { entries };
}

/** The JSON form. */
export function signatureSetToJson(set: SignatureSet): JsonSignatureEntry[] {
  return set.entries.map((entry) => ({
    alg:
      entry.alg.kind === 'unknown_text'
        ? entry.alg.text
        : entry.alg.kind === 'unknown_id'
          ? `unregistered_${entry.alg.id}`
          : (sigSuiteById(entry.alg.id)?.textId ?? ''),
    key_id_hex: bytesToHex(entry.keyId),
    sig_hex: bytesToHex(entry.signature),
  }));
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}

/**
 * Evaluates `set` over `body` against `anchorKeys` and `row`, the engine's
 * `evaluate`: an entry of an unknown suite, or by no anchor key of its suite
 * that the verification admits, is ignored; an entry of a suite the row does
 * not accept, or whose signature fails, counts for nothing; a valid entry
 * counts for its families in service. Each clause needs one counted entry
 * meeting all its requirements.
 *
 * @returns `null` when the policy is met, else the refusal naming the first
 * requirement left uncovered and its reason.
 */
export function evaluateSignatureSet(
  anchorKeys: readonly TrustAnchorKey[],
  row: PolicyRow,
  body: Uint8Array,
  set: SignatureSet,
  verification: Verification,
): SetRefusal | null {
  const message = signatureSetMessage(body);
  const ids = anchorKeys.map((k) => keyIdOf(k.key));
  const counted: Family[][] = [];
  const retired: Family[] = [];
  const notAccepted: number[] = [];
  const bad: number[] = [];
  for (const entry of set.entries) {
    if (entry.alg.kind !== 'known') continue;
    const alg = entry.alg.id;
    const index = anchorKeys.findIndex(
      (candidate, i) =>
        candidate.key.alg === alg &&
        (verification === 'succession' || candidate.purpose === 'objects') &&
        sameBytes(ids[i] ?? new Uint8Array(), entry.keyId),
    );
    const anchorKey = anchorKeys[index];
    if (anchorKey === undefined) continue;
    if (!row.accepts(alg)) {
      notAccepted.push(alg);
      continue;
    }
    if (!verifySignature(anchorKey.key, message, entry.signature)) {
      bad.push(alg);
      continue;
    }
    counted.push(row.familiesInService(alg));
    retired.push(...(sigSuiteById(alg)?.families ?? []).filter((f) => row.retires(f)));
  }
  for (const clause of row.policy.clauses) {
    const met = (families: readonly Family[]) =>
      clause.filter((r) => requirementMetBy(r, families)).length;
    if (counted.some((families) => met(families) === clause.length)) continue;
    let best: readonly Family[] = [];
    let bestCount: number | undefined;
    for (const families of counted) {
      const count = met(families);
      if (bestCount === undefined || count > bestCount) {
        best = families;
        bestCount = count;
      }
    }
    const missing = clause.find((r) => !requirementMetBy(r, best));
    if (missing === undefined) continue;
    const text = (alg: number) => sigSuiteById(alg)?.textId ?? '';
    const family = retired.find((f) => requirementMetBy(missing, [f]));
    const refusedSuite = notAccepted.find((a) =>
      requirementMetBy(missing, row.familiesInService(a)),
    );
    const badSuite = bad.find((a) => requirementMetBy(missing, row.familiesInService(a)));
    const reason =
      family !== undefined
        ? `family_retired:${family}`
        : refusedSuite !== undefined
          ? `suite_not_accepted:${text(refusedSuite)}`
          : badSuite !== undefined
            ? `bad_signature:${text(badSuite)}`
            : 'no_signature';
    return { requirement: requirementText(missing), reason };
  }
  return null;
}
