import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { PostcardError, PostcardReader, postcardBytes, postcardVarint } from '../postcard.js';
import { type PolicyRow, SIG_POLICY_FROZEN_LEGACY, sigSuiteById } from './sig-registry.js';
import { WarrenSigSetError, decodePublicKey } from './signature.js';
import {
  type SetRefusal,
  type SignatureSet,
  type TrustAnchorKey,
  encodeSignatureSet,
  evaluateSignatureSet,
  readSignatureSet,
  refusalText,
} from './sigset.js';

/**
 * Succession statements and the trust anchor that follows them (plan rule
 * R13), the engine's `signature/succession.rs`: a statement names its subject,
 * the next generation and the new key set, signed under the subject's current
 * keys and its succession policy, so a stolen or broken key cannot name its
 * own successor. Frozen by `vectors/succession_v1.json`.
 */

const SUCCESSION_DOMAIN = utf8ToBytes('warren/succession/v1');

/** Why a statement is refused: the engine's `SuccessionError` text. */
export type SuccessionRefusal =
  | 'legacy_policy'
  | 'malformed'
  | 'subject_mismatch'
  | 'stale_generation'
  | 'generation_gap'
  | 'empty_key_set'
  | `uncovered:${string}`;

/** A refused succession statement. */
export class WarrenSuccessionError extends Error {
  constructor(readonly refusal: SuccessionRefusal) {
    super(`succession refused: ${refusal}`);
    this.name = 'WarrenSuccessionError';
  }
}

/** A decoded statement. Keys of a suite this build does not know are left out. */
export interface SuccessionStatement {
  readonly subject: Uint8Array;
  readonly generation: number;
  readonly keys: readonly TrustAnchorKey[];
}

/** A statement and the signature set over its bytes. */
export interface SignedSuccession {
  readonly statement: Uint8Array;
  readonly signatures: SignatureSet;
}

const PURPOSES = ['objects', 'succession_only'] as const;

/** The statement body: the domain, then postcard `{subject, generation, keys}`. */
export function encodeSuccessionStatement(statement: SuccessionStatement): Uint8Array {
  return concatBytes(
    SUCCESSION_DOMAIN,
    postcardBytes(statement.subject),
    postcardVarint(statement.generation),
    postcardVarint(statement.keys.length),
    ...statement.keys.flatMap((k) => [
      postcardVarint(k.key.alg),
      Uint8Array.of(PURPOSES.indexOf(k.purpose)),
      postcardBytes(k.key.bytes),
    ]),
  );
}

function startsWith(data: Uint8Array, prefix: Uint8Array): boolean {
  return data.length >= prefix.length && prefix.every((byte, i) => data[i] === byte);
}

/**
 * Decodes a statement body.
 * @throws {WarrenSuccessionError} `malformed` for bytes postcard refuses, an
 * unknown purpose, or a key of a known suite its decoder refuses.
 */
export function decodeSuccessionStatement(body: Uint8Array): SuccessionStatement {
  if (!startsWith(body, SUCCESSION_DOMAIN)) throw new WarrenSuccessionError('malformed');
  try {
    const reader = new PostcardReader(body.subarray(SUCCESSION_DOMAIN.length));
    const subject = reader.bytes();
    const generation = reader.varint(64);
    const keys: TrustAnchorKey[] = [];
    const count = reader.varint(64);
    for (let i = 0; i < count; i++) {
      const alg = reader.varint(16);
      const purpose = PURPOSES[reader.byte()];
      const publicKey = reader.bytes();
      if (purpose === undefined) throw new WarrenSuccessionError('malformed');
      if (sigSuiteById(alg) !== undefined) {
        keys.push({ key: decodePublicKey(alg, publicKey), purpose });
      }
    }
    reader.end();
    return { subject, generation, keys };
  } catch (e) {
    if (e instanceof PostcardError || e instanceof WarrenSigSetError) {
      throw new WarrenSuccessionError('malformed');
    }
    throw e;
  }
}

/** The signed form: postcard `{statement: bytes, signatures: set}`. */
export function encodeSignedSuccession(signed: SignedSuccession): Uint8Array {
  return concatBytes(postcardBytes(signed.statement), encodeSignatureSet(signed.signatures));
}

/** Decodes the signed form. @throws {WarrenSuccessionError} `malformed`. */
export function decodeSignedSuccession(bytes: Uint8Array): SignedSuccession {
  try {
    const reader = new PostcardReader(bytes);
    const statement = reader.bytes();
    const signatures = readSignatureSet(reader);
    reader.end();
    return { statement, signatures };
  } catch (e) {
    if (e instanceof PostcardError) throw new WarrenSuccessionError('malformed');
    throw e;
  }
}

/**
 * What a verifier holds for one key holder: its subject, the generation it
 * reached and that generation's key set. Once a statement is applied, an
 * object signed by an earlier generation is refused, whatever it carries.
 */
export class TrustAnchor {
  private currentGeneration: number;
  private currentKeys: readonly TrustAnchorKey[];

  constructor(
    readonly subject: Uint8Array,
    generation: number,
    keys: readonly TrustAnchorKey[],
  ) {
    this.currentGeneration = generation;
    this.currentKeys = [...keys];
  }

  get generation(): number {
    return this.currentGeneration;
  }

  get keys(): readonly TrustAnchorKey[] {
    return this.currentKeys;
  }

  /** A copy that moves on its own. */
  clone(): TrustAnchor {
    return new TrustAnchor(this.subject, this.currentGeneration, this.currentKeys);
  }

  /** Evaluates an object's set over `body` under the keys that sign objects. */
  verifyObject(row: PolicyRow, body: Uint8Array, signatures: SignatureSet): SetRefusal | null {
    return evaluateSignatureSet(this.currentKeys, row, body, signatures, 'objects');
  }

  /**
   * Applies one signed statement under `row`: the next generation of this
   * subject, a non-empty key set, signed by the current keys as the row
   * requires. The anchor moves only when every check passes.
   * @throws {WarrenSuccessionError}
   */
  apply(row: PolicyRow, signed: Uint8Array): void {
    if (row.policy.id === SIG_POLICY_FROZEN_LEGACY.id) {
      throw new WarrenSuccessionError('legacy_policy');
    }
    const decoded = decodeSignedSuccession(signed);
    const statement = decodeSuccessionStatement(decoded.statement);
    if (!sameBytes(statement.subject, this.subject)) {
      throw new WarrenSuccessionError('subject_mismatch');
    }
    if (statement.generation <= this.currentGeneration) {
      throw new WarrenSuccessionError('stale_generation');
    }
    if (statement.generation !== this.currentGeneration + 1) {
      throw new WarrenSuccessionError('generation_gap');
    }
    if (statement.keys.length === 0) throw new WarrenSuccessionError('empty_key_set');
    const refusal = evaluateSignatureSet(
      this.currentKeys,
      row,
      decoded.statement,
      decoded.signatures,
      'succession',
    );
    if (refusal !== null) throw new WarrenSuccessionError(refusalText(refusal));
    this.currentGeneration = statement.generation;
    this.currentKeys = statement.keys;
  }

  /**
   * Applies `chain` in order. The first refusal stops the replay; the anchor
   * keeps what it reached before it.
   * @throws {WarrenSuccessionError}
   */
  replay(row: PolicyRow, chain: Iterable<Uint8Array>): void {
    if (row.policy.id === SIG_POLICY_FROZEN_LEGACY.id) {
      throw new WarrenSuccessionError('legacy_policy');
    }
    for (const signed of chain) this.apply(row, signed);
  }
}

function sameBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
