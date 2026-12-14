import { equalBytes } from '@noble/curves/abstract/utils';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import {
  KEM_SUITE_FROZEN_CLASSICAL,
  KEM_SUITE_FROZEN_HYBRID,
  type KemSuite,
  kemSuiteById,
} from '../crypto/kem-suite.js';
import { SIG_SUITE_FROZEN_FORMATS } from '../crypto/sig-registry.js';
import { decodePublicKey, verifySignature } from '../crypto/signature.js';
import { PostcardReader, postcardBytes, postcardVarint } from '../postcard.js';
import type { NodeDescriptorV3, TypedKey } from './directory-chain-v3.js';
import type { VerifiedExit } from './multihop.js';

/**
 * The seal keys an exit draws at random and certifies with its node key,
 * warrenguard-multihop `seal_rotation` (warrenguard docs/92), and the rule
 * every client applies to them, warren-contract `seal_rotation`. The node key
 * signs each set for a window; a client that verifies the statement against
 * the identity key its verified directory names seals to the statement's keys
 * in place of the directory's, which derive from the node seed. The API that
 * relays a statement holds no node key, so it cannot choose the keys. Frozen
 * by `vectors/seal_rotation_v1.json`.
 */

/** Context of a node certifying its rotating seal keys. */
export const SEAL_ROTATION_CONTEXT = utf8ToBytes('warren/multihop/v1/node-signs-seal-rotation');
/** How often an exit draws a new seal key set, in seconds. */
export const SEAL_ROTATION_PERIOD_SECS = 86_400;
/** The widest window a statement may cover: two periods. */
export const SEAL_ROTATION_MAX_WINDOW_SECS = 2 * SEAL_ROTATION_PERIOD_SECS;
/** Clock disagreement forgiven at each end of the window. */
export const SEAL_ROTATION_CLOCK_SKEW_SECS = 300;

const NODE_ID_LEN = 16;
const SIGNATURE_LEN = 64;
/** A hybrid seal key is the post-quantum encapsulation key followed by the classical key. */
const HYBRID_ENCAPSULATION_KEY_LEN =
  KEM_SUITE_FROZEN_HYBRID.publicKeyLen - KEM_SUITE_FROZEN_CLASSICAL.publicKeyLen;

/** What a node certifies: its seal keys for a window. */
export interface SealRotationStatement {
  /** The 16-byte node id the directory names. */
  readonly nodeId: Uint8Array;
  /** The seal keys, encoded as {@link NodeDescriptorV3.sealKeys}. */
  readonly sealKeys: readonly TypedKey[];
  /** Start of the window, unix seconds. */
  readonly notBefore: number;
  /** End of the window, unix seconds. */
  readonly notAfter: number;
}

/** A statement with the node key's signature, as it travels. */
export interface SignedSealRotation {
  readonly statement: SealRotationStatement;
  /** The node key's 64-byte signature over {@link sealRotationSigningPayload}. */
  readonly signature: Uint8Array;
}

/** Why a seal rotation statement is refused, the engine's `SealRotationError` codes. */
export type WarrenSealRotationErrorCode =
  | 'malformed'
  | 'node_mismatch'
  | 'no_identity'
  | 'bad_signature'
  | 'bad_window'
  | 'not_yet_valid'
  | 'expired'
  | 'inconsistent_seal_keys';

/** A refused seal rotation statement. No key or statement byte in the message. */
export class WarrenSealRotationError extends Error {
  readonly code: WarrenSealRotationErrorCode;

  constructor(code: WarrenSealRotationErrorCode, message: string) {
    super(message);
    this.name = 'WarrenSealRotationError';
    this.code = code;
  }
}

function statementBytes(statement: SealRotationStatement): Uint8Array {
  return concatBytes(
    statement.nodeId,
    postcardVarint(statement.sealKeys.length),
    ...statement.sealKeys.flatMap((k) => [postcardVarint(k.id), postcardBytes(k.publicKey)]),
    postcardVarint(statement.notBefore),
    postcardVarint(statement.notAfter),
  );
}

/** The bytes the node key signs: the context, then the postcard statement. */
export function sealRotationSigningPayload(statement: SealRotationStatement): Uint8Array {
  return concatBytes(SEAL_ROTATION_CONTEXT, statementBytes(statement));
}

/** The transport encoding: the postcard statement, then the signature as a byte vector. */
export function encodeSealRotation(signed: SignedSealRotation): Uint8Array {
  return concatBytes(statementBytes(signed.statement), postcardBytes(signed.signature));
}

/**
 * Reads the transport encoding.
 * @throws {WarrenSealRotationError} `malformed` for bytes that are not a
 * signed statement, trailing bytes included.
 */
export function decodeSealRotation(bytes: Uint8Array): SignedSealRotation {
  try {
    const reader = new PostcardReader(bytes);
    const nodeId = reader.take(NODE_ID_LEN);
    const count = reader.varint(64);
    const sealKeys: TypedKey[] = [];
    for (let i = 0; i < count; i++) {
      const id = reader.varint(16);
      sealKeys.push({ id, publicKey: reader.bytes() });
    }
    const notBefore = reader.varint(64);
    const notAfter = reader.varint(64);
    const signature = reader.bytes();
    reader.end();
    if (signature.length !== SIGNATURE_LEN) throw new Error('signature length');
    return { statement: { nodeId, sealKeys, notBefore, notAfter }, signature };
  } catch {
    throw new WarrenSealRotationError('malformed', 'malformed seal rotation statement');
  }
}

function legacyIdentity(node: NodeDescriptorV3): Uint8Array | undefined {
  const key = node.identityKeys.find((k) => k.id === SIG_SUITE_FROZEN_FORMATS.id);
  return key?.publicKey.length === SIG_SUITE_FROZEN_FORMATS.publicKeyLen
    ? key.publicKey
    : undefined;
}

/** The engine's `seal_offer`: a key of a known suite at another length offers nothing at all. */
function offersASuite(sealKeys: readonly TypedKey[]): boolean {
  let offered = false;
  for (const key of sealKeys) {
    const suite = kemSuiteById(key.id);
    if (suite === undefined) continue;
    if (key.publicKey.length !== suite.publicKeyLen) return false;
    offered = true;
  }
  return offered;
}

/**
 * `node` with the seal keys `signed` certifies, when the node's identity key
 * signed it and `nowUnixSecs` falls in its window: the engine's
 * `SignedSealRotation::apply_to`, its checks in its order.
 * @throws {WarrenSealRotationError} naming the first check that fails.
 */
export function applySealRotation(
  signed: SignedSealRotation,
  node: NodeDescriptorV3,
  nowUnixSecs: number,
): NodeDescriptorV3 {
  const { statement } = signed;
  if (!equalBytes(statement.nodeId, node.nodeId)) {
    throw new WarrenSealRotationError(
      'node_mismatch',
      'seal rotation statement names another node',
    );
  }
  const identity = legacyIdentity(node);
  if (identity === undefined) {
    throw new WarrenSealRotationError('no_identity', 'node carries no identity key');
  }
  const key = decodePublicKey(SIG_SUITE_FROZEN_FORMATS.id, identity);
  if (!verifySignature(key, sealRotationSigningPayload(statement), signed.signature)) {
    throw new WarrenSealRotationError(
      'bad_signature',
      'seal rotation statement signature does not verify',
    );
  }
  if (
    statement.notAfter <= statement.notBefore ||
    statement.notAfter - statement.notBefore > SEAL_ROTATION_MAX_WINDOW_SECS
  ) {
    throw new WarrenSealRotationError('bad_window', 'seal rotation window is empty or too wide');
  }
  if (nowUnixSecs + SEAL_ROTATION_CLOCK_SKEW_SECS < statement.notBefore) {
    throw new WarrenSealRotationError('not_yet_valid', 'seal rotation statement is not valid yet');
  }
  if (nowUnixSecs >= statement.notAfter + SEAL_ROTATION_CLOCK_SKEW_SECS) {
    throw new WarrenSealRotationError('expired', 'seal rotation statement has expired');
  }
  if (!offersASuite(statement.sealKeys)) {
    throw new WarrenSealRotationError(
      'inconsistent_seal_keys',
      'seal rotation keys are inconsistent',
    );
  }
  return { ...node, sealKeys: statement.sealKeys };
}

function rotatedKeys(
  exit: VerifiedExit,
  exitId: Uint8Array,
  signed: SignedSealRotation,
  nowUnixSecs: number,
): { classical: Uint8Array; encapsulationKey: Uint8Array | undefined } | null {
  let rotated: NodeDescriptorV3;
  try {
    rotated = applySealRotation(
      signed,
      {
        nodeId: exitId,
        identityKeys: [
          { id: SIG_SUITE_FROZEN_FORMATS.id, publicKey: hexToBytes(exit.exitEd25519PubkeyHex) },
        ],
        sealKeys: [],
        dnsDisabled: exit.dnsDisabled,
        asn: 0,
        country: exit.country,
      },
      nowUnixSecs,
    );
  } catch {
    return null;
  }
  const keyOf = (suite: KemSuite) => rotated.sealKeys.find((k) => k.id === suite.id)?.publicKey;
  const classical = keyOf(KEM_SUITE_FROZEN_CLASSICAL);
  if (classical === undefined) return null;
  const hybrid = keyOf(KEM_SUITE_FROZEN_HYBRID);
  if (hybrid === undefined) {
    // A classical statement must not strip the post-quantum seal an exit offers.
    return exit.exitMlkem768PubkeyHex === undefined
      ? { classical, encapsulationKey: undefined }
      : null;
  }
  if (!equalBytes(hybrid.subarray(HYBRID_ENCAPSULATION_KEY_LEN), classical)) return null;
  return { classical, encapsulationKey: hybrid.subarray(0, HYBRID_ENCAPSULATION_KEY_LEN) };
}

function exitIdOf(exit: VerifiedExit): Uint8Array | null {
  try {
    return hexToBytes(exit.exitIdHex);
  } catch {
    return null;
  }
}

/**
 * `exits` sealed to the rotating keys each statement certifies for its exit,
 * warren-contract `apply_seal_rotations`: `statements` are the bytes of a
 * verified `/v3` relay list's {@link VerifiedRelayList.sealRotations}, each
 * verified against the exit's identity key as its verified directory names
 * it, so apply them before anything replaces that key. An exit keeps the
 * keys its directory names when no statement names it, when its statement
 * does not verify, is outside its window, carries no classical key, carries
 * a hybrid key whose classical half is another key, or would take the
 * post-quantum seal away from an exit that offers it. Unreadable bytes are
 * skipped. Returns the exits and how many moved.
 */
export function applySealRotations(
  exits: readonly VerifiedExit[],
  statements: readonly Uint8Array[],
  nowUnixSecs: number,
): { exits: VerifiedExit[]; moved: number } {
  const decoded = statements.flatMap((bytes) => {
    try {
      return [decodeSealRotation(bytes)];
    } catch {
      return [];
    }
  });
  let moved = 0;
  const out = exits.map((exit) => {
    const exitId = exitIdOf(exit);
    if (exitId === null) return exit;
    let keys: ReturnType<typeof rotatedKeys> = null;
    for (const signed of decoded) {
      if (!equalBytes(signed.statement.nodeId, exitId)) continue;
      keys = rotatedKeys(exit, exitId, signed, nowUnixSecs);
      if (keys !== null) break;
    }
    if (keys === null) return exit;
    moved += 1;
    const { exitMlkem768PubkeyHex: _, ...rest } = exit;
    return {
      ...rest,
      exitX25519PubkeyHex: bytesToHex(keys.classical),
      ...(keys.encapsulationKey !== undefined
        ? { exitMlkem768PubkeyHex: bytesToHex(keys.encapsulationKey) }
        : {}),
    };
  });
  return { exits: out, moved };
}
