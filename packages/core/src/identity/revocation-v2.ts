import { concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import type { DeviceId } from '../api/dto.js';
import { SIG_SUITE_ACCOUNT_HASH_ANCHOR, SIG_SUITE_WALLET } from '../crypto/sig-registry.js';
import {
  type JsonSignatureEntry,
  type SignatureSet,
  type TrustAnchorKey,
  evaluateSignatureSet,
  signatureSetFromJson,
} from '../crypto/sigset.js';
import {
  type SignedSuccession,
  type SuccessionStatement,
  decodeSignedSuccession,
  decodeSuccessionStatement,
} from '../crypto/succession.js';
import { deviceIdBytes } from '../device/index.js';
import { ACCOUNT_LOGIN_ROW, ACCOUNT_SUCCESSION_ROW, type KeySet } from './account-keys.js';
import { ACCOUNT_ID_LEN } from './ss58.js';

const DOMAIN_V2 = utf8ToBytes('warren/device-revocation/v2');

/**
 * The `/v2` device revocation statement: the `revocation_v2` member of a
 * `403 device_revoked` refusal, signed by the account's login key.
 */
export interface DeviceRevocationV2 {
  revoked_at_unix_secs: number;
  signatures: JsonSignatureEntry[];
  /**
   * The account's signed succession statements (hex) of generations 2 up to
   * the one that signed, in order; absent at generation 1. Frozen by
   * `vectors/device_revocation_v2_history.json`.
   */
  key_history?: string[];
}

/** What a revoked device may conclude from a `/v2` statement. */
export type RevocationV2Verdict = 'valid' | 'malformed' | 'bad_signature';

/**
 * The message the account's login key signs: `warren/device-revocation/v2`,
 * the 32-byte account id, the 16-byte device id and `revoked_at` as u64
 * big-endian. Frozen by `vectors/device_revocation_v2.json`.
 */
export function revocationMessageV2(
  accountId: Uint8Array,
  deviceId: DeviceId,
  revokedAtUnixSecs: number,
): Uint8Array {
  if (accountId.length !== ACCOUNT_ID_LEN) throw new RangeError('an account id is 32 bytes');
  const at = new Uint8Array(8);
  new DataView(at.buffer).setBigUint64(0, BigInt(revokedAtUnixSecs));
  return concatBytes(DOMAIN_V2, accountId, deviceIdBytes(deviceId), at);
}

/**
 * Whether the account whose key set is `keys` signed the `/v2` revocation of
 * `deviceId`, against the generation that signed it: `keys` walked through
 * the statement's `key_history` ({@link keySetThatSigned}). A revoked device
 * runs it against the key set its own seed derives before it erases
 * anything: anything but `valid` means disconnect and keep the identity.
 */
export function verifyRevocationV2(
  keys: KeySet,
  deviceId: DeviceId,
  statement: unknown,
): RevocationV2Verdict {
  if (typeof statement !== 'object' || statement === null) return 'malformed';
  const {
    revoked_at_unix_secs: at,
    signatures,
    key_history: history = [],
  } = statement as Record<string, unknown>;
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) return 'malformed';
  if (!Array.isArray(history) || !history.every((entry) => typeof entry === 'string')) {
    return 'malformed';
  }
  let set: SignatureSet;
  try {
    set = signatureSetFromJson(signatures);
  } catch {
    return 'malformed';
  }
  const signer = keySetThatSigned(keys, history as string[]);
  if (typeof signer === 'string') return signer;
  const message = revocationMessageV2(signer.accountId, deviceId, at);
  return evaluateSignatureSet(signer.keys, ACCOUNT_LOGIN_ROW, message, set, 'objects') === null
    ? 'valid'
    : 'bad_signature';
}

/**
 * The account key set `history` leads to from `keys`: each signed
 * succession statement (hex) of a generation above the one reached so far
 * must name the account, follow that generation, be covered by the
 * account's succession row (the composite and the anchor together) and name
 * a set of the account's shape; the generations already held are skipped.
 * `malformed` for an entry that does not decode, `bad_signature` for one the
 * chain refuses.
 */
export function keySetThatSigned(
  keys: KeySet,
  history: readonly string[],
): KeySet | 'malformed' | 'bad_signature' {
  let reached = keys;
  for (const text of history) {
    let signed: SignedSuccession;
    let decoded: SuccessionStatement;
    try {
      if (!/^(?:[0-9a-f]{2})*$/.test(text)) return 'malformed';
      signed = decodeSignedSuccession(hexToBytes(text));
      decoded = decodeSuccessionStatement(signed.statement);
    } catch {
      return 'malformed';
    }
    if (decoded.generation <= reached.generation) continue;
    if (
      decoded.generation !== reached.generation + 1 ||
      !equalBytes(decoded.subject, reached.accountId) ||
      !isAccountKeySet(decoded.keys) ||
      evaluateSignatureSet(
        reached.keys,
        ACCOUNT_SUCCESSION_ROW,
        signed.statement,
        signed.signatures,
        'succession',
      ) !== null
    ) {
      return 'bad_signature';
    }
    reached = { ...reached, generation: decoded.generation, keys: decoded.keys };
  }
  return reached;
}

/** One composite key that signs objects and one anchor that signs successions only. */
function isAccountKeySet(keys: readonly TrustAnchorKey[]): boolean {
  return (
    keys.length === 2 &&
    keys.filter((k) => k.purpose === 'objects' && k.key.alg === SIG_SUITE_WALLET.id).length === 1 &&
    keys.filter(
      (k) => k.purpose === 'succession_only' && k.key.alg === SIG_SUITE_ACCOUNT_HASH_ANCHOR.id,
    ).length === 1
  );
}

function equalBytes(a: Uint8Array, b: Uint8Array): boolean {
  return a.length === b.length && a.every((byte, i) => byte === b[i]);
}
