import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import type { DeviceId } from '../api/dto.js';
import {
  type JsonSetEntry,
  type SetEntry,
  coversLoginRow,
  entriesFromJson,
} from '../crypto/sigsuite.js';
import { deviceIdBytes } from '../device/index.js';
import type { KeySet } from './account-keys.js';
import { ACCOUNT_ID_LEN } from './ss58.js';

const DOMAIN_V2 = utf8ToBytes('warren/device-revocation/v2');

/**
 * The `/v2` device revocation statement: the `revocation_v2` member of a
 * `403 device_revoked` refusal, signed by the account's login key.
 */
export interface DeviceRevocationV2 {
  revoked_at_unix_secs: number;
  signatures: JsonSetEntry[];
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
 * `deviceId`. A revoked device runs it against the key set its own seed
 * derives before it erases anything: anything but `valid` means disconnect
 * and keep the identity.
 */
export function verifyRevocationV2(
  keys: KeySet,
  deviceId: DeviceId,
  statement: unknown,
): RevocationV2Verdict {
  if (typeof statement !== 'object' || statement === null) return 'malformed';
  const { revoked_at_unix_secs: at, signatures } = statement as Record<string, unknown>;
  if (typeof at !== 'number' || !Number.isSafeInteger(at) || at < 0) return 'malformed';
  let entries: SetEntry[];
  try {
    entries = entriesFromJson(signatures);
  } catch {
    return 'malformed';
  }
  const message = revocationMessageV2(keys.accountId, deviceId, at);
  return coversLoginRow(keys.keys, message, entries) ? 'valid' : 'bad_signature';
}
