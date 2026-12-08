import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';

/**
 * The synthetic bytes `scripts/gen_identity_v2.py` of warren-vectors draws
 * hedges, nonces, device ids and server secrets from: SHA-256 of
 * `warren/identity_v2/<label>/<counter>`, concatenated and cut. Replaying them
 * reproduces the vectors' signatures byte for byte.
 */
export function synth(label: string, size = 32): Uint8Array {
  const blocks: Uint8Array[] = [];
  for (let counter = 0; blocks.length * 32 < size; counter++) {
    blocks.push(sha256(utf8ToBytes(`warren/identity_v2/${label}/${counter}`)));
  }
  return concatBytes(...blocks).slice(0, size);
}
