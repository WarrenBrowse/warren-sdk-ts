import { hexToBytes } from '@noble/hashes/utils';
import {
  PolicyRow,
  TrustAnchor,
  type TrustAnchorKey,
  decodePublicKey,
  sigSuiteByTextId,
} from '../../src/index.js';

/** A policy row as the signature vectors write it. */
export interface VectorRow {
  policy: string;
  offered: string[];
  accepted: string[];
  retired: string[];
}

/** An anchor key as the signature vectors write it. */
export interface VectorKey {
  alg: string;
  purpose: string;
  public_key_hex: string;
}

/** A held anchor as the succession vectors write it. */
export interface VectorAnchor {
  subject_hex: string;
  generation: number;
  keys: VectorKey[];
}

function suiteId(text: string): number {
  const suite = sigSuiteByTextId(text);
  if (suite === undefined) throw new Error(`unknown suite ${text}`);
  return suite.id;
}

/** The row of a vector, the legacy policy built as a frozen format's row. */
export function rowOf(row: VectorRow): PolicyRow {
  if (row.policy === 'curve25519_legacy') {
    return PolicyRow.frozenLegacy(row.accepted.map(suiteId));
  }
  return PolicyRow.fromTextIds(row.policy, row.offered, row.accepted, row.retired);
}

export function anchorKeysOf(keys: VectorKey[]): TrustAnchorKey[] {
  return keys.map((k) => ({
    key: decodePublicKey(suiteId(k.alg), hexToBytes(k.public_key_hex)),
    purpose: k.purpose === 'succession_only' ? 'succession_only' : 'objects',
  }));
}

export function anchorOf(anchor: VectorAnchor): TrustAnchor {
  return new TrustAnchor(
    hexToBytes(anchor.subject_hex),
    anchor.generation,
    anchorKeysOf(anchor.keys),
  );
}
