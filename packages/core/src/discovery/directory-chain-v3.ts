import { sha256 } from '@noble/hashes/sha256';
import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import { SIG_SUITE_FROZEN_FORMATS, sigSuiteById } from '../crypto/sig-registry.js';
import { WarrenSigSetError, decodePublicKey } from '../crypto/signature.js';
import {
  type SignatureSet,
  type TrustAnchorKey,
  evaluateSignatureSet,
  refusalText,
} from '../crypto/sigset.js';
import { postcardBytes, postcardVarint } from '../postcard.js';
import type { EnvelopeTrust } from './envelope.js';
import { WarrenDocumentError } from './errors.js';

/**
 * The multi-hop directory chain `/v3`, warrenguard-multihop
 * `directory_chain_v3`: the root anchor certifies the operational key set,
 * and one operational signature set covers the sorted digests of every node,
 * each digest over the node's relay, exit and attestation payloads. Every
 * payload is a context string followed by postcard; a key travels as `{id,
 * public_key}` with the id of its registry, so a suite this build does not
 * know is still covered and simply not used. Frozen by
 * `vectors/multihop_directory_v3.json`.
 */

const ROOT_SIGNS_OPERATIONAL = utf8ToBytes('warren/multihop/v3/root-signs-operational');
const OPERATIONAL_SIGNS_RELAY = utf8ToBytes('warren/multihop/v3/operational-signs-relay');
const OPERATIONAL_SIGNS_EXIT = utf8ToBytes('warren/multihop/v3/operational-signs-exit');
const OPERATIONAL_SIGNS_NODE = utf8ToBytes('warren/multihop/v3/operational-signs-node');
const OPERATIONAL_SIGNS_NODE_LIST = utf8ToBytes('warren/multihop/v3/operational-signs-node-list');

/** Length of a node digest, SHA-256. */
export const NODE_DIGEST_LEN = 32;

/** A key named by the id of its registry (`SigAlg` for identity, `KemSuite` for seal). */
export interface TypedKey {
  readonly id: number;
  readonly publicKey: Uint8Array;
}

/** What the chain vouches for about one node. */
export interface NodeDescriptorV3 {
  /** The 16-byte node id: the relay id and the exit id. */
  readonly nodeId: Uint8Array;
  readonly identityKeys: readonly TypedKey[];
  /** The seal suites the exit offers with their keys. */
  readonly sealKeys: readonly TypedKey[];
  readonly dnsDisabled: boolean;
  /** Autonomous System number, `0` when unknown. */
  readonly asn: number;
  readonly country: string;
}

function typedKeys(keys: readonly TypedKey[]): Uint8Array {
  return concatBytes(
    postcardVarint(keys.length),
    ...keys.flatMap((k) => [postcardVarint(k.id), postcardBytes(k.publicKey)]),
  );
}

/** The payload the root signs to certify `keys` as the operational key set. */
export function operationalCertPayload(keys: readonly TypedKey[]): Uint8Array {
  return concatBytes(ROOT_SIGNS_OPERATIONAL, typedKeys(keys));
}

function compareBytes(a: Uint8Array, b: Uint8Array): number {
  for (let i = 0; i < Math.min(a.length, b.length); i++) {
    const d = (a[i] ?? 0) - (b[i] ?? 0);
    if (d !== 0) return d;
  }
  return a.length - b.length;
}

/** The payload of the operational signature over a node list, the digests sorted. */
export function nodeListPayload(digests: readonly Uint8Array[]): Uint8Array {
  const sorted = [...digests].sort(compareBytes);
  return concatBytes(OPERATIONAL_SIGNS_NODE_LIST, postcardVarint(sorted.length), ...sorted);
}

/** The relay descriptor payload of `node`. */
export function relayPayload(node: NodeDescriptorV3): Uint8Array {
  return concatBytes(OPERATIONAL_SIGNS_RELAY, node.nodeId, typedKeys(node.identityKeys));
}

/** The exit descriptor payload of `node`. */
export function exitPayload(node: NodeDescriptorV3): Uint8Array {
  return concatBytes(
    OPERATIONAL_SIGNS_EXIT,
    node.nodeId,
    typedKeys(node.identityKeys),
    Uint8Array.of(node.dnsDisabled ? 1 : 0),
    typedKeys(node.sealKeys),
  );
}

/** The attestation payload of `node`. */
export function attestationPayload(node: NodeDescriptorV3): Uint8Array {
  return concatBytes(
    OPERATIONAL_SIGNS_NODE,
    node.nodeId,
    typedKeys(node.identityKeys),
    postcardVarint(node.asn),
    postcardBytes(utf8ToBytes(node.country)),
  );
}

/** The node's digest in the signed list: SHA-256 of postcard `{relay, exit, attestation}`. */
export function nodeDigest(node: NodeDescriptorV3): Uint8Array {
  return sha256(
    concatBytes(
      postcardBytes(relayPayload(node)),
      postcardBytes(exitPayload(node)),
      postcardBytes(attestationPayload(node)),
    ),
  );
}

/** The operational key set a root certified. */
export interface OperationalKeySet {
  /** The certified keys of a registered suite other than the frozen one. */
  readonly keys: readonly TrustAnchorKey[];
  /** The certified key of the frozen formats, the `/v1` and `/v2` descriptors' signer. */
  readonly frozen?: Uint8Array;
}

/**
 * Verifies the root's certification of `keys` under `root`, then decodes the
 * set. A key of a suite this build does not know is skipped; one its decoder
 * refuses refuses the set. `frozenKey` decodes the frozen formats' key (the
 * last one of the set wins, as in the engine) or throws.
 * @throws {WarrenDocumentError} `operational_certificate` or `malformed_operational_key`.
 */
export function verifyOperationalCert(
  root: EnvelopeTrust,
  keys: readonly TypedKey[],
  certificate: SignatureSet,
  frozenKey: (bytes: Uint8Array) => Uint8Array,
): OperationalKeySet {
  const refusal = root.anchor.verifyObject(root.row, operationalCertPayload(keys), certificate);
  if (refusal !== null) {
    throw new WarrenDocumentError(
      'operational_certificate',
      `operational certificate: ${refusalText(refusal)}`,
    );
  }
  const decoded: TrustAnchorKey[] = [];
  let frozen: Uint8Array | undefined;
  for (const key of keys) {
    if (sigSuiteById(key.id) === undefined) continue;
    try {
      if (key.id === SIG_SUITE_FROZEN_FORMATS.id) {
        frozen = frozenKey(decodePublicKey(key.id, key.publicKey).bytes);
      } else {
        decoded.push({
          key: decodePublicKey(key.id, key.publicKey),
          purpose: 'objects',
        });
      }
    } catch (cause) {
      if (cause instanceof WarrenDocumentError || cause instanceof WarrenSigSetError) {
        throw new WarrenDocumentError(
          'malformed_operational_key',
          'operational key set holds a malformed key',
          { cause },
        );
      }
      throw cause;
    }
  }
  return frozen === undefined ? { keys: decoded } : { keys: decoded, frozen };
}

/**
 * Verifies the operational signatures over the node list: `served` the nodes
 * the directory carries, `omitted` the digests of those the server left out.
 * @throws {WarrenDocumentError} `duplicate_node`, or `node_list` when the
 * signatures leave the row uncovered, which a node changed after signing causes.
 */
export function verifyNodeList(
  operational: OperationalKeySet,
  row: EnvelopeTrust['row'],
  served: readonly NodeDescriptorV3[],
  omitted: readonly Uint8Array[],
  signatures: SignatureSet,
): void {
  const digests = [...served.map(nodeDigest), ...omitted];
  const distinct = new Set(digests.map((d) => d.join(',')));
  if (distinct.size !== digests.length) {
    throw new WarrenDocumentError('duplicate_node', 'a node appears twice in the node list');
  }
  const refusal = evaluateSignatureSet(
    operational.keys,
    row,
    nodeListPayload(digests),
    signatures,
    'objects',
  );
  if (refusal !== null) {
    throw new WarrenDocumentError('node_list', `node list: ${refusalText(refusal)}`);
  }
}
