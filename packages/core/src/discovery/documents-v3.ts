import { hexToBytes } from '@noble/hashes/utils';
import { WarrenSigSetError } from '../crypto/signature.js';
import { type SignatureSet, signatureSetFromJson } from '../crypto/sigset.js';
import {
  NODE_DIGEST_LEN,
  type TypedKey,
  verifyNodeList,
  verifyOperationalCert,
} from './directory-chain-v3.js';
import { ENVELOPE_SCHEMAS, type EnvelopeTrust, parseEnvelope, verifyEnvelope } from './envelope.js';
import { WarrenDocumentError } from './errors.js';
import {
  type VerifiedDirectory,
  descriptorOfV2Node,
  directoryNodeOfV3,
  frozenOperationalKey,
  vouchedExitsOf,
} from './multihop.js';
import type { VerifiedRelayList } from './relay.js';
import { endpointIdHexOf, resolveVerifiedNode } from './verify.js';

/**
 * The server-signed documents of the `/v3` routes, warren-contract
 * `warren-discovery` `documents_v3.rs` and `multihop_directory_v3.rs`: each
 * body is the document the frozen route signs, inside an envelope, and each
 * verifier hands back the type the frozen verifier returns, so a caller
 * moves to `/v3` without changing what it does with the result. Freshness
 * (`expires_at`, the anti-rollback generation) stays with the caller, as on
 * the frozen routes.
 */

/** Route of the relay list in its envelope form. */
export const RELAY_LIST_PATH_V3 = '/v3/exits';
/** Route of the multi-hop directory in its envelope form, exit endpoints redacted. */
export const MULTIHOP_DIRECTORY_PATH_V3 = '/v3/multihop/directory';
/** Route of the session token issuer directory in its envelope form. */
export const SESSION_TOKEN_DIRECTORY_PATH_V3 = '/v3/tokens/keys';
/** Route of the browser proxy issuer directory in its envelope form. */
export const BROWSER_PROXY_DIRECTORY_PATH_V3 = '/v3/browser-proxy/keys';
/** The plain route a session token issuer directory names. */
export const SESSION_TOKEN_DIRECTORY_PATH = '/v1/tokens/keys';
/** The plain route a browser proxy issuer directory names. */
export const BROWSER_PROXY_DIRECTORY_PATH = '/v1/browser-proxy/keys';

function failBody(message: string, cause?: unknown): never {
  throw new WarrenDocumentError('body', message, cause !== undefined ? { cause } : undefined);
}

function parseBody(body: string): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(body);
  } catch (cause) {
    failBody('invalid envelope body', cause);
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    failBody('envelope body is not an object');
  }
  return parsed as Record<string, unknown>;
}

function u64(value: unknown, field: string): number {
  if (typeof value !== 'number' || !Number.isSafeInteger(value) || value < 0) {
    failBody(`${field} is not a non-negative integer`);
  }
  return value;
}

function text(value: unknown, field: string): string {
  if (typeof value !== 'string') failBody(`${field} is not a string`);
  return value;
}

function list(value: unknown, field: string): unknown[] {
  if (!Array.isArray(value)) failBody(`${field} is not a list`);
  return value;
}

/** A list serde reads with `#[serde(default)]`: absent is empty. */
function optionalList(value: unknown, field: string): unknown[] {
  return value === undefined ? [] : list(value, field);
}

function firstKeyId(signatures: readonly unknown[]): string {
  const first = signatures[0] as { key_id_hex?: unknown } | undefined;
  return typeof first?.key_id_hex === 'string' ? first.key_id_hex : '';
}

/**
 * Verifies a relay list envelope (`GET /v3/exits`) under the server anchor.
 * `serverPubkeyHex` of the result names the signer by the key id of the
 * set's first entry, as the contract does: the list has no single key.
 * @throws {WarrenEnvelopeError} for a refused envelope,
 * {@link WarrenDocumentError} `body` or {@link WarrenDiscoveryError} for a
 * malformed body or node.
 */
export function verifyRelayListV3(raw: string, trust: EnvelopeTrust): VerifiedRelayList {
  const envelope = parseEnvelope(raw);
  const body = parseBody(verifyEnvelope(envelope, ENVELOPE_SCHEMAS.relayListV3, trust));
  const nodes = list(body.nodes, 'nodes');
  const generation = u64(body.generation, 'generation');
  const signedAt = u64(body.signed_at, 'signed_at');
  const expiresAt = u64(body.expires_at, 'expires_at');
  return {
    generation,
    signedAt,
    expiresAt,
    relays: nodes.map(resolveVerifiedNode),
    serverPubkeyHex: firstKeyId(envelope.signatures),
    evictedKeysHex: optionalList(body.evicted, 'evicted').map((id, index) =>
      endpointIdHexOf(text(id, `evicted[${index}]`)),
    ),
    sealRotations: optionalList(body.seal_rotations, 'seal_rotations').flatMap(
      (statement, index) => {
        const hex = text(statement, `seal_rotations[${index}]`);
        try {
          return [hexToBytes(hex)];
        } catch {
          // The contract drops a statement that is not hex and keeps the list.
          return [];
        }
      },
    ),
  };
}

/** A verified issuer directory: the text its plain route serves, and its freshness. */
export interface VerifiedIssuerDirectory {
  /** The directory, the exact JSON text the plain route serves. */
  readonly directory: string;
  readonly signedAt: number;
  readonly expiresAt: number;
}

/**
 * Verifies an issuer directory envelope of the class at `expectedPath` (one
 * of the plain routes, {@link SESSION_TOKEN_DIRECTORY_PATH} or
 * {@link BROWSER_PROXY_DIRECTORY_PATH}) under the server anchor.
 * @throws {WarrenEnvelopeError}, {@link WarrenDocumentError} `body` or
 * `path_mismatch` (a directory of one class replayed on another route).
 */
export function verifyIssuerDirectoryV3(
  raw: string,
  expectedPath: string,
  trust: EnvelopeTrust,
): VerifiedIssuerDirectory {
  const body = parseBody(
    verifyEnvelope(parseEnvelope(raw), ENVELOPE_SCHEMAS.issuerDirectoryV3, trust),
  );
  const path = text(body.path, 'path');
  const directory = text(body.directory, 'directory');
  const signedAt = u64(body.signed_at, 'signed_at');
  const expiresAt = u64(body.expires_at, 'expires_at');
  if (path !== expectedPath) {
    throw new WarrenDocumentError('path_mismatch', 'issuer directory names another route');
  }
  return { directory, signedAt, expiresAt };
}

/** What a `/v3` directory verifier trusts: the server anchor and the multi-hop root anchor. */
export interface DirectoryTrustV3 {
  readonly server: EnvelopeTrust;
  readonly root: EnvelopeTrust;
}

function malformed(cause?: unknown): never {
  throw new WarrenDocumentError(
    'malformed_key',
    'malformed key, digest or signature set in the directory',
    cause !== undefined ? { cause } : undefined,
  );
}

function hexBytes(value: unknown): Uint8Array {
  if (typeof value !== 'string') malformed();
  try {
    return hexToBytes(value);
  } catch (cause) {
    return malformed(cause);
  }
}

function typedKeys(value: unknown, field: string): TypedKey[] {
  return optionalList(value, field).map((item) => {
    if (typeof item !== 'object' || item === null) failBody(`${field} holds a non-object`);
    const { id, public_key_hex } = item as Record<string, unknown>;
    if (typeof id !== 'number' || !Number.isInteger(id) || id < 0 || id > 0xffff) {
      failBody(`${field} holds a key id out of range`);
    }
    return { id, publicKey: hexBytes(public_key_hex) };
  });
}

function signatureSet(value: unknown, field: string): SignatureSet {
  try {
    return signatureSetFromJson(list(value, field));
  } catch (cause) {
    if (cause instanceof WarrenSigSetError) malformed(cause);
    throw cause;
  }
}

/**
 * Verifies a `/v3` multi-hop directory (`GET /v3/multihop/directory`): the
 * server envelope, the root's certificate over the operational key set, the
 * operational signature over every node's digest, then each node's `/v2`
 * descriptors under the certified key of the frozen formats. A node whose
 * `/v2` signatures fail is dropped and counted, as on `/v2`; a node list
 * whose signature fails refuses the whole directory.
 * @throws {WarrenEnvelopeError}, {@link WarrenDocumentError},
 * {@link WarrenDirectoryError} for a malformed node.
 */
export function verifyMultihopDirectoryV3(raw: string, trust: DirectoryTrustV3): VerifiedDirectory {
  const envelope = parseEnvelope(raw);
  const body = parseBody(
    verifyEnvelope(envelope, ENVELOPE_SCHEMAS.multihopDirectoryV3, trust.server),
  );
  const entries = list(body.nodes, 'nodes').map((entry, i) => {
    if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) {
      failBody('a node entry is not an object');
    }
    const record = entry as Record<string, unknown>;
    return {
      node: directoryNodeOfV3(record.node, i),
      extraIdentityKeys: typedKeys(record.extra_identity_keys, 'extra_identity_keys'),
      extraSealKeys: typedKeys(record.extra_seal_keys, 'extra_seal_keys'),
    };
  });
  const omitted = optionalList(body.omitted_hex, 'omitted_hex').map((digest) => {
    const bytes = hexBytes(digest);
    return bytes.length === NODE_DIGEST_LEN ? bytes : malformed();
  });
  const operationalKeys = typedKeys(list(body.operational_keys, 'operational_keys'), 'keys');
  const certificate = signatureSet(body.operational_cert, 'operational_cert');
  const nodeListSignatures = signatureSet(body.node_list_signatures, 'node_list_signatures');
  const generation = u64(body.generation, 'generation');
  const signedAt = u64(body.signed_at, 'signed_at');
  const expiresAt = u64(body.expires_at, 'expires_at');

  const operational = verifyOperationalCert(
    trust.root,
    operationalKeys,
    certificate,
    frozenOperationalKey,
  );
  if (operational.frozen === undefined) {
    throw new WarrenDocumentError(
      'no_legacy_operational_key',
      'operational key set holds no key of the frozen formats',
    );
  }
  const descriptors = entries.map((e) =>
    descriptorOfV2Node(e.node, e.extraIdentityKeys, e.extraSealKeys),
  );
  verifyNodeList(operational, trust.root.row, descriptors, omitted, nodeListSignatures);

  const nodes = entries.map((e) => e.node);
  const exits = vouchedExitsOf(operational.frozen, nodes);
  return {
    exits,
    generation,
    signedAt,
    expiresAt,
    dropped: nodes.length - exits.length,
    serverPubkeyHex: firstKeyId(envelope.signatures),
  };
}
