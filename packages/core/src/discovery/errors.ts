/** Discriminator for {@link WarrenDiscoveryError}, mirroring the Rust `SignedError`. */
export type WarrenDiscoveryErrorCode =
  /** Malformed JSON, a missing field, or an unknown field (deny_unknown_fields). */
  | 'json'
  /** `version` is not the supported signed-list version (`SIGNED_VERSION`). */
  | 'unsupported_version'
  /** The list is signed by a key not in the caller's pin set. */
  | 'server_pubkey_mismatch'
  /** `expires_at - signed_at` exceeds the maximum validity window (7 days). */
  | 'validity_too_long'
  /** A pubkey or signature hex string failed to decode. */
  | 'invalid_hex'
  /** The server pubkey hex decoded but is not a valid Ed25519 point. */
  | 'pubkey_not_on_curve'
  /** The Ed25519 signature did not verify against the canonical payload. */
  | 'bad_signature'
  /** A node id is neither a 64-char hex string nor a valid `wb...` address. */
  | 'invalid_node_id'
  /** An endpoint address did not parse as an IP literal. */
  | 'invalid_endpoint_address'
  /** An endpoint's declared family does not match its address. */
  | 'endpoint_family_mismatch'
  /** The list is past `expires_at` (acceptance policy, `acceptSignedRelayList`). */
  | 'expired'
  /** `generation` is below the trusted anti-rollback floor (acceptance policy). */
  | 'rolled_back';

/**
 * An error from verifying a signed relay list.
 *
 * No-log discipline: pubkeys and identity material are never placed in
 * {@link Error.message}.
 */
export class WarrenDiscoveryError extends Error {
  readonly code: WarrenDiscoveryErrorCode;

  constructor(code: WarrenDiscoveryErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'WarrenDiscoveryError';
    this.code = code;
  }
}

/**
 * Discriminator for {@link WarrenDocumentError}: what refuses a `/v3`
 * document past its envelope, as warren-contract `IssuerDirectoryV3Error`
 * and `DirectoryV3Error` with the engine's `ChainV3Error`.
 */
export type WarrenDocumentErrorCode =
  /** The verified body is not the document its schema names. */
  | 'body'
  /** An issuer directory of another class than the one asked for. */
  | 'path_mismatch'
  /** The root's signatures over the operational key set leave the policy uncovered. */
  | 'operational_certificate'
  /** The certified operational key set holds a key its decoder refuses. */
  | 'malformed_operational_key'
  /** The certified operational key set holds no key of the frozen formats. */
  | 'no_legacy_operational_key'
  /** The operational signatures over the node list leave the policy uncovered. */
  | 'node_list'
  /** A node appears twice in the node list. */
  | 'duplicate_node'
  /** A node's relay and exit descriptors name two nodes. */
  | 'node_mismatch'
  /** A node's seal keys disagree with their registry length. */
  | 'inconsistent_seal_keys'
  /** A key, a digest or a signature set field is not well-formed. */
  | 'malformed_key';

/** A `/v3` document refused past its envelope. No key or body byte in the message. */
export class WarrenDocumentError extends Error {
  readonly code: WarrenDocumentErrorCode;

  constructor(code: WarrenDocumentErrorCode, message: string, options?: { cause?: unknown }) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'WarrenDocumentError';
    this.code = code;
  }
}
