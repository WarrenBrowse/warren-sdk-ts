import { concatBytes, utf8ToBytes } from '@noble/hashes/utils';
import type { PolicyRow } from '../crypto/sig-registry.js';
import { WarrenSigSetError } from '../crypto/signature.js';
import { type SetRefusal, refusalText, signatureSetFromJson } from '../crypto/sigset.js';
import type { TrustAnchor } from '../crypto/succession.js';

/**
 * The one envelope of every server-signed document on the `/v3` routes,
 * warren-contract `src/envelope.rs`: `{schema, body, signatures}`. The body
 * travels as a string and is verified as the bytes received, then parsed, so
 * a field this build does not know never breaks the signature. Each entry of
 * the signature set signs `"warren/envelope/v1" || u16 BE length of the
 * schema || schema || body`. What a valid envelope needs is the verifier's
 * anchor and policy row ({@link EnvelopeTrust}), never a field of the
 * envelope. Frozen by `vectors/signed_envelope_v1.json`.
 */

/** The schema of each document that travels in an envelope. */
export const ENVELOPE_SCHEMAS = Object.freeze({
  relayListV3: 'warren/relay-list/v3',
  multihopDirectoryV3: 'warren/multihop-directory/v3',
  crlV3: 'warren/crl/v3',
  noticesV3: 'warren/notices/v3',
  announcementsV3: 'warren/announcements/v3',
  forumDigestV3: 'warren/forum-digest/v3',
  routeKemKeyV2: 'warren/route-kem-key/v2',
  issuerDirectoryV3: 'warren/issuer-directory/v3',
});

const ENVELOPE_DOMAIN = utf8ToBytes('warren/envelope/v1');

/**
 * How much untrusted JSON {@link parseEnvelope} reads before any signature
 * check, in UTF-8 bytes, as the contract's `MAX_ENVELOPE_LEN`.
 */
export const MAX_ENVELOPE_LEN = 4 * 1024 * 1024;

/** What a verifier trusts for one kind of document: the signer's anchor and the row. */
export interface EnvelopeTrust {
  readonly anchor: TrustAnchor;
  readonly row: PolicyRow;
}

/** Discriminator of {@link WarrenEnvelopeError}, the contract's `EnvelopeError`. */
export type WarrenEnvelopeErrorCode =
  /** The input exceeds the pre-authentication size gate. */
  | 'input_too_large'
  /** Not an envelope. */
  | 'json'
  /** Another document type or format than the one asked for. */
  | 'schema_mismatch'
  /** An entry of the signature set has no suite, an empty one, or a field that is not hex. */
  | 'malformed_signatures'
  /** The signatures leave the policy uncovered. */
  | 'refused'
  /** The verified body is not the document its schema names. */
  | 'body';

/** A refused envelope. No key, signature or body byte in the message. */
export class WarrenEnvelopeError extends Error {
  readonly code: WarrenEnvelopeErrorCode;
  /** With `code === 'refused'`: the requirement left uncovered and why. */
  readonly refusal?: SetRefusal;

  constructor(
    code: WarrenEnvelopeErrorCode,
    message: string,
    options?: { refusal?: SetRefusal; cause?: unknown },
  ) {
    super(message, options?.cause !== undefined ? { cause: options.cause } : undefined);
    this.name = 'WarrenEnvelopeError';
    this.code = code;
    if (options?.refusal !== undefined) this.refusal = options.refusal;
  }
}

/** A parsed envelope, its signatures still in their JSON form. */
export interface SignedEnvelope {
  readonly schema: string;
  readonly body: string;
  readonly signatures: readonly unknown[];
}

/** The bytes the signature set of an envelope covers, before the set's own domain. */
export function envelopeMessage(schema: string, body: string): Uint8Array {
  const schemaBytes = utf8ToBytes(schema);
  // A schema is a short constant; a longer one is cut to the u16 range, as
  // the contract does, and then fails to match.
  const len = Math.min(schemaBytes.length, 0xffff);
  return concatBytes(
    ENVELOPE_DOMAIN,
    Uint8Array.of(len >> 8, len & 0xff),
    schemaBytes,
    utf8ToBytes(body),
  );
}

/** A lone UTF-16 surrogate: JSON.parse takes one, serde_json refuses it. */
const LONE_SURROGATE = /[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?<![\uD800-\uDBFF])[\uDC00-\uDFFF]/;

function utf8Length(text: string): number {
  // Every UTF-16 unit encodes to at most three UTF-8 bytes.
  return text.length * 3 <= MAX_ENVELOPE_LEN ? text.length : utf8ToBytes(text).length;
}

function isEntryShape(entry: unknown): boolean {
  if (typeof entry !== 'object' || entry === null || Array.isArray(entry)) return false;
  const { alg, key_id_hex, sig_hex } = entry as Record<string, unknown>;
  return (
    (alg === undefined || alg === null || typeof alg === 'string') &&
    typeof key_id_hex === 'string' &&
    typeof sig_hex === 'string'
  );
}

/**
 * Parses an envelope behind the pre-authentication size gate. Fields beyond
 * the three are ignored, as serde does.
 * @throws {WarrenEnvelopeError} `input_too_large` or `json`.
 */
export function parseEnvelope(raw: string): SignedEnvelope {
  if (utf8Length(raw) > MAX_ENVELOPE_LEN) {
    throw new WarrenEnvelopeError('input_too_large', 'envelope exceeds the maximum allowed size');
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch (cause) {
    throw new WarrenEnvelopeError('json', 'envelope is not valid JSON', {
      cause,
    });
  }
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new WarrenEnvelopeError('json', 'envelope is not an object');
  }
  const { schema, body, signatures } = parsed as Record<string, unknown>;
  if (
    typeof schema !== 'string' ||
    typeof body !== 'string' ||
    !Array.isArray(signatures) ||
    !signatures.every(isEntryShape) ||
    LONE_SURROGATE.test(schema) ||
    LONE_SURROGATE.test(body)
  ) {
    throw new WarrenEnvelopeError('json', 'envelope fields are malformed');
  }
  return { schema, body, signatures };
}

/**
 * The body, once `envelope` is shown to be a document of `schema` whose
 * signatures meet `trust`.
 * @throws {WarrenEnvelopeError} `schema_mismatch`, `malformed_signatures` or `refused`.
 */
export function verifyEnvelope(
  envelope: SignedEnvelope,
  schema: string,
  trust: EnvelopeTrust,
): string {
  if (envelope.schema !== schema) {
    throw new WarrenEnvelopeError('schema_mismatch', 'unexpected envelope schema');
  }
  let set: ReturnType<typeof signatureSetFromJson>;
  try {
    set = signatureSetFromJson(envelope.signatures);
  } catch (cause) {
    if (!(cause instanceof WarrenSigSetError)) throw cause;
    throw new WarrenEnvelopeError('malformed_signatures', 'malformed signature set', { cause });
  }
  const refusal = trust.anchor.verifyObject(
    trust.row,
    envelopeMessage(envelope.schema, envelope.body),
    set,
  );
  if (refusal !== null) {
    throw new WarrenEnvelopeError('refused', `envelope refused: ${refusalText(refusal)}`, {
      refusal,
    });
  }
  return envelope.body;
}

/**
 * Parses `raw`, verifies it as a document of `schema` under `trust`, and
 * parses its body.
 * @throws {WarrenEnvelopeError}
 */
export function openEnvelope(raw: string, schema: string, trust: EnvelopeTrust): unknown {
  const body = verifyEnvelope(parseEnvelope(raw), schema, trust);
  try {
    return JSON.parse(body);
  } catch (cause) {
    throw new WarrenEnvelopeError('body', 'invalid envelope body', { cause });
  }
}
