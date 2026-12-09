import { p384 } from '@noble/curves/p384';
import { hkdf } from '@noble/hashes/hkdf';
import { sha256 } from '@noble/hashes/sha256';
import { sha512 } from '@noble/hashes/sha512';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { ml_dsa87 } from '@noble/post-quantum/ml-dsa';
import {
  SIG_SUITE_ANCHOR,
  type SignaturePublicKey,
  TrustAnchor,
  type TrustAnchorKey,
  decodePublicKey,
  envelopeMessage,
  keyIdOf,
  signatureSetMessage,
} from '../../src/index.js';

/**
 * A signer of the anchor suite for the `/v3` tests, written from the
 * libraries as the oracle (the SDK verifies and never signs): a holder is
 * derived as the vectors' generator derives one, so `holder('succ-c1')` is
 * the generation 1 key of `vectors/succession_v1.json`.
 */

/** The generator's synthetic seed: SHA-256 of `warren/sig_suite_v1/<label>/<n>`, cut. */
export function synth(label: string, size = 32): Uint8Array {
  const out: Uint8Array[] = [];
  for (let counter = 0; out.length * 32 < size; counter++) {
    out.push(sha256(utf8ToBytes(`warren/sig_suite_v1/${label}/${counter}`)));
  }
  return concatBytes(...out).slice(0, size);
}

/** A holder of an anchor suite key. */
export interface Holder {
  readonly key: SignaturePublicKey;
  readonly mldsaSecret: Uint8Array;
  readonly ecScalar: bigint;
}

/** The anchor suite key derived from `synth(label)` under the key class `root`. */
export function holder(label: string): Holder {
  const suite = SIG_SUITE_ANCHOR;
  const material = hkdf(
    sha256,
    synth(label),
    utf8ToBytes('warren/root/v1'),
    utf8ToBytes(`warren/root/${suite.textId}/v1`),
    suite.keyMaterialLen,
  );
  const { publicKey, secretKey } = ml_dsa87.keygen(material.subarray(0, 32));
  const c = BigInt(`0x${bytesToHex(material.subarray(32))}`);
  const ecScalar = (c % (p384.CURVE.n - 1n)) + 1n;
  return {
    key: decodePublicKey(suite.id, concatBytes(publicKey, p384.getPublicKey(ecScalar, false))),
    mldsaSecret: secretKey,
    ecScalar,
  };
}

/** The holder as an anchor key that signs objects. */
export function objectKey(h: Holder): TrustAnchorKey {
  return { key: h.key, purpose: 'objects' };
}

/** An anchor of `holders` at `generation`. */
export function anchorOf(
  holders: readonly Holder[],
  generation = 1,
  subject = 'test',
): TrustAnchor {
  return new TrustAnchor(utf8ToBytes(subject), generation, holders.map(objectKey));
}

/** The composite signature of `message`, RFC 10073 with an empty context. */
export function compositeSign(h: Holder, message: Uint8Array): Uint8Array {
  const label = utf8ToBytes(SIG_SUITE_ANCHOR.compositeLabel ?? '');
  const mp = concatBytes(
    utf8ToBytes('CompositeAlgorithmSignatures2025'),
    label,
    Uint8Array.of(0),
    sha512(message),
  );
  const mldsa = ml_dsa87.internal.sign(
    h.mldsaSecret,
    concatBytes(Uint8Array.of(0, label.length), label, mp),
    new Uint8Array(32),
  );
  const ec = p384.sign(mp, h.ecScalar, { prehash: true, lowS: false }).toDERRawBytes();
  return concatBytes(mldsa, ec);
}

/** The JSON set entry of `h` over `body`. */
export function setEntry(h: Holder, body: Uint8Array) {
  return {
    alg: SIG_SUITE_ANCHOR.textId,
    key_id_hex: bytesToHex(keyIdOf(h.key)),
    sig_hex: bytesToHex(compositeSign(h, signatureSetMessage(body))),
  };
}

/** An envelope of `schema` around `body`, signed by `signers`. */
export function envelope(schema: string, body: string, signers: readonly Holder[]): string {
  const message = envelopeMessage(schema, body);
  return JSON.stringify({
    schema,
    body,
    signatures: signers.map((h) => setEntry(h, message)),
  });
}

/** `hex` with its last nibble changed. */
export function flipLast(hex: string): string {
  const last = hex.at(-1) === '0' ? '1' : '0';
  return hex.slice(0, -1) + last;
}

export { hexToBytes };
