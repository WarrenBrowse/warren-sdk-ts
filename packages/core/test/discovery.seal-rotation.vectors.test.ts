import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  type NodeDescriptorV3,
  SEAL_ROTATION_CLOCK_SKEW_SECS,
  SEAL_ROTATION_CONTEXT,
  SEAL_ROTATION_MAX_WINDOW_SECS,
  SEAL_ROTATION_PERIOD_SECS,
  WarrenSealRotationError,
  applySealRotation,
  decodeSealRotation,
  encodeSealRotation,
  sealRotationSigningPayload,
} from '../src/index.js';

/**
 * `vectors/seal_rotation_v1.json`, replayed as warrenguard-multihop
 * `seal_rotation` reads it: every accepted statement decoded byte for byte,
 * its signing payload and transport bytes rebuilt, and applied to the node;
 * every refused one refused with the engine's reason code.
 */
interface JsonSealKey {
  kem_suite: number;
  public_key_hex: string;
}
interface ValidCase {
  name: string;
  now: number;
  statement: {
    node_id_hex: string;
    seal_keys: JsonSealKey[];
    not_before: number;
    not_after: number;
  };
  signing_payload_hex: string;
  signature_hex: string;
  transport_hex: string;
}
interface InvalidCase {
  name: string;
  now: number;
  reason: string;
  transport_hex: string;
}
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/seal_rotation_v1.json', import.meta.url)),
    'utf8',
  ),
) as {
  schema: string;
  context: string;
  period_secs: number;
  max_window_secs: number;
  clock_skew_secs: number;
  node_seed_hex: string;
  node: {
    node_id_hex: string;
    identity_keys: { sig_alg: number; public_key_hex: string }[];
    seal_keys: JsonSealKey[];
  };
  valid: ValidCase[];
  invalid: InvalidCase[];
};

const sealKeys = (keys: JsonSealKey[]) =>
  keys.map((k) => ({ id: k.kem_suite, publicKey: hexToBytes(k.public_key_hex) }));

const node: NodeDescriptorV3 = {
  nodeId: hexToBytes(corpus.node.node_id_hex),
  identityKeys: corpus.node.identity_keys.map((k) => ({
    id: k.sig_alg,
    publicKey: hexToBytes(k.public_key_hex),
  })),
  sealKeys: sealKeys(corpus.node.seal_keys),
  dnsDisabled: false,
  asn: 0,
  country: 'NL',
};

function reasonOf(transportHex: string, now: number): string {
  try {
    applySealRotation(decodeSealRotation(hexToBytes(transportHex)), node, now);
  } catch (e) {
    if (e instanceof WarrenSealRotationError) return e.code;
    throw e;
  }
  return 'ok';
}

describe('seal_rotation/v1 vectors', () => {
  it('pins the context and the window constants', () => {
    expect(corpus.schema).toBe('seal_rotation/v1');
    expect(bytesToHex(SEAL_ROTATION_CONTEXT)).toBe(bytesToHex(utf8ToBytes(corpus.context)));
    expect(SEAL_ROTATION_PERIOD_SECS).toBe(corpus.period_secs);
    expect(SEAL_ROTATION_MAX_WINDOW_SECS).toBe(corpus.max_window_secs);
    expect(SEAL_ROTATION_CLOCK_SKEW_SECS).toBe(corpus.clock_skew_secs);
  });

  it('names the identity the node seed derives', () => {
    expect(bytesToHex(ed25519.getPublicKey(hexToBytes(corpus.node_seed_hex)))).toBe(
      corpus.node.identity_keys[0]!.public_key_hex,
    );
  });

  for (const c of corpus.valid) {
    describe(c.name, () => {
      const signed = decodeSealRotation(hexToBytes(c.transport_hex));

      it('decodes the statement and its signature byte for byte', () => {
        expect(bytesToHex(signed.statement.nodeId)).toBe(c.statement.node_id_hex);
        expect(
          signed.statement.sealKeys.map((k) => ({
            kem_suite: k.id,
            public_key_hex: bytesToHex(k.publicKey),
          })),
        ).toEqual(c.statement.seal_keys);
        expect(signed.statement.notBefore).toBe(c.statement.not_before);
        expect(signed.statement.notAfter).toBe(c.statement.not_after);
        expect(bytesToHex(signed.signature)).toBe(c.signature_hex);
      });

      it('rebuilds the signing payload and the transport bytes', () => {
        expect(bytesToHex(sealRotationSigningPayload(signed.statement))).toBe(
          c.signing_payload_hex,
        );
        expect(bytesToHex(encodeSealRotation(signed))).toBe(c.transport_hex);
      });

      it('replaces the node seal keys with the certified ones', () => {
        const rotated = applySealRotation(signed, node, c.now);

        expect(rotated.sealKeys).toEqual(sealKeys(c.statement.seal_keys));
        expect(rotated.identityKeys).toEqual(node.identityKeys);
      });
    });
  }

  for (const c of corpus.invalid) {
    it(`refuses ${c.name} as ${c.reason}`, () => {
      expect(reasonOf(c.transport_hex, c.now)).toBe(c.reason);
    });
  }
});
