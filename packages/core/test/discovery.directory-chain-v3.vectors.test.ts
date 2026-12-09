import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex, hexToBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  type NodeDescriptorV3,
  TrustAnchor,
  type TypedKey,
  WarrenDirectoryError,
  WarrenDocumentError,
  attestationPayload,
  exitPayload,
  nodeDigest,
  nodeListPayload,
  operationalCertPayload,
  relayPayload,
  signatureSetFromJson,
  verifyNodeList,
  verifyOperationalCert,
} from '../src/index.js';
import { type VectorKey, type VectorRow, anchorKeysOf, rowOf } from './fixtures/sig-vectors.js';

/**
 * The `/v3` multi-hop directory chain of `vectors/multihop_directory_v3.json`,
 * replayed as warrenguard-multihop replays it: every payload and digest byte
 * for byte, then each case's served and omitted nodes against the operational
 * certificate and the node list signature.
 */
interface JsonKey {
  id: number;
  public_key_hex: string;
}
interface VectorNode {
  node_id_hex: string;
  identity_keys: JsonKey[];
  seal_keys: JsonKey[];
  dns_disabled: boolean;
  asn: number;
  country: string;
  relay_payload_hex: string;
  exit_payload_hex: string;
  attestation_payload_hex: string;
  digest_hex: string;
}
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/multihop_directory_v3.json', import.meta.url)),
    'utf8',
  ),
) as {
  schema: string;
  root_anchor: VectorKey[];
  row: VectorRow;
  operational_keys: JsonKey[];
  operational_cert_payload_hex: string;
  operational_cert: unknown[];
  nodes: VectorNode[];
  node_list_payload_hex: string;
  node_list_signatures: unknown[];
  cases: {
    name: string;
    served: number[];
    omitted: number[];
    verdict: string;
    replace_first_node?: VectorNode;
    root_anchor?: VectorKey[];
  }[];
};

const keys = (list: JsonKey[]): TypedKey[] =>
  list.map((k) => ({ id: k.id, publicKey: hexToBytes(k.public_key_hex) }));

function descriptor(n: VectorNode): NodeDescriptorV3 {
  return {
    nodeId: hexToBytes(n.node_id_hex),
    identityKeys: keys(n.identity_keys),
    sealKeys: keys(n.seal_keys),
    dnsDisabled: n.dns_disabled,
    asn: n.asn,
    country: n.country,
  };
}

const row = rowOf(corpus.row);
const root = (anchor: VectorKey[]) => ({
  anchor: new TrustAnchor(new Uint8Array(), 1, anchorKeysOf(anchor)),
  row,
});
// The certified key of the frozen formats is decoded by the directory
// verifier; the chain replay only needs it carried.
const carried = (bytes: Uint8Array) => bytes;

describe('multi-hop directory chain /v3 (multihop_directory_v3.json)', () => {
  it('builds every payload, digest and list payload byte for byte', () => {
    expect(corpus.schema).toBe('multihop_directory/v3');
    expect(bytesToHex(operationalCertPayload(keys(corpus.operational_keys)))).toBe(
      corpus.operational_cert_payload_hex,
    );
    const nodes = [...corpus.nodes, ...corpus.cases.flatMap((c) => c.replace_first_node ?? [])];
    for (const n of nodes) {
      const d = descriptor(n);
      expect(bytesToHex(relayPayload(d))).toBe(n.relay_payload_hex);
      expect(bytesToHex(exitPayload(d))).toBe(n.exit_payload_hex);
      expect(bytesToHex(attestationPayload(d))).toBe(n.attestation_payload_hex);
      expect(bytesToHex(nodeDigest(d))).toBe(n.digest_hex);
    }
    // The list payload sorts, whatever order the nodes come in.
    const digests = corpus.nodes.map((n) => hexToBytes(n.digest_hex)).reverse();
    expect(bytesToHex(nodeListPayload(digests))).toBe(corpus.node_list_payload_hex);
  });

  it('returns the verdict of every case', () => {
    for (const c of corpus.cases) {
      const nodes = [...corpus.nodes];
      if (c.replace_first_node !== undefined) nodes[0] = c.replace_first_node;
      let verdict = 'ok';
      try {
        const operational = verifyOperationalCert(
          root(c.root_anchor ?? corpus.root_anchor),
          keys(corpus.operational_keys),
          signatureSetFromJson(corpus.operational_cert),
          carried,
        );
        verifyNodeList(
          operational,
          row,
          c.served.map((i) => descriptor(nodes[i] as VectorNode)),
          c.omitted.map((i) => hexToBytes((nodes[i] as VectorNode).digest_hex)),
          signatureSetFromJson(corpus.node_list_signatures),
        );
      } catch (e) {
        if (!(e instanceof WarrenDocumentError)) throw e;
        verdict =
          {
            operational_certificate: 'operational_certificate_refused',
            node_list: 'node_list_refused',
          }[e.code as string] ?? e.code;
      }
      expect(verdict, c.name).toBe(c.verdict);
    }
  });

  it('names a frozen operational key its point check refuses as malformed, as the engine', () => {
    const refusing = () => {
      throw new WarrenDirectoryError('invalid_hex', 'pubkey is not a valid point');
    };
    expect(() =>
      verifyOperationalCert(
        root(corpus.root_anchor),
        keys(corpus.operational_keys),
        signatureSetFromJson(corpus.operational_cert),
        refusing,
      ),
    ).toThrow(expect.objectContaining({ code: 'malformed_operational_key' }));
  });

  it('carries the certified key of the frozen formats beside the composite keys', () => {
    const operational = verifyOperationalCert(
      root(corpus.root_anchor),
      keys(corpus.operational_keys),
      signatureSetFromJson(corpus.operational_cert),
      carried,
    );
    const frozen = corpus.operational_keys.find((k) => k.id === 1);
    expect(operational.frozen && bytesToHex(operational.frozen)).toBe(frozen?.public_key_hex);
    expect(operational.keys.map((k) => k.key.alg)).toEqual(
      corpus.operational_keys.filter((k) => k.id !== 1).map((k) => k.id),
    );
  });
});
