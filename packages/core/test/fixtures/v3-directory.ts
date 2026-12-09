import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, concatBytes, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import {
  ENVELOPE_SCHEMAS,
  KEM_SUITE_FROZEN_CLASSICAL,
  KEM_SUITE_FROZEN_HYBRID,
  type NodeDescriptorV3,
  SIG_SUITE_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  nodeDigest,
  nodeListPayload,
  operationalCertPayload,
} from '../../src/index.js';
import { type Holder, envelope, setEntry } from './v3-documents.js';

/**
 * A `/v3` multi-hop directory minter for the tests: `/v2` nodes signed by a
 * frozen-format operational key, that key and a composite one certified by
 * a root holder, the node list signed by the composite, all inside a server
 * envelope.
 */

/** A `/v2` node and what the chain vouches for. */
export interface DirectoryNode {
  wire: Record<string, unknown>;
  descriptor: NodeDescriptorV3;
}

/** The operational key set as the body carries it. */
export type OperationalKeys = { id: number; public_key_hex: string }[];

/** What {@link directoryMinter} mints with. */
export interface DirectoryHolders {
  server: Holder;
  root: Holder;
  operational: Holder;
}

/** Options of one minted directory. */
export interface MintOptions {
  /** The root that certifies the operational key set; the minter's by default. */
  certifiedBy?: Holder;
  /** The nodes the list signature covers; the served ones by default. */
  listed?: DirectoryNode[];
  keys?: OperationalKeys;
  generation?: number;
  signedAt?: number;
  expiresAt?: number;
  /** The envelope signers; the minter's server by default. */
  signers?: Holder[];
}

const fill = (n: number, b: number) => new Uint8Array(n).fill(b);
const ctx = (s: string) => utf8ToBytes(`warren/multihop/${s}`);

/** A minter over `holders`. */
export function directoryMinter(holders: DirectoryHolders) {
  const frozenSecret = new Uint8Array(32).fill(7);
  const frozenPublic = ed25519.getPublicKey(frozenSecret);
  const sign = (...parts: Uint8Array[]) =>
    bytesToHex(ed25519.sign(concatBytes(...parts), frozenSecret));
  const pqHalfLen = KEM_SUITE_FROZEN_HYBRID.publicKeyLen - KEM_SUITE_FROZEN_CLASSICAL.publicKeyLen;

  /** A `/v2` node whose relay and exit name one node. */
  function node(
    tag: number,
    country: string,
    opts: { pq?: boolean; badRelay?: boolean } = {},
  ): DirectoryNode {
    const id = fill(16, tag);
    const identity = ed25519.getPublicKey(fill(32, tag + 1));
    const seal = fill(32, tag + 2);
    const half = opts.pq ? fill(pqHalfLen, tag + 3) : undefined;
    const asn = 64500 + tag;
    const asnBe = new Uint8Array(4);
    new DataView(asnBe.buffer).setUint32(0, asn, false);
    const exit: Record<string, unknown> = {
      exit_id: bytesToHex(id),
      exit_ed25519_pubkey: bytesToHex(identity),
      exit_x25519_multihop_pubkey: bytesToHex(seal),
      signature: sign(ctx('v2/operational-signs-exit'), id, seal, Uint8Array.of(0)),
    };
    if (half !== undefined) exit.exit_mlkem768_pubkey = bytesToHex(half);
    const wire = {
      relay: {
        relay_id: bytesToHex(id),
        relay_ed25519_pubkey: bytesToHex(identity),
        endpoint: `198.51.100.${tag}:443`,
        signature: opts.badRelay
          ? '00'.repeat(64)
          : sign(ctx('v1/operational-signs-relay'), id, identity),
        a_field_this_build_does_not_know: true,
      },
      exit,
      country,
      city: 'City',
      asn,
      weight: 100,
      attestation_hex: sign(
        ctx('v1/operational-signs-node'),
        id,
        identity,
        asnBe,
        utf8ToBytes(country),
      ),
    };
    const descriptor: NodeDescriptorV3 = {
      nodeId: id,
      identityKeys: [{ id: SIG_SUITE_FROZEN_FORMATS.id, publicKey: identity }],
      sealKeys: [
        ...(half !== undefined
          ? [{ id: KEM_SUITE_FROZEN_HYBRID.id, publicKey: concatBytes(half, seal) }]
          : []),
        { id: KEM_SUITE_FROZEN_CLASSICAL.id, publicKey: seal },
      ],
      dnsDisabled: false,
      asn,
      country,
    };
    return { wire, descriptor };
  }

  const keys: OperationalKeys = [
    { id: SIG_SUITE_ANCHOR.id, public_key_hex: bytesToHex(holders.operational.key.bytes) },
    { id: SIG_SUITE_FROZEN_FORMATS.id, public_key_hex: bytesToHex(frozenPublic) },
  ];

  /** The envelope of a directory serving `nodes`. */
  function mint(nodes: DirectoryNode[], o: MintOptions = {}): string {
    const certKeys = o.keys ?? keys;
    const certTyped = certKeys.map((k) => ({ id: k.id, publicKey: hexToBytes(k.public_key_hex) }));
    const listed = (o.listed ?? nodes).map((n) => nodeDigest(n.descriptor));
    const body = {
      nodes: nodes.map((n) => ({ node: n.wire })),
      operational_keys: certKeys,
      operational_cert: [
        setEntry(o.certifiedBy ?? holders.root, operationalCertPayload(certTyped)),
      ],
      node_list_signatures: [setEntry(holders.operational, nodeListPayload(listed))],
      generation: o.generation ?? 5,
      signed_at: o.signedAt ?? 100,
      expires_at: o.expiresAt ?? 200,
    };
    return envelope(
      ENVELOPE_SCHEMAS.multihopDirectoryV3,
      JSON.stringify(body),
      o.signers ?? [holders.server],
    );
  }

  return { node, mint, keys };
}
