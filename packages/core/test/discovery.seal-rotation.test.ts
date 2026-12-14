import { ed25519 } from '@noble/curves/ed25519';
import { bytesToHex, concatBytes } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  KEM_SUITE_FROZEN_CLASSICAL,
  KEM_SUITE_FROZEN_HYBRID,
  type TypedKey,
  type VerifiedExit,
  applySealRotations,
  encodeSealRotation,
  sealRotationSigningPayload,
} from '../src/index.js';

/**
 * warren-contract `seal_rotation::apply_seal_rotations`, mirrored: an exit
 * seals to the keys its node key certifies, and to nothing a statement can
 * slip past that rule.
 */
const NOW = 1_800_000_000;
const EXIT = new Uint8Array(16).fill(0x3e);
const ROTATED = new Uint8Array(32).fill(0x71);
const EK_LEN = KEM_SUITE_FROZEN_HYBRID.publicKeyLen - KEM_SUITE_FROZEN_CLASSICAL.publicKeyLen;
const NODE_SEED = new Uint8Array(32).fill(0x19);

function exit(pq: boolean): VerifiedExit {
  return {
    exitIdHex: bytesToHex(EXIT),
    exitEd25519PubkeyHex: bytesToHex(ed25519.getPublicKey(NODE_SEED)),
    exitX25519PubkeyHex: '0d'.repeat(32),
    endpoint: '198.51.100.7:443',
    country: 'NL',
    city: 'Amsterdam',
    weight: 1,
    dnsDisabled: false,
    ...(pq ? { exitMlkem768PubkeyHex: '0e'.repeat(EK_LEN) } : {}),
  };
}

const classical = (key: Uint8Array): TypedKey => ({
  id: KEM_SUITE_FROZEN_CLASSICAL.id,
  publicKey: key,
});

const hybrid = (ek: number, x25519: Uint8Array): TypedKey => ({
  id: KEM_SUITE_FROZEN_HYBRID.id,
  publicKey: concatBytes(new Uint8Array(EK_LEN).fill(ek), x25519),
});

function statement(signerSeed: Uint8Array, nodeId: Uint8Array, sealKeys: TypedKey[]): Uint8Array {
  const body = { nodeId, sealKeys, notBefore: NOW - 60, notAfter: NOW + 3600 };
  const signature = ed25519.sign(sealRotationSigningPayload(body), signerSeed);
  return encodeSealRotation({ statement: body, signature });
}

const pqStatement = () => statement(NODE_SEED, EXIT, [hybrid(0x72, ROTATED), classical(ROTATED)]);

describe('applySealRotations', () => {
  it('seals an exit to the keys its node key certifies', () => {
    const { exits, moved } = applySealRotations([exit(true)], [pqStatement()], NOW);

    expect(moved).toBe(1);
    expect(exits[0]!.exitX25519PubkeyHex).toBe(bytesToHex(ROTATED));
    expect(exits[0]!.exitMlkem768PubkeyHex).toBe('72'.repeat(EK_LEN));
  });

  it('moves nothing on a statement signed by another key', () => {
    const forged = statement(new Uint8Array(32).fill(0x20), EXIT, [classical(ROTATED)]);

    const { exits, moved } = applySealRotations([exit(false)], [forged], NOW);

    expect(moved).toBe(0);
    expect(exits[0]!.exitX25519PubkeyHex).toBe('0d'.repeat(32));
  });

  it('moves nothing on a statement for another exit', () => {
    const other = statement(NODE_SEED, new Uint8Array(16).fill(0x01), [classical(ROTATED)]);

    expect(applySealRotations([exit(false)], [other], NOW).moved).toBe(0);
  });

  it('moves nothing on a statement past its window', () => {
    const { exits, moved } = applySealRotations([exit(true)], [pqStatement()], NOW + 7200);

    expect(moved).toBe(0);
    expect(exits[0]!.exitX25519PubkeyHex).toBe('0d'.repeat(32));
  });

  it('never takes the post-quantum seal away with a classical statement', () => {
    const classicalOnly = statement(NODE_SEED, EXIT, [classical(ROTATED)]);

    const { exits, moved } = applySealRotations([exit(true)], [classicalOnly], NOW);

    expect(moved).toBe(0);
    expect(exits[0]!.exitMlkem768PubkeyHex).toBe('0e'.repeat(EK_LEN));
  });

  it('applies a classical statement to a classical exit', () => {
    const classicalOnly = statement(NODE_SEED, EXIT, [classical(ROTATED)]);

    const { exits, moved } = applySealRotations([exit(false)], [classicalOnly], NOW);

    expect(moved).toBe(1);
    expect(exits[0]!.exitX25519PubkeyHex).toBe(bytesToHex(ROTATED));
    expect(exits[0]!.exitMlkem768PubkeyHex).toBeUndefined();
  });

  it('moves nothing when the hybrid key carries another classical half', () => {
    const split = statement(NODE_SEED, EXIT, [
      hybrid(0x72, new Uint8Array(32).fill(0x55)),
      classical(ROTATED),
    ]);

    expect(applySealRotations([exit(true)], [split], NOW).moved).toBe(0);
  });

  it('skips unreadable bytes and applies the next statement', () => {
    const { moved } = applySealRotations(
      [exit(true)],
      [new Uint8Array(7).fill(0xff), pqStatement()],
      NOW,
    );

    expect(moved).toBe(1);
  });
});
