import type { Family } from './sig-registry.js';

/**
 * The `KemSuite` registry of the engine (`warrenguard-suite`), mirrored in one
 * place and replayed against `vectors/kem_suite_v1.json`: the id every
 * implementation knows a seal suite by, ordered by strength (a higher id is a
 * stronger suite), its families and its lengths (plan rules R6 and R12). A
 * reserved id names no implemented suite and is refused like an unknown one.
 */

/** One seal suite of the registry. */
export interface KemSuite {
  readonly id: number;
  readonly textId: string;
  readonly families: readonly Family[];
  readonly publicKeyLen: number;
  readonly ciphertextLen: number;
  /** The multi-hop frame version byte this suite seals with. */
  readonly frameVersion: number;
}

function kemSuite(entry: KemSuite): KemSuite {
  return Object.freeze({ ...entry, families: Object.freeze([...entry.families]) });
}

const CLASSICAL = kemSuite({
  id: 0x0001,
  textId: 'hpke_x25519_sha256_chacha20poly1305',
  families: ['curve25519'],
  publicKeyLen: 32,
  ciphertextLen: 32,
  frameVersion: 1,
});
const HYBRID = kemSuite({
  id: 0x0002,
  textId: 'xwing_sha256_chacha20poly1305',
  families: ['module_lattices', 'curve25519'],
  publicKeyLen: 1184 + 32,
  ciphertextLen: 1088 + 32,
  frameVersion: 2,
});

/** Every implemented suite, weakest first. */
export const KEM_SUITES: readonly KemSuite[] = Object.freeze([CLASSICAL, HYBRID]);

/** The strongest suite this build implements. */
export const KEM_SUITE_STRONGEST: KemSuite = HYBRID;
/** The floor a client seals at when it configures none. */
export const KEM_SUITE_DEFAULT_FLOOR: KemSuite = HYBRID;
/** The suite of the `/v1` frozen seal key (the exit descriptor's classical key). */
export const KEM_SUITE_FROZEN_CLASSICAL: KemSuite = CLASSICAL;
/** The suite of the `/v2` frozen seal key (the descriptor's post-quantum half and its classical key). */
export const KEM_SUITE_FROZEN_HYBRID: KemSuite = HYBRID;

/** The suite of a registry id, `undefined` for an unknown or reserved one. */
export function kemSuiteById(id: number): KemSuite | undefined {
  return KEM_SUITES.find((s) => s.id === id);
}
