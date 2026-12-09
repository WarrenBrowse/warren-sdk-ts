/**
 * The signature registries of the engine (`warrenguard-suite`: `SigAlg`,
 * `Family`, `SigPolicy`, `PolicyRow`), mirrored in one place and replayed
 * against `vectors/sig_suite_v1.json`. Every other module reaches a suite by
 * its role or its registry id and reads its lengths and families from here
 * (plan rules R1, R11, R12 and R14).
 */

/** A mathematical family a suite rests on. */
export type Family =
  | 'curve25519'
  | 'module_lattices'
  | 'p384'
  | 'hash_functions'
  | 'integer_factorization';

/** Whether a family falls to a quantum computer. */
export type FamilyClass = 'classical' | 'post_quantum';

/** The class of every family. */
export const FAMILY_CLASS: Readonly<Record<Family, FamilyClass>> = Object.freeze({
  curve25519: 'classical',
  module_lattices: 'post_quantum',
  p384: 'classical',
  hash_functions: 'post_quantum',
  integer_factorization: 'classical',
});

/** One signature suite of the registry. */
export interface SigSuite {
  /** The registry id, the number binary frames carry. */
  readonly id: number;
  /** The stable text id, the name JSON carries. */
  readonly textId: string;
  /** The families the suite rests on. */
  readonly families: readonly Family[];
  readonly publicKeyLen: number;
  /** Exact unless {@link fixedSignatureLen} is false. */
  readonly maxSignatureLen: number;
  readonly fixedSignatureLen: boolean;
  /** Length of the key material a holder's labelled derivation draws. */
  readonly keyMaterialLen: number;
  /** The RFC 10073 label, for a composite. */
  readonly compositeLabel?: string;
}

function suite(entry: SigSuite): SigSuite {
  return Object.freeze({ ...entry, families: Object.freeze([...entry.families]) });
}

const ED25519_LEGACY = suite({
  id: 0x0001,
  textId: 'ed25519_legacy',
  families: ['curve25519'],
  publicKeyLen: 32,
  maxSignatureLen: 64,
  fixedSignatureLen: true,
  keyMaterialLen: 32,
});
const MLDSA65_ED25519 = suite({
  id: 0x0002,
  textId: 'mldsa65_ed25519_sha512',
  families: ['module_lattices', 'curve25519'],
  publicKeyLen: 1952 + 32,
  maxSignatureLen: 3309 + 64,
  fixedSignatureLen: true,
  keyMaterialLen: 32 + 32,
  compositeLabel: 'COMPSIG-MLDSA65-Ed25519-SHA512',
});
const MLDSA87_ECDSA_P384 = suite({
  id: 0x0003,
  textId: 'mldsa87_ecdsa_p384_sha512',
  families: ['module_lattices', 'p384'],
  publicKeyLen: 2592 + 97,
  maxSignatureLen: 4627 + 104,
  fixedSignatureLen: false,
  keyMaterialLen: 32 + 56,
  compositeLabel: 'COMPSIG-MLDSA87-ECDSA-P384-SHA512',
});
const SLH_DSA_SHA2_256S = suite({
  id: 0x0004,
  textId: 'slh_dsa_sha2_256s',
  families: ['hash_functions'],
  publicKeyLen: 64,
  maxSignatureLen: 29792,
  fixedSignatureLen: true,
  keyMaterialLen: 3 * 32,
});
const SLH_DSA_SHA2_192S = suite({
  id: 0x0005,
  textId: 'slh_dsa_sha2_192s',
  families: ['hash_functions'],
  publicKeyLen: 48,
  maxSignatureLen: 16224,
  fixedSignatureLen: true,
  keyMaterialLen: 3 * 24,
});

/** Every suite, in id order. */
export const SIG_SUITES: readonly SigSuite[] = Object.freeze([
  ED25519_LEGACY,
  MLDSA65_ED25519,
  MLDSA87_ECDSA_P384,
  SLH_DSA_SHA2_256S,
  SLH_DSA_SHA2_192S,
]);

/** The suite every trust anchor and server signer signs its objects under. */
export const SIG_SUITE_ANCHOR: SigSuite = MLDSA87_ECDSA_P384;
/** The suite of keys derived from a wallet phrase, and of node identities. */
export const SIG_SUITE_WALLET: SigSuite = MLDSA65_ED25519;
/** The rule of the frozen formats that carry no suite id. */
export const SIG_SUITE_FROZEN_FORMATS: SigSuite = ED25519_LEGACY;
/** The hash-based key an operator anchor keeps for its successions only. */
export const SIG_SUITE_OPERATOR_HASH_ANCHOR: SigSuite = SLH_DSA_SHA2_256S;
/** The hash-based key an account derives for its successions only. */
export const SIG_SUITE_ACCOUNT_HASH_ANCHOR: SigSuite = SLH_DSA_SHA2_192S;

/** The suite of a registry id, `undefined` for one this build does not know. */
export function sigSuiteById(id: number): SigSuite | undefined {
  return SIG_SUITES.find((s) => s.id === id);
}

/**
 * The suite of a text id, `undefined` for an unknown or empty one: a reader
 * takes no suite by default (plan rule R18).
 */
export function sigSuiteByTextId(textId: string): SigSuite | undefined {
  return SIG_SUITES.find((s) => s.textId === textId);
}

/** A requirement of a policy clause: one named family, or any family of a class. */
export type Requirement = { readonly family: Family } | { readonly class: FamilyClass };

/** The text of a requirement, as a refusal names it: `family:<id>` or `class:<id>`. */
export function requirementText(requirement: Requirement): string {
  return 'family' in requirement ? `family:${requirement.family}` : `class:${requirement.class}`;
}

/** Whether `families` meet `requirement`. */
export function requirementMetBy(requirement: Requirement, families: readonly Family[]): boolean {
  if ('family' in requirement) return families.includes(requirement.family);
  return families.some((f) => FAMILY_CLASS[f] === requirement.class);
}

/** One signature policy of the registry: clauses that must each be met. */
export interface SigPolicy {
  readonly id: number;
  readonly textId: string;
  readonly clauses: readonly (readonly Requirement[])[];
}

const HYBRID_CLAUSE: readonly Requirement[] = Object.freeze([
  Object.freeze({ class: 'post_quantum' as const }),
  Object.freeze({ class: 'classical' as const }),
]);

/** Policy 0x0001: the frozen formats only. */
export const SIG_POLICY_FROZEN_LEGACY: SigPolicy = Object.freeze({
  id: 0x0001,
  textId: 'curve25519_legacy',
  clauses: Object.freeze([Object.freeze([Object.freeze({ family: 'curve25519' as const })])]),
});
/** Policy 0x0002: one signature covering a post-quantum and a classical family. */
export const SIG_POLICY_HYBRID: SigPolicy = Object.freeze({
  id: 0x0002,
  textId: 'hybrid',
  clauses: Object.freeze([HYBRID_CLAUSE]),
});
/** Policy 0x0003: the hybrid clause and the hash-function family (successions). */
export const SIG_POLICY_HYBRID_WITH_HASH_ANCHOR: SigPolicy = Object.freeze({
  id: 0x0003,
  textId: 'hybrid_with_hash_anchor',
  clauses: Object.freeze([
    HYBRID_CLAUSE,
    Object.freeze([Object.freeze({ family: 'hash_functions' as const })]),
  ]),
});

/** Every policy, in id order. */
export const SIG_POLICIES: readonly SigPolicy[] = Object.freeze([
  SIG_POLICY_FROZEN_LEGACY,
  SIG_POLICY_HYBRID,
  SIG_POLICY_HYBRID_WITH_HASH_ANCHOR,
]);

/** The policy of a registry id, `undefined` for one this build does not know. */
export function sigPolicyById(id: number): SigPolicy | undefined {
  return SIG_POLICIES.find((p) => p.id === id);
}

/** A policy row or a registry text this build refuses. */
export class WarrenPolicyError extends Error {
  constructor(message: string) {
    super(message);
    this.name = 'WarrenPolicyError';
  }
}

const FAMILIES = Object.keys(FAMILY_CLASS) as Family[];

/**
 * A policy row of one role (plan rule R14): the policy, the suites a new key
 * may be registered under, the suites a verifier accepts, and the families
 * retired. A suite counts only for its families still in service.
 */
export class PolicyRow {
  private constructor(
    readonly policy: SigPolicy,
    readonly offered: readonly number[],
    readonly accepted: readonly number[],
    readonly retired: readonly Family[],
  ) {}

  /**
   * A row. @throws {WarrenPolicyError} for the legacy policy, legal only in
   * the frozen formats, and for a row offering a suite it does not accept.
   */
  static of(
    policy: SigPolicy,
    offered: readonly number[],
    accepted: readonly number[],
    retired: readonly Family[] = [],
  ): PolicyRow {
    if (policy.id === SIG_POLICY_FROZEN_LEGACY.id) {
      throw new WarrenPolicyError('the legacy policy is legal only inside the frozen formats');
    }
    if (offered.some((id) => !accepted.includes(id))) {
      throw new WarrenPolicyError('a policy row offers a suite it does not accept');
    }
    return new PolicyRow(policy, [...offered], [...accepted], [...retired]);
  }

  /** The row of a frozen format, the only place the legacy policy lives. */
  static frozenLegacy(accepted: readonly number[]): PolicyRow {
    return new PolicyRow(SIG_POLICY_FROZEN_LEGACY, [], [...accepted], []);
  }

  /**
   * A row from text ids, as the vectors and a signed policy carry it. A suite
   * or family this build does not know is left out; an empty field refuses.
   * @throws {WarrenPolicyError}
   */
  static fromTextIds(
    policy: string,
    offered: readonly string[],
    accepted: readonly string[],
    retired: readonly string[],
  ): PolicyRow {
    const named = SIG_POLICIES.find((p) => p.textId === policy);
    if (named === undefined) throw new WarrenPolicyError('a policy this build does not know');
    const suites = (texts: readonly string[]): number[] => {
      const out: number[] = [];
      for (const text of texts) {
        if (text === '') throw new WarrenPolicyError('an empty suite field');
        const found = sigSuiteByTextId(text);
        if (found !== undefined) out.push(found.id);
      }
      return out;
    };
    const families: Family[] = [];
    for (const text of retired) {
      if (text === '') throw new WarrenPolicyError('an empty family field');
      const family = FAMILIES.find((f) => f === text);
      if (family !== undefined) families.push(family);
    }
    return PolicyRow.of(named, suites(offered), suites(accepted), families);
  }

  offers(id: number): boolean {
    return this.offered.includes(id);
  }

  accepts(id: number): boolean {
    return this.accepted.includes(id);
  }

  retires(family: Family): boolean {
    return this.retired.includes(family);
  }

  /** The families `id` still counts for under this row. */
  familiesInService(id: number): Family[] {
    return (sigSuiteById(id)?.families ?? []).filter((f) => !this.retires(f));
  }
}
