/**
 * The `TokenSuite` registry of the engine (`warrenguard-suite`), mirrored in
 * one place and replayed against `vectors/token_suite_v1.json`. A suite id is
 * the Privacy Pass token type on the wire (the first two bytes of every
 * challenge and token, and the `token_type` of `GET /v1/tokens/keys`); the
 * modulus size and every token length are read from here.
 */

/** One anonymous-token suite of the registry. */
export interface TokenSuite {
  /** The registry id, which is the token type on the wire. */
  readonly id: number;
  /** The stable text id (lowercase with underscores). */
  readonly textId: string;
  /** The primitive families the suite rests on, by text id. */
  readonly families: readonly string[];
  /** Size in bits of the issuer's modulus. */
  readonly modulusBits: number;
  /** Length in bytes of the authenticator, a blinded request and a blind signature. */
  readonly authenticatorLen: number;
  /** Length in bytes of a whole token. */
  readonly tokenLen: number;
}

/** `token_type || nonce || challenge_digest || token_key_id` (RFC 9578 section 2.2). */
const TOKEN_INPUT_LEN = 2 + 32 + 32 + 32;

/**
 * The suite every Warren issuer mints under, named by role (the engine's
 * `TokenSuite::ISSUED`): the token layout of `edge/token.ts` is this suite's.
 * It is `0x0002`, RSABSSA-SHA384-PSS-Deterministic (RFC 9474) with a 2048-bit
 * modulus.
 */
export const TOKEN_SUITE_ISSUED: TokenSuite = Object.freeze({
  id: 0x0002,
  textId: 'rsabssa_sha384_pss_deterministic_2048',
  families: Object.freeze(['integer_factorization']),
  modulusBits: 2048,
  authenticatorLen: 2048 / 8,
  tokenLen: TOKEN_INPUT_LEN + 2048 / 8,
});

/** Every implemented suite, in id order. */
export const TOKEN_SUITES: readonly TokenSuite[] = Object.freeze([TOKEN_SUITE_ISSUED]);

/**
 * The suite a token type names, `undefined` for a type outside the registry
 * or reserved (`0x0001`, the IANA VOPRF type no Warren implementation reads).
 * A reader refuses such a type; it never falls back to a default.
 */
export function tokenSuiteForType(tokenType: number): TokenSuite | undefined {
  return TOKEN_SUITES.find((suite) => suite.id === tokenType);
}
