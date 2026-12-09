import { bytesToHex, hexToBytes, utf8ToBytes } from '@noble/hashes/utils';
import {
  PolicyRow,
  SIG_POLICY_HYBRID,
  SIG_POLICY_HYBRID_WITH_HASH_ANCHOR,
  SIG_SUITE_ANCHOR,
  SIG_SUITE_FROZEN_FORMATS,
  SIG_SUITE_OPERATOR_HASH_ANCHOR,
} from '../crypto/sig-registry.js';
import { decodePublicKey } from '../crypto/signature.js';
import type { TrustAnchorKey } from '../crypto/sigset.js';
import {
  type SuccessionRefusal,
  TrustAnchor,
  WarrenSuccessionError,
} from '../crypto/succession.js';
import {
  ANCHOR_GENERATION_BY_CHANNEL,
  ANCHOR_ROUTE_NAMES,
  type AnchorName,
  type ProductChannel,
  type SigSuiteRole,
  anchorKeysFor,
  anchorSubject,
} from '../product.js';
import type { EnvelopeTrust } from './envelope.js';

/**
 * The anchors of the routes whose signature is a set (plan rules R5 and
 * R13): the keys a build ships for its channel at the shipped generation,
 * the rows their documents and their successions are held to, and the
 * follower that moves an anchor along its published succession chain, as
 * warren-contract `AnchorTable::trust_anchor`, `object_row`,
 * `succession_row` and `follow`.
 */

const SUITE_OF_ROLE: Readonly<Record<SigSuiteRole, number>> = Object.freeze({
  FROZEN_FORMATS: SIG_SUITE_FROZEN_FORMATS.id,
  ANCHOR: SIG_SUITE_ANCHOR.id,
  OPERATOR_HASH_ANCHOR: SIG_SUITE_OPERATOR_HASH_ANCHOR.id,
});

/** The row a document of an anchor is verified under: policy `0x0002`, the anchor suite. */
export const ANCHOR_OBJECT_ROW: PolicyRow = PolicyRow.of(
  SIG_POLICY_HYBRID,
  [SIG_SUITE_ANCHOR.id],
  [SIG_SUITE_ANCHOR.id],
);

/**
 * The row a succession statement of an anchor is verified under: policy
 * `0x0003`, the anchor suite and the hash-based key together, so a stolen or
 * broken composite key cannot name its own successor.
 */
export const ANCHOR_SUCCESSION_ROW: PolicyRow = PolicyRow.of(
  SIG_POLICY_HYBRID_WITH_HASH_ANCHOR,
  [SIG_SUITE_ANCHOR.id],
  [SIG_SUITE_ANCHOR.id, SIG_SUITE_OPERATOR_HASH_ANCHOR.id],
);

/** The path of the succession chain of `anchor`. */
export function anchorSuccessionPath(anchor: AnchorName): string {
  return `/v3/anchors/${ANCHOR_ROUTE_NAMES[anchor]}/succession`;
}

/**
 * The anchor a build of `channel` ships for `anchor`: its current keys at the
 * shipped generation. `null` when the table holds no current key that signs
 * objects (an unprovisioned channel, or one with only its legacy keys): no
 * document of a set verifies under it, and the caller reads the legacy route.
 */
export function shippedAnchor(channel: ProductChannel, anchor: AnchorName): TrustAnchor | null {
  const keys: TrustAnchorKey[] = anchorKeysFor(channel, anchor)
    .filter((k) => k.status === 'current')
    .map((k) => ({
      key: decodePublicKey(SUITE_OF_ROLE[k.suite], hexToBytes(k.publicKeyHex)),
      purpose: k.purpose,
    }));
  if (!keys.some((k) => k.purpose === 'objects')) return null;
  return new TrustAnchor(
    utf8ToBytes(anchorSubject(channel, anchor)),
    ANCHOR_GENERATION_BY_CHANNEL[channel][anchor],
    keys,
  );
}

/**
 * Persists the succession statements an anchor followed past its shipped
 * generation, oldest first, in hex. They hold no secret: each one is public
 * and signed by the generation it replaces, so a store is replayed from the
 * shipped anchor at start and can never take it anywhere a server could not.
 */
export interface AnchorStore {
  /** The statements stored for `subject`, if any. */
  loadStatements(subject: string): readonly string[] | undefined;
  /** Records the statements that took `subject` to its newest generation. */
  storeStatements(subject: string, statementsHex: readonly string[]): void;
}

/** Process-memory {@link AnchorStore}: a reached anchor holds only within one run. */
export class InMemoryAnchorStore implements AnchorStore {
  private readonly statements = new Map<string, readonly string[]>();

  loadStatements(subject: string): readonly string[] | undefined {
    return this.statements.get(subject);
  }

  storeStatements(subject: string, statementsHex: readonly string[]): void {
    this.statements.set(subject, [...statementsHex]);
  }
}

/**
 * Persists the `/v3` routes that served a verified document: the sorted list
 * of their paths, public and secret-free. A marked route only rises: once
 * the server served a verified `/v3` document there, a later `404` on it is
 * a refusal instead of a fallback to the legacy route, since only a party
 * able to break the transport can turn that answer into a `404`. One store
 * per API: each API publishes its own routes.
 *
 * A store that cannot be read heals to every route marked
 * ({@link allRoutesMarked}): no mark it held can be lost, and a client that
 * reads `/v3` only once its channel's API serves it is never stranded.
 */
export interface V3MarkStore {
  /** The routes stored, if any. */
  loadRoutes(): readonly string[] | undefined;
  /**
   * Records `routes`, the sorted list of every route marked so far. A store
   * that marks every route keeps that form: a mark changes nothing in it.
   */
  storeRoutes(routes: readonly string[]): void;
  /**
   * Whether the store marks every `/v3` document route ({@link markedByAll}),
   * read after {@link loadRoutes}. A store without it marks only its routes.
   */
  allRoutesMarked?(): boolean;
}

/**
 * The persisted form of every route marked, in place of the list of route
 * paths a healthy store holds, the same in every Warren client. An object,
 * so every list-only reader of the builds before it (warren-sdk-rs db07d63,
 * sdk-ts 669a3f8, the extension at 33ec201) refuses it, which is closed:
 * none reads it as one harmless unknown route.
 */
export const V3_ALL_ROUTES_MARKED: Readonly<{ all_routes_marked: true }> = Object.freeze({
  all_routes_marked: true,
});

/**
 * The stored marks `value` holds: a list of route paths, the
 * {@link V3_ALL_ROUTES_MARKED} object (`'all'`), or anything else
 * (`'damaged'`), which a store heals to every route marked.
 */
export function parseV3Marks(value: unknown): { routes: string[] } | 'all' | 'damaged' {
  if (Array.isArray(value)) {
    return value.every((route) => typeof route === 'string') ? { routes: [...value] } : 'damaged';
  }
  if (typeof value === 'object' && value !== null) {
    const keys = Object.keys(value);
    return keys.length === 1 &&
      keys[0] === 'all_routes_marked' &&
      (value as { all_routes_marked: unknown }).all_routes_marked === true
      ? 'all'
      : 'damaged';
  }
  return 'damaged';
}

/**
 * Whether the all mark covers `path`: every `/v3` document route, never a
 * succession route under `/v3/anchors/`, which is never marked.
 */
export function markedByAll(path: string): boolean {
  return path.startsWith('/v3/') && !path.startsWith('/v3/anchors/');
}

/** Process-memory {@link V3MarkStore}: a mark holds only within one run. */
export class InMemoryV3MarkStore implements V3MarkStore {
  private routes: readonly string[] | undefined;
  private all = false;

  loadRoutes(): readonly string[] | undefined {
    return this.routes;
  }

  storeRoutes(routes: readonly string[]): void {
    if (this.all) return;
    this.routes = [...routes];
  }

  allRoutesMarked(): boolean {
    return this.all;
  }

  /** Marks every `/v3` document route, as a store that cannot be read heals. */
  markAllRoutes(): void {
    this.all = true;
  }
}

/** What one pass over a chain did. */
export interface FollowOutcome {
  /** The anchor reached a newer generation. */
  readonly advanced: boolean;
  /** The generation held after the pass. */
  readonly generation: number;
  /** The first statement refused, other than one at or below the held generation. */
  readonly refusal?: SuccessionRefusal;
}

/**
 * One anchor and the succession statements that moved it. The held
 * generation only ever rises: a statement at or below it is skipped, so a
 * shorter or older chain served later changes nothing, and the first other
 * refusal stops the pass with the anchor where it was.
 */
export class AnchorFollower {
  private readonly held: TrustAnchor;
  private readonly applied: string[] = [];
  /** The subject, the key of the store. */
  readonly subject: string;

  /**
   * Starts from `shipped` and replays what `store` holds for its subject.
   */
  constructor(
    shipped: TrustAnchor,
    private readonly store: AnchorStore = new InMemoryAnchorStore(),
  ) {
    this.held = shipped.clone();
    this.subject = new TextDecoder().decode(shipped.subject);
    const stored = store.loadStatements(this.subject);
    if (stored !== undefined) this.apply(stored);
  }

  /** The follower of the anchor `channel` ships, or `null` as {@link shippedAnchor}. */
  static shipped(
    channel: ProductChannel,
    anchor: AnchorName,
    store?: AnchorStore,
  ): AnchorFollower | null {
    const shipped = shippedAnchor(channel, anchor);
    return shipped === null ? null : new AnchorFollower(shipped, store);
  }

  /** The generation held. */
  get generation(): number {
    return this.held.generation;
  }

  /** The trust a document of this anchor is verified under, at the generation held. */
  trust(): EnvelopeTrust {
    return { anchor: this.held.clone(), row: ANCHOR_OBJECT_ROW };
  }

  /**
   * Replays `statementsHex` (a published chain, oldest first) from the
   * generation held, and persists the statements once the anchor advanced.
   * A store that cannot be written keeps the anchor advanced in memory: the
   * next start follows the published chain again.
   */
  follow(statementsHex: readonly string[]): FollowOutcome {
    const outcome = this.apply(statementsHex);
    if (outcome.advanced) {
      try {
        this.store.storeStatements(this.subject, this.applied);
      } catch {
        // Nothing of the store's error (a path, a user name) goes further.
      }
    }
    return outcome;
  }

  private apply(statementsHex: readonly string[]): FollowOutcome {
    const start = this.held.generation;
    let refusal: SuccessionRefusal | undefined;
    for (const hex of statementsHex) {
      let signed: Uint8Array;
      try {
        signed = hexToBytes(hex);
      } catch {
        refusal = 'malformed';
        break;
      }
      try {
        this.held.apply(ANCHOR_SUCCESSION_ROW, signed);
        this.applied.push(bytesToHex(signed));
      } catch (e) {
        if (!(e instanceof WarrenSuccessionError)) throw e;
        if (e.refusal === 'stale_generation') continue;
        refusal = e.refusal;
        break;
      }
    }
    return {
      advanced: this.held.generation > start,
      generation: this.held.generation,
      ...(refusal !== undefined ? { refusal } : {}),
    };
  }
}
