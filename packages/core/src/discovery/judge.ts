/**
 * The signed exit list judged over the signed multihop directory: what a
 * client may do with an exit. A port of warren-contract's `ListJudge`
 * (warren-discovery, `candidacy.rs`), which the Rust SDK and the desktop
 * daemon call; the two must give the same verdict for the same directory,
 * list and age, and the tests replay the contract's cases.
 *
 * The rule:
 * - a node listed drained or weighted to zero is withdrawn while the list's
 *   signature holds;
 * - a node listed stale is withdrawn while the list is younger than
 *   {@link STALE_MARK_MAX_AGE_SECS} and at least half the directory's fleet is
 *   listed fresh, and unknown otherwise;
 * - a node the directory names and the list does not carry (dead past the
 *   API's window, or evicted) is withdrawn while the list held shows at least
 *   half the fleet fresh, whatever its age and after its expiry too, so a
 *   party that blocks the API cannot make an evicted exit dialable by waiting.
 *   It is unknown only in the stall shape, a list in which most of the fleet
 *   is absent or stale, which only the signer can produce: a pinned client
 *   must not be walled by an API that stopped recording heartbeats.
 *
 * Unknown never moves a client: one with no session may dial it
 * ({@link mayDial}), one on a working fallback does not go back for it
 * ({@link servesAReturn}).
 *
 * The `/v1/exits` list this SDK verifies carries no stale mark (the API leaves
 * a node out of it once its heartbeat is 90 s old), so for that list absence
 * is the whole signal.
 */

import type { VerifiedExit } from './multihop.js';
import { type VerifiedRelayList, isExpired } from './relay.js';

/** Seconds a stale mark is believed after the list carrying it was read: the
 * API's own stale window. */
export const STALE_MARK_MAX_AGE_SECS = 600;

/** What the signed exit list says of one node, for selection. */
export interface NodeMarks {
  /** `false` while a rollout drains the node. */
  readonly active: boolean;
  /** Selection weight; zero parks the node. */
  readonly weight: number;
  /** The API stopped hearing the node's heartbeats (v11 only). */
  readonly stale: boolean;
}

/** What a selection may do with a node. */
export type Candidacy = 'candidate' | 'withdrawn' | 'unknown';

/** Whether a client WITH NO SESSION may dial the node. */
export function mayDial(candidacy: Candidacy): boolean {
  return candidacy !== 'withdrawn';
}

/** Whether the node counts as served for a client ON A FALLBACK to go back to
 * it: a candidate only. */
export function servesAReturn(candidacy: Candidacy): boolean {
  return candidacy === 'candidate';
}

type Listing = { readonly kind: 'listed'; readonly marks: NodeMarks } | { readonly kind: 'absent' };

const serves = (marks: NodeMarks): boolean => marks.active && marks.weight > 0;

/** At least half the fleet listed fresh: the fleet is the directory's nodes,
 * a drained or parked one left out and an absent one counted. */
function mostFleetFresh(listings: Iterable<Listing>): boolean {
  let fleet = 0;
  let fresh = 0;
  for (const listing of listings) {
    if (listing.kind === 'absent') {
      fleet += 1;
    } else if (serves(listing.marks)) {
      fleet += 1;
      if (!listing.marks.stale) fresh += 1;
    }
  }
  return fresh > 0 && fresh * 2 >= fleet;
}

/** The judge of one list over one directory, at one age. */
export class ListJudge {
  private readonly listings: Map<string, Listing>;
  private staleBelieved: boolean;
  private mostFleetFresh: boolean;
  private readonly listWithdraws: boolean;
  private readonly listYoung: boolean;

  /**
   * @param directoryKeys the hex Ed25519 keys of the nodes the signed directory
   *   names (a key named twice counts once; any case).
   * @param list each listed node's hex key and marks.
   * @param listAgeSecs seconds since the list was read from the API
   *   (`Infinity` when unknown, which believes no stale mark).
   * @param listExpired whether the list is past its signed expiry.
   */
  constructor(
    directoryKeys: Iterable<string>,
    list: Iterable<readonly [string, NodeMarks]>,
    listAgeSecs: number,
    listExpired: boolean,
  ) {
    const listed = new Map<string, NodeMarks>();
    for (const [key, marks] of list) listed.set(key.toLowerCase(), marks);
    this.listings = new Map();
    for (const key of directoryKeys) {
      const k = key.toLowerCase();
      const marks = listed.get(k);
      this.listings.set(k, marks === undefined ? { kind: 'absent' } : { kind: 'listed', marks });
    }
    this.listYoung = listAgeSecs < STALE_MARK_MAX_AGE_SECS;
    this.mostFleetFresh = mostFleetFresh(this.listings.values());
    this.staleBelieved = this.listYoung && this.mostFleetFresh;
    this.listWithdraws = !listExpired;
  }

  /**
   * This judge with the exits the signed list names as evicted (hex keys,
   * any case) withdrawn in every shape of the list, the stall shape and a
   * list past its expiry included, and left out of the fleet the fresh share
   * is counted over. Returns `this`.
   */
  withEvicted(evictedKeysHex: Iterable<string>): this {
    for (const key of evictedKeysHex) this.listings.delete(key.toLowerCase());
    this.mostFleetFresh = mostFleetFresh(this.listings.values());
    this.staleBelieved = this.listYoung && this.mostFleetFresh;
    return this;
  }

  /** What a selection may do with the node of `keyHex`. A key the directory
   * does not name has nothing to dial: withdrawn. */
  candidacy(keyHex: string): Candidacy {
    const listing = this.listings.get(keyHex.toLowerCase());
    if (listing === undefined) return 'withdrawn';
    if (listing.kind === 'absent') return this.mostFleetFresh ? 'withdrawn' : 'unknown';
    // A list past its signed expiry withdraws nothing it lists: the pin wins
    // over a list nobody can refresh.
    if (!this.listWithdraws) return 'candidate';
    const { marks } = listing;
    if (!serves(marks)) return 'withdrawn';
    if (!marks.stale) return 'candidate';
    return this.staleBelieved ? 'withdrawn' : 'unknown';
  }
}

/**
 * `list` (verified, carrying no stale mark on `/v1/exits`) judged over the
 * exits of the verified multihop `directory`, read `listAgeSecs` ago, at
 * `nowSecs` for its signed expiry.
 */
export function judgeRelayList(
  directory: readonly VerifiedExit[],
  list: VerifiedRelayList,
  listAgeSecs: number,
  nowSecs: number,
): ListJudge {
  return new ListJudge(
    directory.map((exit) => exit.exitEd25519PubkeyHex),
    list.relays.map(
      (relay) =>
        [
          relay.endpointIdHex,
          { active: relay.active, weight: relay.weight, stale: false },
        ] as const,
    ),
    listAgeSecs,
    isExpired(list, nowSecs),
  ).withEvicted(list.evictedKeysHex ?? []);
}
