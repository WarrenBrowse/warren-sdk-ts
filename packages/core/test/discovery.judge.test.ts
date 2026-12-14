import { describe, expect, it } from 'vitest';
import {
  type Candidacy,
  ListJudge,
  type NodeMarks,
  type Relay,
  STALE_MARK_MAX_AGE_SECS,
  type VerifiedExit,
  type VerifiedRelayList,
  judgeRelayList,
  mayDial,
  servesAReturn,
} from '../src/index.js';

// The cases of warren-contract's `ListJudge` tests (warren-discovery,
// candidacy.rs), replayed on the TypeScript port: the two must give the same
// verdict for the same directory, list and age.

const LIVE: NodeMarks = { active: true, weight: 100, stale: false };
const DEAD: NodeMarks = { active: true, weight: 100, stale: true };
const DRAINED: NodeMarks = { active: false, weight: 100, stale: false };
const PARKED: NodeMarks = { active: true, weight: 0, stale: false };

const key = (k: number): string => k.toString(16).padStart(2, '0').repeat(32);

/** A judge over a directory of `n` nodes keyed 1..=n, the list carrying
 * `listed` of them with their marks. */
function judge(
  n: number,
  listed: ReadonlyArray<readonly [number, NodeMarks]>,
  age: number,
  expired: boolean,
): ListJudge {
  const directory = Array.from({ length: n }, (_, i) => key(i + 1));
  return new ListJudge(
    directory,
    listed.map(([k, marks]) => [key(k), marks] as const),
    age,
    expired,
  );
}

describe('ListJudge (contract port)', () => {
  it('withdraws one dead exit among live ones in a young list', () => {
    const held = judge(
      2,
      [
        [1, LIVE],
        [2, DEAD],
      ],
      30,
      false,
    );
    expect(held.candidacy(key(2))).toBe<Candidacy>('withdrawn');
    expect(held.candidacy(key(1))).toBe<Candidacy>('candidate');
  });

  it('believes no stale mark when every node is stale', () => {
    // The API stopped recording heartbeats: the marks say nothing about the exits.
    const held = judge(
      3,
      [
        [1, DEAD],
        [2, DEAD],
        [3, DRAINED],
      ],
      30,
      false,
    );
    expect(held.candidacy(key(1))).toBe<Candidacy>('unknown');
    expect(mayDial(held.candidacy(key(1)))).toBe(true);
  });

  it('lets a stale mark lapse with the API stale window', () => {
    const young = judge(
      2,
      [
        [1, LIVE],
        [2, DEAD],
      ],
      STALE_MARK_MAX_AGE_SECS - 1,
      false,
    );
    expect(young.candidacy(key(2))).toBe<Candidacy>('withdrawn');
    const old = judge(
      2,
      [
        [1, LIVE],
        [2, DEAD],
      ],
      STALE_MARK_MAX_AGE_SECS,
      false,
    );
    expect(old.candidacy(key(2))).toBe<Candidacy>('unknown');
  });

  it('believes the marks while at least half the weighted fleet is fresh', () => {
    expect(
      judge(
        4,
        [
          [1, LIVE],
          [2, LIVE],
          [3, DEAD],
          [4, DEAD],
        ],
        30,
        false,
      ).candidacy(key(3)),
    ).toBe<Candidacy>('withdrawn');
    expect(
      judge(
        3,
        [
          [1, LIVE],
          [2, DEAD],
          [3, DEAD],
        ],
        30,
        false,
      ).candidacy(key(2)),
    ).toBe<Candidacy>('unknown');
    expect(
      judge(
        5,
        [
          [1, LIVE],
          [2, DEAD],
          [3, DEAD],
          [4, DRAINED],
          [5, PARKED],
        ],
        30,
        false,
      ).candidacy(key(2)),
    ).toBe<Candidacy>('unknown');
    expect(
      judge(
        4,
        [
          [1, LIVE],
          [2, DEAD],
          [3, DRAINED],
          [4, DRAINED],
        ],
        30,
        false,
      ).candidacy(key(2)),
    ).toBe<Candidacy>('withdrawn');
  });

  it('believes no stale mark in a list of unknown age', () => {
    const held = judge(
      3,
      [
        [1, LIVE],
        [2, LIVE],
        [3, DEAD],
      ],
      Number.POSITIVE_INFINITY,
      false,
    );
    expect(held.candidacy(key(3))).toBe<Candidacy>('unknown');
  });

  it('keeps an exit dead for an hour withdrawn once the list drops it', () => {
    const stale = judge(
      3,
      [
        [1, LIVE],
        [2, LIVE],
        [3, DEAD],
      ],
      30,
      false,
    );
    expect(stale.candidacy(key(3))).toBe<Candidacy>('withdrawn');
    const dropped = judge(
      3,
      [
        [1, LIVE],
        [2, LIVE],
      ],
      30,
      false,
    );
    expect(dropped.candidacy(key(3))).toBe<Candidacy>('withdrawn');
    expect(dropped.candidacy(key(1))).toBe<Candidacy>('candidate');
  });

  it('withdraws no exit when an API stall dropped the fleet', () => {
    const allGone = judge(3, [], 30, false);
    expect(allGone.candidacy(key(1))).toBe<Candidacy>('unknown');
    expect(mayDial(allGone.candidacy(key(1)))).toBe(true);
    const oneLetThrough = judge(3, [[1, LIVE]], 30, false);
    expect(oneLetThrough.candidacy(key(2))).toBe<Candidacy>('unknown');
  });

  it('keeps an evicted exit withdrawn while the API is blocked, past expiry too', () => {
    const cases: ReadonlyArray<readonly [number, boolean]> = [
      [30, false],
      [3_600, false],
      [Number.POSITIVE_INFINITY, false],
      [90_000, true],
    ];
    for (const [age, expired] of cases) {
      const held = judge(
        4,
        [
          [1, LIVE],
          [2, LIVE],
          [3, LIVE],
        ],
        age,
        expired,
      );
      expect(mayDial(held.candidacy(key(4))), `age ${age}, expired ${expired}`).toBe(false);
    }
  });

  it('lets a stale mark lapse and an absence not', () => {
    const held = judge(
      4,
      [
        [1, LIVE],
        [2, LIVE],
        [3, DEAD],
      ],
      STALE_MARK_MAX_AGE_SECS,
      false,
    );
    const marked = held.candidacy(key(3));
    expect(marked).toBe<Candidacy>('unknown');
    expect(mayDial(marked)).toBe(true);
    expect(servesAReturn(marked)).toBe(false);
    expect(held.candidacy(key(4))).toBe<Candidacy>('withdrawn');
  });

  it('leaves a drained node out of the fleet and counts an absent one', () => {
    expect(
      judge(
        4,
        [
          [1, LIVE],
          [3, DRAINED],
          [4, DRAINED],
        ],
        30,
        false,
      ).candidacy(key(2)),
    ).toBe<Candidacy>('withdrawn');
    expect(judge(3, [[1, LIVE]], 30, false).candidacy(key(2))).toBe<Candidacy>('unknown');
  });

  it('counts a node the directory names twice once', () => {
    const held = new ListJudge([key(1), key(2), key(2)], [[key(1), LIVE]], 30, false);
    expect(held.candidacy(key(2))).toBe<Candidacy>('withdrawn');
  });

  it('never dials a key the directory does not name', () => {
    const held = judge(
      2,
      [
        [1, LIVE],
        [2, LIVE],
        [9, LIVE],
      ],
      30,
      false,
    );
    expect(held.candidacy(key(9))).toBe<Candidacy>('withdrawn');
  });

  it('withdraws nothing a list past its expiry lists', () => {
    const held = judge(
      2,
      [
        [1, LIVE],
        [2, DRAINED],
      ],
      90_000,
      true,
    );
    expect(held.candidacy(key(2))).toBe<Candidacy>('candidate');
  });

  it('withdraws a drain or a zero weight whatever the stale marks', () => {
    for (const age of [30, Number.POSITIVE_INFINITY]) {
      const held = judge(
        3,
        [
          [1, LIVE],
          [2, DRAINED],
          [3, PARKED],
        ],
        age,
        false,
      );
      expect(held.candidacy(key(2))).toBe<Candidacy>('withdrawn');
      expect(held.candidacy(key(3))).toBe<Candidacy>('withdrawn');
      expect(held.candidacy(key(1))).toBe<Candidacy>('candidate');
    }
  });

  it('serves a return only for a candidate', () => {
    expect(servesAReturn('candidate')).toBe(true);
    expect(servesAReturn('unknown')).toBe(false);
    expect(servesAReturn('withdrawn')).toBe(false);
  });

  it('matches keys whatever their hex case', () => {
    const held = new ListJudge(['AB'.repeat(32)], [['ab'.repeat(32), LIVE]], 30, false);
    expect(held.candidacy('Ab'.repeat(32))).toBe<Candidacy>('candidate');
  });
});

describe('judgeRelayList', () => {
  const exit = (k: number) => ({ exitEd25519PubkeyHex: key(k) }) as unknown as VerifiedExit;
  const relay = (k: number, active: boolean) =>
    ({ endpointIdHex: key(k), active, weight: 100 }) as unknown as Relay;

  it('judges a verified list over the directory, an exit it dropped withdrawn', () => {
    const list = {
      relays: [relay(1, true), relay(2, false)],
      expiresAt: 2_000,
    } as unknown as VerifiedRelayList;

    const held = judgeRelayList([exit(1), exit(2), exit(3)], list, 0, 1_000);

    expect(held.candidacy(key(1))).toBe<Candidacy>('candidate');
    expect(held.candidacy(key(2))).toBe<Candidacy>('withdrawn');
    expect(held.candidacy(key(3))).toBe<Candidacy>('withdrawn');
  });

  it('withdraws an exit the signed list names as evicted, past its expiry too', () => {
    const list = {
      relays: [relay(1, true), relay(2, true)],
      expiresAt: 2_000,
      evictedKeysHex: [key(2)],
    } as unknown as VerifiedRelayList;

    const held = judgeRelayList([exit(1), exit(2)], list, 0, 2_000);

    expect(held.candidacy(key(2))).toBe<Candidacy>('withdrawn');
    expect(held.candidacy(key(1))).toBe<Candidacy>('candidate');
  });

  it('withdraws nothing a list past its expiry carries', () => {
    const list = {
      relays: [relay(1, true), relay(2, false)],
      expiresAt: 2_000,
    } as unknown as VerifiedRelayList;

    expect(judgeRelayList([exit(1), exit(2)], list, 0, 2_000).candidacy(key(2))).toBe<Candidacy>(
      'candidate',
    );
  });
});
