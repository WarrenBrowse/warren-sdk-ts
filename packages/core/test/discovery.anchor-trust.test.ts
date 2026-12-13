import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { bytesToHex } from '@noble/hashes/utils';
import { describe, expect, it } from 'vitest';
import {
  ANCHOR_GENERATION_BY_CHANNEL,
  ANCHOR_OBJECT_ROW,
  ANCHOR_SUCCESSION_ROW,
  AnchorFollower,
  InMemoryAnchorStore,
  SIG_SUITE_ANCHOR,
  SIG_SUITE_OPERATOR_HASH_ANCHOR,
  anchorKeysFor,
  anchorSubject,
  anchorSuccessionPath,
  shippedAnchor,
} from '../src/index.js';
import { type VectorAnchor, type VectorRow, anchorOf, rowOf } from './fixtures/sig-vectors.js';

/**
 * The anchors of the `/v3` routes: the ones a channel ships, and the
 * follower that moves one along its succession chain, replayed on the
 * statements of `vectors/succession_v1.json`.
 */
const corpus = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/succession_v1.json', import.meta.url)),
    'utf8',
  ),
) as {
  signed_statements: Record<string, string>;
  cases: {
    name: string;
    start: VectorAnchor;
    row: VectorRow;
    chain: string[];
  }[];
};

const chainCase = corpus.cases.find(
  (c) => c.name === 'a_three_generation_chain_replays_to_the_current_key_set',
);
if (chainCase === undefined) throw new Error('the corpus has its three-generation chain');
const statement = (name: string): string => {
  const hex = corpus.signed_statements[name];
  if (hex === undefined) throw new Error(`no statement ${name}`);
  return hex;
};
const [st1, st2, st3] = ['st1', 'st2', 'st3'].map(statement) as [string, string, string];

describe('shipped anchors', () => {
  it('ships every anchor at the generation the contract table ships', () => {
    // warren-contract `Environment::anchor_table` builds every table at generation 1.
    expect(ANCHOR_GENERATION_BY_CHANNEL).toEqual({
      prod: { server: 1, multihopRoot: 1 },
      beta: { server: 1, multihopRoot: 1 },
    });
  });

  it('holds the current keys of beta at the shipped generation, under its subject', () => {
    for (const name of ['server', 'multihopRoot'] as const) {
      const anchor = shippedAnchor('beta', name);
      if (anchor === null) throw new Error(`beta ships its ${name} anchor`);
      expect(anchor.generation).toBe(1);
      expect(new TextDecoder().decode(anchor.subject)).toBe(anchorSubject('beta', name));
      const current = anchorKeysFor('beta', name).filter((k) => k.status === 'current');
      expect(anchor.keys.map((k) => [k.purpose, bytesToHex(k.key.bytes)])).toEqual(
        current.map((k) => [k.purpose, k.publicKeyHex]),
      );
      expect(anchor.keys.some((k) => k.key.alg === SIG_SUITE_ANCHOR.id)).toBe(true);
    }
    expect(anchorSubject('beta', 'multihopRoot')).toBe('warren/beta/multihop_root');
    expect(anchorSuccessionPath('multihopRoot')).toBe('/v3/anchors/multihop_root/succession');
  });

  it('holds the current keys of prod under its own subject, apart from beta', () => {
    for (const name of ['server', 'multihopRoot'] as const) {
      const prod = shippedAnchor('prod', name);
      const beta = shippedAnchor('beta', name);
      if (prod === null || beta === null) throw new Error(`each channel ships its ${name} anchor`);
      expect(prod.generation).toBe(1);
      expect(new TextDecoder().decode(prod.subject)).toBe(anchorSubject('prod', name));
      const keys = (anchor: typeof prod) => anchor.keys.map((k) => bytesToHex(k.key.bytes));
      expect(keys(prod).some((key) => keys(beta).includes(key))).toBe(false);
    }
    expect(AnchorFollower.shipped('prod', 'multihopRoot')).not.toBeNull();
  });

  it('holds documents and successions to the contract rows', () => {
    // warren-contract `AnchorTable::object_row` and `succession_row`.
    expect(ANCHOR_OBJECT_ROW.policy.textId).toBe('hybrid');
    expect(ANCHOR_OBJECT_ROW.accepted).toEqual([SIG_SUITE_ANCHOR.id]);
    expect(ANCHOR_SUCCESSION_ROW.policy.textId).toBe('hybrid_with_hash_anchor');
    expect(ANCHOR_SUCCESSION_ROW.offered).toEqual([SIG_SUITE_ANCHOR.id]);
    expect(ANCHOR_SUCCESSION_ROW.accepted).toEqual([
      SIG_SUITE_ANCHOR.id,
      SIG_SUITE_OPERATOR_HASH_ANCHOR.id,
    ]);
    expect(rowOf(chainCase.row).policy).toBe(ANCHOR_SUCCESSION_ROW.policy);
  });
});

describe('AnchorFollower', () => {
  const start = () => anchorOf(chainCase.start);
  const subject = new TextDecoder().decode(start().subject);
  expect(subject).toBe('warren/test-anchor');

  it('follows a chain to its newest generation and persists the statements', () => {
    const store = new InMemoryAnchorStore();
    const follower = new AnchorFollower(start(), store);
    expect(follower.follow([st1, st2, st3])).toEqual({
      advanced: true,
      generation: 3,
    });
    expect(store.loadStatements(subject)).toEqual([st1, st2, st3]);
  });

  it('skips what it already holds and refuses a shorter chain served later', () => {
    const store = new InMemoryAnchorStore();
    const follower = new AnchorFollower(start(), store);
    follower.follow([st1, st2]);
    expect(follower.follow([st1])).toEqual({ advanced: false, generation: 2 });
    expect(follower.follow([])).toEqual({ advanced: false, generation: 2 });
    expect(follower.follow([st1, st2, st3])).toEqual({
      advanced: true,
      generation: 3,
    });
    expect(store.loadStatements(subject)).toEqual([st1, st2, st3]);
  });

  it('stops at the first refusal and keeps what it reached', () => {
    const follower = new AnchorFollower(start());
    // `tampered` names generation 1 again: held already, skipped. `st3` skips one.
    const outcome = follower.follow([st1, statement('tampered'), st3, st2]);
    expect(outcome).toEqual({
      advanced: true,
      generation: 1,
      refusal: 'generation_gap',
    });
  });

  it('keeps the anchor it reached when its store cannot be written', () => {
    const failing = {
      loadStatements: () => undefined,
      storeStatements: () => {
        throw new Error('EROFS: read-only file system, open /home/someone/anchors.json');
      },
    };
    const follower = new AnchorFollower(start(), failing);
    expect(follower.follow([st1, st2])).toEqual({ advanced: true, generation: 2 });
    expect(follower.generation).toBe(2);
  });

  it('restores the persisted anchor, and a store cannot take it past what is signed', () => {
    const store = new InMemoryAnchorStore();
    new AnchorFollower(start(), store).follow([st1, st2]);
    expect(new AnchorFollower(start(), store).generation).toBe(2);
    const forged = new InMemoryAnchorStore();
    forged.storeStatements(subject, [statement('st1_signed_by_successor'), st2]);
    expect(new AnchorFollower(start(), forged).generation).toBe(0);
  });
});
