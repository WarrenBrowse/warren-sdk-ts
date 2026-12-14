import { readFileSync } from 'node:fs';
import { fileURLToPath } from 'node:url';
import { describe, expect, it } from 'vitest';
import {
  type Candidacy,
  ListJudge,
  STALE_MARK_MAX_AGE_SECS,
  mayDial,
  servesAReturn,
} from '../src/index.js';

// The shared golden vector of warren-contract's ListJudge
// (`warren-vectors/list_judge_v2.json`, the v1 cases plus the exits a signed
// list names as evicted), replayed on the TypeScript port: the verdict for
// every key of every case, and what each verdict lets a selection do. The file's `list_version_cases` (ListVersion ordering) are not replayed:
// no TypeScript consumer replaces a list it holds by version; each read is
// judged on its own, behind a generation floor that refuses an older
// generation (`acceptSignedRelayList` with a `generationStore`).

interface ListEntry {
  key_hex: string;
  active: boolean;
  weight: number;
  stale: boolean;
}

interface JudgeCase {
  name: string;
  directory_keys_hex: string[];
  list: ListEntry[];
  list_age_secs: number | null;
  list_expired: boolean;
  expect: { key_hex: string; candidacy: Candidacy }[];
  /** The exits the signed list names as evicted. */
  evicted_keys_hex?: string[];
  /** `upper`: hand the list's keys to the port upper-case. */
  spell_list_keys?: 'lower' | 'upper';
}

interface JudgeFile {
  schema: string;
  stale_mark_max_age_secs: number;
  candidacy_semantics: Record<Candidacy, { may_dial: boolean; serves_a_return: boolean }>;
  cases: JudgeCase[];
}

const file: JudgeFile = JSON.parse(
  readFileSync(
    fileURLToPath(new URL('../../../vectors/list_judge_v2.json', import.meta.url)),
    'utf8',
  ),
);

describe('list_judge_v2.json', () => {
  it('is the schema and the stale window this port implements', () => {
    expect(file.schema).toBe('list_judge/v2');
    expect(file.stale_mark_max_age_secs).toBe(STALE_MARK_MAX_AGE_SECS);
  });

  it('says what each verdict lets a selection do, as mayDial and servesAReturn do', () => {
    for (const [candidacy, semantics] of Object.entries(file.candidacy_semantics)) {
      expect(mayDial(candidacy as Candidacy), candidacy).toBe(semantics.may_dial);
      expect(servesAReturn(candidacy as Candidacy), candidacy).toBe(semantics.serves_a_return);
    }
  });

  it.each(file.cases.map((c) => [c.name, c] as const))('%s', (_name, c) => {
    const judge = new ListJudge(
      c.directory_keys_hex,
      c.list.map(
        (entry) =>
          [
            c.spell_list_keys === 'upper' ? entry.key_hex.toUpperCase() : entry.key_hex,
            { active: entry.active, weight: entry.weight, stale: entry.stale },
          ] as const,
      ),
      c.list_age_secs ?? Number.POSITIVE_INFINITY,
      c.list_expired,
    ).withEvicted(c.evicted_keys_hex ?? []);
    for (const asked of c.expect) {
      expect(judge.candidacy(asked.key_hex), asked.key_hex.slice(0, 2)).toBe(asked.candidacy);
    }
  });
});
