/**
 * File-backed {@link AnchorStore} for the Node SDK: the succession statements
 * that took each anchor past the generation the build ships, kept beside the
 * token store under `~/.config/warren` so a restarted process starts from the
 * newest generation it verified instead of the shipped one.
 *
 * The statements are public and signed by the generation each replaces; the
 * SDK replays them from the shipped anchor at start, so a file that was
 * edited can only hold the anchor where its valid prefix leads. The file is
 * written whole (a side file renamed over it), 0600 in a 0700 directory, as
 * the other stores.
 */

import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { AnchorStore } from '@warrenbrowse/sdk-core';

/**
 * Default anchor store path: `$WARREN_ANCHOR_STORE` when set, else
 * `~/.config/warren/anchors.json`, beside the default token store.
 */
export function defaultAnchorStorePath(
  env: Record<string, string | undefined> = process.env,
  home: string = homedir(),
): string {
  return env.WARREN_ANCHOR_STORE ?? join(home, '.config', 'warren', 'anchors.json');
}

function readAll(path: string): Record<string, unknown> {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return typeof parsed === 'object' && parsed !== null && !Array.isArray(parsed)
      ? (parsed as Record<string, unknown>)
      : {};
  } catch {
    // Missing or unreadable: the anchors start from the shipped generation.
    return {};
  }
}

/** An {@link AnchorStore} over one JSON file, `{subject: [statement hex, ...]}`. */
export function fileAnchorStore(path: string = defaultAnchorStorePath()): AnchorStore {
  return {
    loadStatements(subject: string): readonly string[] | undefined {
      const all = readAll(path);
      const statements = Object.hasOwn(all, subject) ? all[subject] : undefined;
      return Array.isArray(statements) && statements.every((s) => typeof s === 'string')
        ? statements
        : undefined;
    },
    storeStatements(subject: string, statementsHex: readonly string[]): void {
      const all = readAll(path);
      all[subject] = [...statementsHex];
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      // A side file of this write alone, created exclusively: two hosts
      // over one state directory never write through each other's, nor
      // through anything already at that name.
      const partial = `${path}.${process.pid}.${randomBytes(8).toString('hex')}.partial`;
      writeFileSync(partial, JSON.stringify(all), { mode: 0o600, flag: 'wx' });
      renameSync(partial, path);
    },
  };
}
