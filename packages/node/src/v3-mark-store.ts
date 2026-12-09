/**
 * File-backed {@link V3MarkStore} for the Node SDK: the `/v3` routes of one
 * API that served a verified document, kept beside the anchor store so a
 * restarted process still refuses a `404` on them instead of reading their
 * legacy route. One file per API, since each publishes its own routes: a
 * mark of the beta API never refuses the answer of another one.
 *
 * The file is the sorted JSON list of the route paths, public and
 * secret-free. A mark only rises: a write keeps every route the file holds,
 * those this build does not read included. Written whole (a side file,
 * synced, renamed over it), 0600 in a 0700 directory, as the other stores.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { dirname, join } from 'node:path';
import type { V3MarkStore } from '@warrenbrowse/sdk-core';
import { defaultAnchorStorePath } from './anchor-store.js';

/**
 * How many times one store writes the file while another process keeps
 * renaming a list without its routes over it: a store reads the file again
 * after each write and writes the union again while a route of its own is
 * missing. Without a lock a rename can still land after that check (two
 * hosts marking two routes at once); the route lost on disk stays marked in
 * the writer's memory, and the next verified `/v3` document of a restarted
 * process marks it again, as `fileGenerationStore` settles a floor.
 */
const MAX_WRITES = 8;

/**
 * Default mark store path of the API at `apiBase`: a file named after it in
 * `v3-marks/`, beside the anchor store (`$WARREN_ANCHOR_STORE`, else
 * `~/.config/warren/anchors.json`).
 */
export function defaultV3MarkStorePath(
  apiBase: string,
  env: Record<string, string | undefined> = process.env,
  home: string = homedir(),
): string {
  return join(dirname(defaultAnchorStorePath(env, home)), 'v3-marks', v3MarkFileName(apiBase));
}

/** The file name of the marks of the API at `apiBase`. */
export function v3MarkFileName(apiBase: string): string {
  return `${createHash('sha256').update(apiBase).digest('hex').slice(0, 16)}.json`;
}

function readRoutes(path: string): string[] {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    return Array.isArray(parsed) ? parsed.filter((r): r is string => typeof r === 'string') : [];
  } catch {
    // Missing or unreadable: no mark, as a floor that cannot be read.
    return [];
  }
}

function writeRoutes(path: string, routes: readonly string[]): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const partial = `${path}.${process.pid}.${randomBytes(8).toString('hex')}.partial`;
  const fd = openSync(partial, 'wx', 0o600);
  try {
    writeSync(fd, JSON.stringify(routes));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(partial, path);
}

/** A {@link V3MarkStore} over one JSON file, the sorted list of the marked routes. */
export function fileV3MarkStore(path: string): V3MarkStore {
  return {
    loadRoutes: () => readRoutes(path),
    storeRoutes(routes: readonly string[]): void {
      for (let pass = 0; pass < MAX_WRITES; pass++) {
        const held = readRoutes(path);
        if (routes.every((route) => held.includes(route))) return;
        writeRoutes(path, [...new Set([...held, ...routes])].sort());
      }
    },
  };
}
