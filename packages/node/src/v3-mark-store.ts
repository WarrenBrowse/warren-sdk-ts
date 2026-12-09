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
 * A file that exists but cannot be read or does not parse refuses the store
 * at open and is left as it is, as the native SDK's anchor store refuses it.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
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

const REASON_TEXT = {
  read: 'cannot be read',
  parse: 'does not parse',
  write: 'cannot be written',
} as const;

/**
 * Thrown by {@link fileV3MarkStore} when its file exists and cannot be used,
 * or its directory takes no new file: read as no mark, or kept for the
 * process only, it would turn every sticky `/v3` route back into one that
 * falls back on a `404`. The file is left as it is, for its owner to repair
 * or remove, so the refusal names it, by its base name only.
 */
export class WarrenV3MarkStoreError extends Error {
  /** A configuration error, as the native SDK reports a refused state directory. */
  readonly code = 'config';
  /** The base name of the marks file. */
  readonly file: string;
  /**
   * `read`: the file exists but cannot be read; `parse`: it is not a list of
   * route paths; `write`: its directory takes no new file, so the marks would
   * last for the process only.
   */
  readonly reason: 'read' | 'parse' | 'write';

  constructor(file: string, reason: 'read' | 'parse' | 'write') {
    super(`the /v3 marks file (${file}) ${REASON_TEXT[reason]}`);
    this.name = 'WarrenV3MarkStoreError';
    this.file = file;
    this.reason = reason;
  }
}

/**
 * The routes the file at `path` holds, none when it is missing; the reason
 * it is refused when it exists and cannot be read (`read`) or is not a JSON
 * list of strings (`parse`).
 */
function readRoutes(path: string): string[] | 'read' | 'parse' {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? [] : 'read';
  }
  let parsed: unknown;
  try {
    parsed = JSON.parse(text);
  } catch {
    return 'parse';
  }
  return Array.isArray(parsed) && parsed.every((route) => typeof route === 'string')
    ? parsed
    : 'parse';
}

/** The routes the file at `path` holds now, none when it cannot be used. */
function routesOnDisk(path: string): string[] {
  const read = readRoutes(path);
  return Array.isArray(read) ? read : [];
}

/** A side file of this writer's own beside `path`, never one another writer left. */
function sideFile(path: string): string {
  return `${path}.${process.pid}.${randomBytes(8).toString('hex')}.partial`;
}

/**
 * Whether the directory of `path` takes the side file every write renames
 * over it, and lets it be removed, created 0700 when missing: as the native
 * SDK's anchor store probes its own at open.
 */
function takesNewFile(path: string): boolean {
  const probe = sideFile(path);
  try {
    mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
    closeSync(openSync(probe, 'wx', 0o600));
    unlinkSync(probe);
    return true;
  } catch {
    return false;
  }
}

function writeRoutes(path: string, routes: readonly string[]): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const partial = sideFile(path);
  const fd = openSync(partial, 'wx', 0o600);
  try {
    writeSync(fd, JSON.stringify(routes));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(partial, path);
}

/**
 * A {@link V3MarkStore} over one JSON file, the sorted list of the marked
 * routes. A missing file holds no mark.
 *
 * The marks read here hold for the process, also when the file is damaged
 * later: a later read adds what the file holds to them (a file that cannot
 * be read then adds nothing), and a write carries them.
 * @throws {WarrenV3MarkStoreError} when the file exists but cannot be read,
 *   or is not a JSON list of strings (the file is left as it is), or when its
 *   directory, created 0700 when missing, takes no new file.
 */
export function fileV3MarkStore(path: string): V3MarkStore {
  const opened = readRoutes(path);
  if (!Array.isArray(opened)) throw new WarrenV3MarkStoreError(basename(path), opened);
  if (!takesNewFile(path)) throw new WarrenV3MarkStoreError(basename(path), 'write');
  let held: string[] = [...new Set(opened)].sort();
  return {
    loadRoutes(): readonly string[] {
      held = [...new Set([...held, ...routesOnDisk(path)])].sort();
      return held;
    },
    storeRoutes(routes: readonly string[]): void {
      for (let pass = 0; pass < MAX_WRITES; pass++) {
        const onDisk = routesOnDisk(path);
        held = [...new Set([...onDisk, ...held, ...routes])].sort();
        if (held.every((route) => onDisk.includes(route))) return;
        writeRoutes(path, held);
      }
    },
  };
}
