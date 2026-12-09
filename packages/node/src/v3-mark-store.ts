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
 * synced, renamed over it, its directory synced), 0600 in a 0700 directory,
 * as the other stores.
 *
 * A file that cannot be read, does not parse, is empty or holds anything but
 * a list of route paths heals to every route marked: it is rewritten whole
 * as {@link V3_ALL_ROUTES_MARKED} and one warning is emitted, naming no path
 * and quoting nothing the file held. No mark it held can then be lost, and
 * the client starts; it reads `/v3` only once its channel's API serves it, so
 * a `404` refused on every `/v3` route never strands it.
 */

import { createHash, randomBytes } from 'node:crypto';
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  statSync,
  unlinkSync,
  writeSync,
} from 'node:fs';
import { homedir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { type V3MarkStore, V3_ALL_ROUTES_MARKED, parseV3Marks } from '@warrenbrowse/sdk-core';
import { defaultAnchorStorePath } from './anchor-store.js';

/**
 * How many times one store writes the file while another process keeps
 * renaming a list without its routes over it: a store reads the file again
 * after each write and writes the union again while a route of its own is
 * missing. Writers of this build take the lock beside the file; a writer
 * that does not (a build before it, or one that waited the lock out) can
 * still land a rename after that check. The route lost on disk stays marked
 * in the writer's memory, and the next verified `/v3` document of a
 * restarted process marks it again, as `fileGenerationStore` settles a
 * floor. A build before the all mark that opened on a healthy list reads the
 * all mark as no route and may write its list over it: a residual no new
 * build can close.
 */
const MAX_WRITES = 8;

/** The one warning a heal emits: no path, no stored byte. */
export const V3_MARKS_HEALED_WARNING =
  'the /v3 marks file could not be read and now marks every /v3 route: a 404 on any of them is refused';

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

/**
 * Thrown by {@link fileV3MarkStore} when the directory of its file takes no
 * new file: the marks would last for the process only, and a restarted
 * client would take a forged `404` for a route the API does not serve. The
 * refusal names the file by its base name only.
 */
export class WarrenV3MarkStoreError extends Error {
  /** A configuration error, as the native SDK reports a refused state directory. */
  readonly code = 'config';
  /** The base name of the marks file. */
  readonly file: string;

  constructor(file: string) {
    super(`the /v3 marks file (${file}) cannot be written`);
    this.name = 'WarrenV3MarkStoreError';
    this.file = file;
  }
}

/** What the file at `path` holds: its routes (none when it is missing), the all mark, or damage. */
function readMarks(path: string): { routes: string[] } | 'all' | 'damaged' {
  let text: string;
  try {
    text = readFileSync(path, 'utf8');
  } catch (error) {
    return (error as NodeJS.ErrnoException).code === 'ENOENT' ? { routes: [] } : 'damaged';
  }
  try {
    return parseV3Marks(JSON.parse(text));
  } catch {
    return 'damaged';
  }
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

/** How long a lock beside the file may stand before it counts as one a dead writer left. */
const LOCK_STALE_MS = 60_000;

/** How many times a write waits 10 ms for the lock before it writes without it. */
const LOCK_TRIES = 100;

/**
 * Runs `run` holding `<path>.lock`, created new, so writers on this file
 * read, merge and write one at a time, and a heal never lands between
 * another writer's read and its rename. A lock a minute old is one a dead
 * writer left and is cleared; a lock that cannot be taken within a second
 * does not hold the write back, as the native SDK's anchor store does.
 */
function locked<T>(path: string, run: () => T): T {
  const lock = `${path}.lock`;
  let held = false;
  for (let attempt = 0; attempt < LOCK_TRIES && !held; attempt++) {
    try {
      closeSync(openSync(lock, 'wx', 0o600));
      held = true;
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== 'EEXIST') break;
      try {
        if (Date.now() - statSync(lock).mtimeMs > LOCK_STALE_MS) {
          unlinkSync(lock);
          continue;
        }
      } catch {
        // Released meanwhile: the next attempt takes it.
        continue;
      }
      Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, 10);
    }
  }
  try {
    return run();
  } finally {
    if (held) {
      try {
        unlinkSync(lock);
      } catch {
        // Cleared as stale by another writer: nothing of ours is left.
      }
    }
  }
}

/** Writes `value` whole over `path`: a side file, synced, renamed over it, its directory synced. */
function writeWhole(path: string, value: unknown): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const partial = sideFile(path);
  const fd = openSync(partial, 'wx', 0o600);
  try {
    try {
      writeSync(fd, JSON.stringify(value));
      fsyncSync(fd);
    } finally {
      closeSync(fd);
    }
    renameSync(partial, path);
  } catch (error) {
    try {
      unlinkSync(partial);
    } catch {
      // A side file left behind is no mark; the next write uses its own.
    }
    throw error;
  }
  try {
    const dir = openSync(dirname(path), 'r');
    try {
      fsyncSync(dir);
    } finally {
      closeSync(dir);
    }
  } catch {
    // A platform that cannot sync a directory (Windows) keeps the rename.
  }
}

/** Options of {@link fileV3MarkStore}. */
export interface FileV3MarkStoreOptions {
  /** Receives the one warning of a heal; `process.emitWarning` by default. */
  warn?: (message: string) => void;
}

/**
 * A {@link V3MarkStore} over one JSON file, the sorted list of the marked
 * routes. A missing file holds no mark; a file that cannot be used heals to
 * every route marked, at open or at a later read.
 *
 * The marks read here hold for the process: a later read adds what the file
 * holds to them, and a write carries them.
 * @throws {WarrenV3MarkStoreError} when the directory, created 0700 when
 *   missing, takes no new file.
 */
export function fileV3MarkStore(
  path: string,
  options: FileV3MarkStoreOptions = {},
): V3MarkStore & { allRoutesMarked(): boolean } {
  const warn =
    options.warn ??
    ((message: string) => process.emitWarning(message, { code: 'WARREN_V3_MARKS_HEALED' }));
  if (!takesNewFile(path)) throw new WarrenV3MarkStoreError(basename(path));
  let held: string[] = [];
  let all = false;
  /**
   * Takes what the file holds, healing damage to every route marked, under
   * the lock unless the caller holds it. Once every route is marked the file
   * is read no more, so a store heals once.
   */
  const take = (onDisk: ReturnType<typeof readMarks>, holdingLock = false): void => {
    if (onDisk === 'damaged') {
      all = true;
      const rewrite = () => writeWhole(path, V3_ALL_ROUTES_MARKED);
      try {
        if (holdingLock) rewrite();
        else locked(path, rewrite);
      } catch {
        // The all mark holds in memory; the next open heals the file again.
      }
      warn(V3_MARKS_HEALED_WARNING);
    } else if (onDisk === 'all') {
      all = true;
    } else {
      held = [...new Set([...held, ...onDisk.routes])].sort();
    }
  };
  take(readMarks(path));
  return {
    loadRoutes(): readonly string[] {
      if (!all) take(readMarks(path));
      return held;
    },
    storeRoutes(routes: readonly string[]): void {
      for (let pass = 0; pass < MAX_WRITES && !all; pass++) {
        // The read, the merge and the write run under the lock: another
        // writer's heal lands before the read or after the rename.
        const settled = locked(path, () => {
          const onDisk = readMarks(path);
          if (typeof onDisk !== 'object') {
            take(onDisk, true);
            return true;
          }
          held = [...new Set([...onDisk.routes, ...held, ...routes])].sort();
          if (held.every((route) => onDisk.routes.includes(route))) return true;
          writeWhole(path, held);
          return false;
        });
        if (settled) return;
      }
    },
    allRoutesMarked: () => all,
  };
}
