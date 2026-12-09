/**
 * File-backed {@link GenerationStore} for the Node SDK: the anti-rollback
 * floor of one signed document, kept beside the anchor store so a restarted
 * process refuses an older document it already moved past, instead of
 * starting from no floor. One file per document: each counts its own
 * generations. Written whole (a side file, synced, renamed over it), 0600 in
 * a 0700 directory, as the other stores.
 */

import { randomBytes } from 'node:crypto';
import {
  closeSync,
  fsyncSync,
  mkdirSync,
  openSync,
  readFileSync,
  renameSync,
  writeSync,
} from 'node:fs';
import { dirname } from 'node:path';
import type { GenerationStore } from '@warrenbrowse/sdk-core';

/**
 * How many times one store writes the file while another process keeps
 * landing a lower floor over it: each pass ends with the file at least at
 * the floor of whichever process wrote last, so the writers settle on the
 * highest in a few passes.
 */
const MAX_WRITES = 8;

function readFloor(path: string): number {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    const floor = (parsed as { floor?: unknown } | null)?.floor;
    return typeof floor === 'number' && Number.isSafeInteger(floor) && floor > 0 ? floor : 0;
  } catch {
    // Missing or unreadable: no floor yet. A floor that bricked every list
    // until someone deleted the file would cost more than the expiry-bounded
    // replay it would stop, as the extension's own floor decides.
    return 0;
  }
}

function writeFloor(path: string, generation: number): void {
  mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
  const partial = `${path}.${process.pid}.${randomBytes(8).toString('hex')}.partial`;
  const fd = openSync(partial, 'wx', 0o600);
  try {
    writeSync(fd, JSON.stringify({ floor: generation }));
    fsyncSync(fd);
  } finally {
    closeSync(fd);
  }
  renameSync(partial, path);
}

/**
 * A {@link GenerationStore} over one JSON file, `{"floor": N}`, that only
 * ever rises: a store checks the file again after each write, so another
 * process that read the same floor and renamed a lower one over it is
 * written over in turn.
 */
export function fileGenerationStore(path: string): GenerationStore {
  return {
    loadFloor: () => readFloor(path),
    storeFloor(generation: number): void {
      for (let pass = 0; pass < MAX_WRITES && readFloor(path) < generation; pass++) {
        writeFloor(path, generation);
      }
    },
  };
}
