/**
 * File-backed {@link GenerationStore} for the Node SDK: the anti-rollback
 * floor of one signed document, kept beside the anchor store so a restarted
 * process refuses an older document it already moved past, instead of
 * starting from no floor. One file per document: each counts its own
 * generations. Written whole (a side file renamed over it), 0600 in a 0700
 * directory, as the other stores.
 */

import { randomBytes } from 'node:crypto';
import { mkdirSync, readFileSync, renameSync, writeFileSync } from 'node:fs';
import { dirname } from 'node:path';
import type { GenerationStore } from '@warrenbrowse/sdk-core';

function readFloor(path: string): number {
  try {
    const parsed: unknown = JSON.parse(readFileSync(path, 'utf8'));
    const floor = (parsed as { floor?: unknown } | null)?.floor;
    return typeof floor === 'number' && Number.isSafeInteger(floor) && floor > 0 ? floor : 0;
  } catch {
    // Missing or unreadable: no floor yet.
    return 0;
  }
}

/** A {@link GenerationStore} over one JSON file, `{"floor": N}`, that only ever rises. */
export function fileGenerationStore(path: string): GenerationStore {
  return {
    loadFloor: () => readFloor(path),
    storeFloor(generation: number): void {
      if (generation <= readFloor(path)) return;
      mkdirSync(dirname(path), { recursive: true, mode: 0o700 });
      const partial = `${path}.${process.pid}.${randomBytes(8).toString('hex')}.partial`;
      writeFileSync(partial, JSON.stringify({ floor: generation }), { mode: 0o600, flag: 'wx' });
      renameSync(partial, path);
    },
  };
}
