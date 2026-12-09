import { mkdtempSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { fileV3MarkStore } from '../src/index.js';

/** Paths whose next rename is followed by another writer's list landing over it. */
const overwrittenOnce = new Map<string, string>();

vi.mock('node:fs', async (importOriginal) => {
  const fs = await importOriginal<typeof import('node:fs')>();
  return {
    ...fs,
    renameSync(from: string, to: string): void {
      fs.renameSync(from, to);
      const other = overwrittenOnce.get(to);
      if (other !== undefined) {
        overwrittenOnce.delete(to);
        fs.writeFileSync(to, other);
      }
    },
  };
});

describe('fileV3MarkStore beside another writer', () => {
  it('writes its routes again when another writer renamed a list without them over its own', () => {
    const path = join(mkdtempSync(join(tmpdir(), 'warren-v3-marks-')), 'api.json');
    writeFileSync(path, '[]');
    overwrittenOnce.set(path, JSON.stringify(['/v3/tokens/keys']));
    fileV3MarkStore(path).storeRoutes(['/v3/exits']);
    expect(fileV3MarkStore(path).loadRoutes()).toEqual(['/v3/exits', '/v3/tokens/keys']);
  });
});
