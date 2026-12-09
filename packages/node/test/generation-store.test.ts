import { mkdirSync, mkdtempSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import { fileGenerationStore } from '../src/index.js';

/** A write another process lands right after this one's next rename, if any. */
const race = vi.hoisted(() => ({ after: undefined as (() => void) | undefined }));
vi.mock('node:fs', async (original) => {
  const fs = await original<typeof import('node:fs')>();
  return {
    ...fs,
    renameSync: (from: string, to: string) => {
      fs.renameSync(from, to);
      const after = race.after;
      race.after = undefined;
      after?.();
    },
  };
});

describe('fileGenerationStore', () => {
  it('writes again when another process lands a lower floor over its own', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-floor-'));
    const path = join(dir, 'floor.json');
    fileGenerationStore(path).storeFloor(5);
    // The other process read 5 too, and renames its 7 right after this 10.
    race.after = () => writeFileSync(path, JSON.stringify({ floor: 7 }));
    fileGenerationStore(path).storeFloor(10);
    expect(fileGenerationStore(path).loadFloor()).toBe(10);
  });

  it('keeps the highest generation across a restart, 0600 in a 0700 directory', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-floor-'));
    const path = join(dir, 'warren', 'relay-list-floor.json');
    fileGenerationStore(path).storeFloor(42);
    fileGenerationStore(path).storeFloor(7);

    expect(fileGenerationStore(path).loadFloor()).toBe(42);
    if (process.platform !== 'win32') {
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(statSync(join(dir, 'warren')).mode & 0o777).toBe(0o700);
    }
  });

  it('writes through a side file of its own, never one another writer left', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-floor-'));
    const path = join(dir, 'floor.json');
    mkdirSync(`${path}.partial`);
    fileGenerationStore(path).storeFloor(3);
    expect(fileGenerationStore(path).loadFloor()).toBe(3);
    expect(readdirSync(dir).sort()).toEqual(['floor.json', 'floor.json.partial']);
  });

  it('reads a missing, unreadable or malformed file as no floor', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-floor-'));
    const path = join(dir, 'floor.json');
    expect(fileGenerationStore(path).loadFloor()).toBe(0);
    for (const kept of ['not json', '{"floor":-1}', '{"floor":1.5}', '{"floor":"9"}', '[]']) {
      writeFileSync(path, kept);
      expect(fileGenerationStore(path).loadFloor()).toBe(0);
    }
  });
});
