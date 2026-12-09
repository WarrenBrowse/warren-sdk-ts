import { mkdirSync, mkdtempSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { fileGenerationStore } from '../src/index.js';

describe('fileGenerationStore', () => {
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
