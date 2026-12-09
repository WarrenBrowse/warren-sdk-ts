import { createHash } from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  statSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { defaultV3MarkStorePath, fileV3MarkStore } from '../src/index.js';

const marksDir = () => mkdtempSync(join(tmpdir(), 'warren-v3-marks-'));

describe('fileV3MarkStore', () => {
  it('keeps the marked routes across a restart, a sorted list 0600 in a 0700 directory', () => {
    const dir = marksDir();
    const path = join(dir, 'warren', 'v3-marks', 'api.json');
    fileV3MarkStore(path).storeRoutes(['/v3/tokens/keys']);
    fileV3MarkStore(path).storeRoutes(['/v3/exits', '/v3/tokens/keys']);

    expect(fileV3MarkStore(path).loadRoutes()).toEqual(['/v3/exits', '/v3/tokens/keys']);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(['/v3/exits', '/v3/tokens/keys']);
    if (process.platform !== 'win32') {
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(statSync(join(dir, 'warren', 'v3-marks')).mode & 0o777).toBe(0o700);
    }
  });

  it('never drops a route the file holds, one another writer marked or one this build does not read', () => {
    const path = join(marksDir(), 'api.json');
    writeFileSync(path, JSON.stringify(['/v9/later', '/v3/browser-proxy/keys']));
    fileV3MarkStore(path).storeRoutes(['/v3/exits']);
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([
      '/v3/browser-proxy/keys',
      '/v3/exits',
      '/v9/later',
    ]);
  });

  it('writes through a side file of its own, never one another writer left', () => {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    mkdirSync(`${path}.partial`);
    fileV3MarkStore(path).storeRoutes(['/v3/exits']);
    expect(fileV3MarkStore(path).loadRoutes()).toEqual(['/v3/exits']);
    expect(readdirSync(dir).sort()).toEqual(['api.json', 'api.json.partial']);
  });

  it('reads a missing or unreadable file as no mark, and only the paths of a list', () => {
    const path = join(marksDir(), 'api.json');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([]);
    writeFileSync(path, 'not json');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([]);
    writeFileSync(path, '{"routes":["/v3/exits"]}');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([]);
    writeFileSync(path, '[7,"/v3/exits"]');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual(['/v3/exits']);
  });

  it('defaults to one file per API beside the anchor store', () => {
    const name = (api: string) =>
      `${createHash('sha256').update(api).digest('hex').slice(0, 16)}.json`;
    expect(defaultV3MarkStorePath('https://api.example.com', {}, '/home/u')).toBe(
      join('/home/u', '.config', 'warren', 'v3-marks', name('https://api.example.com')),
    );
    expect(
      defaultV3MarkStorePath('https://api.example.com', { WARREN_ANCHOR_STORE: '/x/a.json' }, '/h'),
    ).toBe(join('/x', 'v3-marks', name('https://api.example.com')));
    expect(defaultV3MarkStorePath('https://a.example', {}, '/h')).not.toBe(
      defaultV3MarkStorePath('https://b.example', {}, '/h'),
    );
  });
});
