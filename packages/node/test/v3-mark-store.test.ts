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
import { WarrenV3MarkStoreError, defaultV3MarkStorePath, fileV3MarkStore } from '../src/index.js';

const marksDir = () => mkdtempSync(join(tmpdir(), 'warren-v3-marks-'));

/** What opening the store at `path` threw, `undefined` when it opened. */
function refusal(path: string): unknown {
  try {
    fileV3MarkStore(path);
  } catch (error) {
    return error;
  }
  return undefined;
}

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

  it('reads a missing file as no mark', () => {
    const path = join(marksDir(), 'api.json');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([]);
  });

  it.each([
    ['text', 'not json'],
    ['an object', '{"routes":["/v3/exits"]}'],
    ['a list holding a number', '[7,"/v3/exits"]'],
    ['null', 'null'],
  ])('refuses a marks file holding %s at open, naming it and leaving it as it is', (_, content) => {
    // Read as no mark, it would turn every sticky route back into one that
    // falls back on a 404.
    const dir = marksDir();
    const path = join(dir, 'api.json');
    writeFileSync(path, content);
    const refused = refusal(path);
    expect(refused).toBeInstanceOf(WarrenV3MarkStoreError);
    expect(refused).toMatchObject({
      code: 'config',
      file: 'api.json',
      reason: 'parse',
      message: 'the /v3 marks file (api.json) does not parse',
    });
    expect((refused as Error).message).not.toContain(dir);
    expect(readFileSync(path, 'utf8')).toBe(content);
    expect(readdirSync(dir)).toEqual(['api.json']);
  });

  it('refuses a marks file that exists but cannot be read', () => {
    const path = join(marksDir(), 'api.json');
    mkdirSync(path);
    expect(refusal(path)).toMatchObject({
      name: 'WarrenV3MarkStoreError',
      code: 'config',
      file: 'api.json',
      reason: 'read',
      message: 'the /v3 marks file (api.json) cannot be read',
    });
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'refuses a directory that takes no new file, whose marks would last for the process only',
    () => {
      // A write that cannot land would leave a restarted process with no
      // mark, reading the legacy route of a 404 on a route that served /v3.
      const dir = join(marksDir(), 'v3-marks');
      mkdirSync(dir, { mode: 0o500 });
      const path = join(dir, 'api.json');
      expect(refusal(path)).toMatchObject({
        name: 'WarrenV3MarkStoreError',
        code: 'config',
        file: 'api.json',
        reason: 'write',
        message: 'the /v3 marks file (api.json) cannot be written',
      });
      expect(readdirSync(dir)).toEqual([]);
    },
  );

  it('opens on a missing file without leaving anything beside it', () => {
    const dir = join(marksDir(), 'warren', 'v3-marks');
    const path = join(dir, 'api.json');
    expect(fileV3MarkStore(path).loadRoutes()).toEqual([]);
    expect(readdirSync(dir)).toEqual([]);
    if (process.platform !== 'win32') expect(statSync(dir).mode & 0o777).toBe(0o700);
  });

  it('keeps the marks read at open when the file is damaged later, and a write carries them', () => {
    const path = join(marksDir(), 'api.json');
    writeFileSync(path, JSON.stringify(['/v3/exits']));
    const store = fileV3MarkStore(path);
    writeFileSync(path, 'not json');
    expect(store.loadRoutes()).toEqual(['/v3/exits']);
    store.storeRoutes(['/v3/tokens/keys']);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(['/v3/exits', '/v3/tokens/keys']);
  });

  it('reads the routes another writer marked after it opened', () => {
    const path = join(marksDir(), 'api.json');
    const store = fileV3MarkStore(path);
    fileV3MarkStore(path).storeRoutes(['/v3/exits']);
    expect(store.loadRoutes()).toEqual(['/v3/exits']);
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
