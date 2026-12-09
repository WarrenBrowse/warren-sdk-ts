import { createHash } from 'node:crypto';
import {
  mkdirSync,
  mkdtempSync,
  readFileSync,
  readdirSync,
  statSync,
  utimesSync,
  writeFileSync,
} from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it, vi } from 'vitest';
import {
  V3_MARKS_HEALED_WARNING,
  WarrenV3MarkStoreError,
  defaultV3MarkStorePath,
  fileV3MarkStore,
} from '../src/index.js';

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

  /**
   * Opens the store over `content` at `api.json` (none: left missing; a
   * mode: written so), and what came of it.
   */
  function healed(content: string | undefined, mode?: number) {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    if (content !== undefined) writeFileSync(path, content, mode === undefined ? {} : { mode });
    const warnings: string[] = [];
    const store = fileV3MarkStore(path, { warn: (message) => warnings.push(message) });
    return { dir, path, store, warnings };
  }

  it.each([
    ['text', 'not json'],
    ['nothing (zero length)', ''],
    ['an object of routes', '{"routes":["/v3/exits"]}'],
    ['a list holding a number', '[7,"/v3/exits"]'],
    ['null', 'null'],
    ['an all mark set to false', '{"all_routes_marked":false}'],
    ['an all mark beside another key', '{"all_routes_marked":true,"routes":[]}'],
  ])(
    'heals a marks file holding %s to every route marked, rewritten whole, with one warning naming nothing',
    (_, content) => {
      // Read as no mark, it would turn every sticky route back into one that
      // falls back on a 404; refused, it would keep the client from starting.
      const { dir, path, store, warnings } = healed(content);
      expect(store.allRoutesMarked()).toBe(true);
      expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ all_routes_marked: true });
      expect(readdirSync(dir)).toEqual(['api.json']);
      if (process.platform !== 'win32') expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(warnings).toEqual([V3_MARKS_HEALED_WARNING]);
      expect(warnings[0]).not.toContain(dir);
      expect(warnings[0]).not.toContain('api.json');
      if (content.length > 4) expect(warnings[0]).not.toContain(content);
    },
  );

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'heals a marks file that cannot be read to every route marked, rewritten whole',
    () => {
      const { path, store, warnings } = healed('["/v3/exits"]', 0o000);
      expect(store.allRoutesMarked()).toBe(true);
      expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ all_routes_marked: true });
      expect(warnings).toEqual([V3_MARKS_HEALED_WARNING]);
    },
  );

  it('keeps every route marked in memory when the damaged file cannot be replaced', () => {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    mkdirSync(path);
    const warnings: string[] = [];
    const store = fileV3MarkStore(path, { warn: (message) => warnings.push(message) });
    expect(store.allRoutesMarked()).toBe(true);
    store.storeRoutes(['/v3/exits']);
    expect(store.allRoutesMarked()).toBe(true);
    expect(warnings).toHaveLength(1);
    expect(readdirSync(dir)).toEqual(['api.json']);
  });

  it('emits the heal warning through process.emitWarning by default', () => {
    const path = join(marksDir(), 'api.json');
    writeFileSync(path, 'not json');
    const emitted = vi.spyOn(process, 'emitWarning').mockImplementation(() => undefined);
    try {
      fileV3MarkStore(path);
      expect(emitted).toHaveBeenCalledTimes(1);
      expect(emitted).toHaveBeenCalledWith(V3_MARKS_HEALED_WARNING, {
        code: 'WARREN_V3_MARKS_HEALED',
      });
    } finally {
      emitted.mockRestore();
    }
  });

  it('leaves a healthy file as it is, and warns nothing', () => {
    const { path, store, warnings } = healed('["/v3/exits","/v9/later"]');
    expect(store.allRoutesMarked()).toBe(false);
    expect(store.loadRoutes()).toEqual(['/v3/exits', '/v9/later']);
    expect(readFileSync(path, 'utf8')).toBe('["/v3/exits","/v9/later"]');
    expect(warnings).toEqual([]);
  });

  it('opens a healed file as every route marked, and a mark changes nothing on disk', () => {
    const { path, store, warnings } = healed('{"all_routes_marked":true}');
    expect(store.allRoutesMarked()).toBe(true);
    store.storeRoutes(['/v3/exits']);
    expect(readFileSync(path, 'utf8')).toBe('{"all_routes_marked":true}');
    expect(warnings).toEqual([]);
  });

  it('heals a file damaged after open, keeping the marks it read and warning once', () => {
    const { path, store, warnings } = healed('["/v3/exits"]');
    writeFileSync(path, 'not json');
    expect(store.loadRoutes()).toEqual(['/v3/exits']);
    expect(store.allRoutesMarked()).toBe(true);
    store.storeRoutes(['/v3/exits', '/v3/tokens/keys']);
    expect(store.loadRoutes()).toEqual(['/v3/exits']);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ all_routes_marked: true });
    expect(warnings).toHaveLength(1);
  });

  it('heals a file damaged before a write without writing the routes over the all mark', () => {
    const { path, store, warnings } = healed(undefined);
    writeFileSync(path, '[7]');
    store.storeRoutes(['/v3/exits']);
    expect(store.allRoutesMarked()).toBe(true);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ all_routes_marked: true });
    expect(warnings).toHaveLength(1);
  });

  it.skipIf(process.platform === 'win32' || process.getuid?.() === 0)(
    'refuses a directory that takes no new file, whose marks would last for the process only',
    () => {
      // A write that cannot land would leave a restarted process with no
      // mark, reading the legacy route of a 404 on a route that served /v3.
      const dir = join(marksDir(), 'v3-marks');
      mkdirSync(dir, { mode: 0o500 });
      const path = join(dir, 'api.json');
      const refused = refusal(path);
      expect(refused).toBeInstanceOf(WarrenV3MarkStoreError);
      expect(refused).toMatchObject({
        name: 'WarrenV3MarkStoreError',
        code: 'config',
        file: 'api.json',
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

  it('writes under a lock beside the file, cleared once it is a minute old', () => {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    writeFileSync(`${path}.lock`, '');
    const old = new Date(Date.now() - 120_000);
    utimesSync(`${path}.lock`, old, old);
    const store = fileV3MarkStore(path);
    store.storeRoutes(['/v3/exits']);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(['/v3/exits']);
    expect(readdirSync(dir)).toEqual(['api.json']);
  });

  it('writes when another writer holds the lock past its wait, and leaves that lock alone', () => {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    writeFileSync(`${path}.lock`, '');
    fileV3MarkStore(path).storeRoutes(['/v3/exits']);
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual(['/v3/exits']);
    expect(readdirSync(dir).sort()).toEqual(['api.json', 'api.json.lock']);
  });

  it('heals under the lock beside the file', () => {
    const dir = marksDir();
    const path = join(dir, 'api.json');
    writeFileSync(path, 'not json');
    writeFileSync(`${path}.lock`, '');
    const old = new Date(Date.now() - 120_000);
    utimesSync(`${path}.lock`, old, old);
    fileV3MarkStore(path, { warn: () => undefined });
    expect(JSON.parse(readFileSync(path, 'utf8'))).toEqual({ all_routes_marked: true });
    expect(readdirSync(dir)).toEqual(['api.json']);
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
