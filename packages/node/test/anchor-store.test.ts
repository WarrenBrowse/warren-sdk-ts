import { mkdirSync, mkdtempSync, readdirSync, statSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { defaultAnchorStorePath, fileAnchorStore } from '../src/index.js';

describe('fileAnchorStore', () => {
  it('keeps the statements of each subject across a restart, 0600 in a 0700 directory', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-anchors-'));
    const path = join(dir, 'warren', 'anchors.json');
    fileAnchorStore(path).storeStatements('warren/beta/server', ['aa', 'bb']);
    fileAnchorStore(path).storeStatements('warren/beta/multihop_root', ['cc']);

    const restarted = fileAnchorStore(path);
    expect(restarted.loadStatements('warren/beta/server')).toEqual(['aa', 'bb']);
    expect(restarted.loadStatements('warren/beta/multihop_root')).toEqual(['cc']);
    expect(restarted.loadStatements('warren/prod/server')).toBeUndefined();
    if (process.platform !== 'win32') {
      expect(statSync(path).mode & 0o777).toBe(0o600);
      expect(statSync(join(dir, 'warren')).mode & 0o777).toBe(0o700);
    }
  });

  it('writes through a side file of its own, never one another writer left', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-anchors-'));
    const path = join(dir, 'anchors.json');
    mkdirSync(`${path}.partial`);
    fileAnchorStore(path).storeStatements('warren/beta/server', ['aa']);
    expect(fileAnchorStore(path).loadStatements('warren/beta/server')).toEqual(['aa']);
    expect(readdirSync(dir).sort()).toEqual(['anchors.json', 'anchors.json.partial']);
  });

  it('reads a missing or unreadable file as empty', () => {
    const dir = mkdtempSync(join(tmpdir(), 'warren-anchors-'));
    const path = join(dir, 'anchors.json');
    expect(fileAnchorStore(path).loadStatements('warren/beta/server')).toBeUndefined();
    writeFileSync(path, 'not json');
    expect(fileAnchorStore(path).loadStatements('warren/beta/server')).toBeUndefined();
    writeFileSync(path, '{"warren/beta/server":[1,2]}');
    expect(fileAnchorStore(path).loadStatements('warren/beta/server')).toBeUndefined();
  });

  it('defaults beside the token store, or where the environment says', () => {
    expect(defaultAnchorStorePath({}, '/home/u')).toBe(
      join('/home/u', '.config', 'warren', 'anchors.json'),
    );
    expect(defaultAnchorStorePath({ WARREN_ANCHOR_STORE: '/x/a.json' }, '/home/u')).toBe(
      '/x/a.json',
    );
  });
});
