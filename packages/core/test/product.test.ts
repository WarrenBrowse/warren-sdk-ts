import { describe, expect, it } from 'vitest';
import {
  ANCHOR_KEY_ROWS_BY_CHANNEL,
  API_BASE_URL_BY_CHANNEL,
  MULTIHOP_ROOT_PUBKEYS_HEX,
  MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL,
  SERVER_PUBKEYS_HEX,
  SERVER_PUBKEYS_HEX_BY_CHANNEL,
  UnprovisionedAnchorError,
  anchorKeysFor,
  apiBaseUrl,
  multihopRootPubkeysFor,
  productChannel,
  resolveProductChannel,
  serverPubkeysFor,
} from '../src/product.js';

describe('release channel anchors', () => {
  it('pins the API base of every channel', () => {
    expect(API_BASE_URL_BY_CHANNEL.prod).toBe('https://api.warrenbrowse.com');
    expect(API_BASE_URL_BY_CHANNEL.beta).toBe('https://api.beta.warrenbrowse.com');
  });

  it('never lets beta share the prod host', () => {
    // Both names resolve to the same box today, so a wrong binding would stay
    // invisible until production splits off.
    expect(API_BASE_URL_BY_CHANNEL.beta).not.toBe(API_BASE_URL_BY_CHANNEL.prod);
  });

  it('defaults to prod when the selector is unset or empty', () => {
    expect(resolveProductChannel(undefined)).toBe('prod');
    expect(resolveProductChannel(null)).toBe('prod');
    expect(resolveProductChannel('  ')).toBe('prod');
    expect(resolveProductChannel('prod')).toBe('prod');
  });

  it('selects beta only on an explicit beta selector', () => {
    expect(resolveProductChannel('beta')).toBe('beta');
  });

  it('rejects an unknown selector instead of falling back to prod', () => {
    expect(() => resolveProductChannel('staging')).toThrow(
      /WARREN_PRODUCT_ENV must be prod or beta/,
    );
  });

  it('exposes the compiled anchor of the selected channel', () => {
    expect(apiBaseUrl).toBe(API_BASE_URL_BY_CHANNEL[productChannel]);
    expect(productChannel).toBe(resolveProductChannel(process.env.WARREN_PRODUCT_ENV));
  });
});

describe('trust anchors per channel', () => {
  it('pins the keys of warren-contract for each channel, and none of another', () => {
    expect(SERVER_PUBKEYS_HEX_BY_CHANNEL.beta).toEqual([
      '4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e',
    ]);
    expect(MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL.beta).toEqual([
      '33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08',
    ]);
    expect(SERVER_PUBKEYS_HEX_BY_CHANNEL.prod).toEqual([
      'f8712a9b80a663ba2a1f2fe37520346930745e4c4bcb69151d577f652e3cfc78',
    ]);
    expect(MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL.prod).toEqual([
      'b615ca773fef303678955afb2f92ea3aacbc0a6181a04a2eccea1c1759e7d0d1',
    ]);
  });

  it('exposes the sets of the selected channel', () => {
    expect(SERVER_PUBKEYS_HEX).toBe(SERVER_PUBKEYS_HEX_BY_CHANNEL[productChannel]);
    expect(MULTIHOP_ROOT_PUBKEYS_HEX).toBe(MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[productChannel]);
  });

  it('mirrors the legacy keys of the typed table in the frozen-route sets', () => {
    for (const channel of ['prod', 'beta'] as const) {
      const legacy = (anchor: 'server' | 'multihopRoot') =>
        anchorKeysFor(channel, anchor)
          .filter((key) => key.status === 'legacy')
          .map((key) => key.publicKeyHex);
      expect(legacy('server')).toEqual(SERVER_PUBKEYS_HEX_BY_CHANNEL[channel]);
      expect(legacy('multihopRoot')).toEqual(MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[channel]);
    }
  });

  it('holds a composite object key and a hash-based succession key for every anchor', () => {
    for (const channel of ['prod', 'beta'] as const) {
      for (const anchor of ['server', 'multihopRoot'] as const) {
        const current = anchorKeysFor(channel, anchor)
          .filter((key) => key.status === 'current')
          .map((key) => `${key.purpose} ${key.suite}`);
        expect(current).toEqual(['objects ANCHOR', 'succession_only OPERATOR_HASH_ANCHOR']);
        expect(
          anchorKeysFor(channel, anchor)
            .filter((key) => key.status === 'legacy')
            .map((key) => key.suite),
        ).toEqual(['FROZEN_FORMATS']);
      }
    }
    expect(ANCHOR_KEY_ROWS_BY_CHANNEL.prod.server).not.toEqual(
      ANCHOR_KEY_ROWS_BY_CHANNEL.beta.server,
    );
  });

  it('names the keys of each channel the contract provisions', () => {
    for (const channel of ['prod', 'beta'] as const) {
      expect(serverPubkeysFor(channel)).toBe(SERVER_PUBKEYS_HEX_BY_CHANNEL[channel]);
      expect(multihopRootPubkeysFor(channel)).toBe(MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[channel]);
    }
  });

  it('names the channel and the anchor in an unprovisioned refusal', () => {
    const refusal = new UnprovisionedAnchorError('prod', 'multi-hop root');
    expect(refusal.message).toBe('the prod multi-hop root is not provisioned');
    expect(refusal.name).toBe('UnprovisionedAnchorError');
  });
});
