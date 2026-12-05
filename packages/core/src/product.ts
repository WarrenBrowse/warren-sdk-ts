/**
 * Product anchors resolved for the release channel this build targets.
 *
 * `WARREN_PRODUCT_ENV` picks the channel (`prod` when unset). tsup replaces the
 * identifier with a string literal at build time, so a published bundle carries
 * its channel baked in; when the define is absent (source run through vitest,
 * an unbundled Node script) the same variable is read from the process
 * environment instead. An explicit `baseUrl`/`apiBase` passed by the caller
 * still wins over these defaults.
 */

declare const WARREN_PRODUCT_ENV: string | undefined;

export type ProductChannel = 'prod' | 'beta';

/**
 * API base of each channel. `api.beta` and `api.warrenbrowse.com` resolve to
 * the same box today, so a wrong binding stays invisible until production
 * splits off and silently steals the client.
 */
export const API_BASE_URL_BY_CHANNEL: Readonly<Record<ProductChannel, string>> = Object.freeze({
  prod: 'https://api.warrenbrowse.com',
  beta: 'https://api.beta.warrenbrowse.com',
});

/** Throws rather than falling back to prod: a typo must not ship as prod. */
export function resolveProductChannel(value: string | undefined | null): ProductChannel {
  const raw = (value ?? '').trim();
  if (raw === '' || raw === 'prod') return 'prod';
  if (raw === 'beta') return 'beta';
  throw new Error(`WARREN_PRODUCT_ENV must be prod or beta (or unset for prod), got: ${raw}`);
}

function selector(): string | undefined {
  if (typeof WARREN_PRODUCT_ENV === 'string') return WARREN_PRODUCT_ENV;
  return typeof process === 'undefined' ? undefined : process.env?.WARREN_PRODUCT_ENV;
}

/** The channel this build targets. */
export const productChannel: ProductChannel = resolveProductChannel(selector());

/** Compiled default API base URL, the one every consumer falls back to. */
export const apiBaseUrl: string = API_BASE_URL_BY_CHANNEL[productChannel];

/**
 * The keys that sign the exit list (`/v1/exits`, `/v2/exits`) and the
 * multi-hop directory envelope, per channel, as a set: a signature by any key
 * of the set verifies, which is how a rotation runs (the next key joins the set
 * in a release, the stack switches once that release is out, the old key leaves
 * in a later release). A mirror of warren-contract `product.rs`
 * `Environment::server_pubkeys_hex`; the helper's tests hold this file to it.
 * An empty set is an anchor the contract has not provisioned (prod until its
 * key exists): it verifies nothing, and never borrows another channel's keys.
 */
export const SERVER_PUBKEYS_HEX_BY_CHANNEL: Readonly<Record<ProductChannel, readonly string[]>> =
  Object.freeze({
    prod: Object.freeze([]),
    beta: Object.freeze(['4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e']),
  });

/**
 * The offline roots the multi-hop directory's operational certificate must
 * chain to, per channel, with the same set and rotation rules. A mirror of
 * warren-contract `Environment::multihop_root_pubkeys_hex`, held to it the
 * same way.
 */
export const MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL: Readonly<
  Record<ProductChannel, readonly string[]>
> = Object.freeze({
  prod: Object.freeze([]),
  beta: Object.freeze(['33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08']),
});

/** The server keys of the channel this build targets (empty: none trusted). */
export const SERVER_PUBKEYS_HEX: readonly string[] = SERVER_PUBKEYS_HEX_BY_CHANNEL[productChannel];

/** The multi-hop roots of the channel this build targets (empty: none trusted). */
export const MULTIHOP_ROOT_PUBKEYS_HEX: readonly string[] =
  MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[productChannel];

/**
 * A trust anchor the contract has not provisioned for a channel. A caller
 * refuses what it would have verified: an empty pin list handed to the engine
 * would mean "trust the first key met", and another channel's key is never a
 * substitute.
 */
export class UnprovisionedAnchorError extends Error {
  constructor(
    readonly channel: ProductChannel,
    readonly anchor: 'server key' | 'multi-hop root',
  ) {
    super(`the ${channel} ${anchor} is not provisioned`);
    this.name = 'UnprovisionedAnchorError';
  }
}

/**
 * The server keys a client of `channel` pins.
 * @throws {UnprovisionedAnchorError} when the channel has none.
 */
export function serverPubkeysFor(channel: ProductChannel): readonly string[] {
  const keys = SERVER_PUBKEYS_HEX_BY_CHANNEL[channel];
  if (keys.length === 0) throw new UnprovisionedAnchorError(channel, 'server key');
  return keys;
}

/**
 * The multi-hop roots a client of `channel` pins.
 * @throws {UnprovisionedAnchorError} when the channel has none.
 */
export function multihopRootPubkeysFor(channel: ProductChannel): readonly string[] {
  const roots = MULTIHOP_ROOT_PUBKEYS_HEX_BY_CHANNEL[channel];
  if (roots.length === 0) throw new UnprovisionedAnchorError(channel, 'multi-hop root');
  return roots;
}
