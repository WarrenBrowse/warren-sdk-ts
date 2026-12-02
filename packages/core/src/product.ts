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
 * multi-hop directory envelope, as a set: a signature by any key of the set
 * verifies, which is how a rotation runs (the next key joins the set in a
 * release, the stack switches once that release is out, the old key leaves in
 * a later release). A mirror of warren-contract `product.rs`
 * `SERVER_PUBKEY_HEX`, the key the desktop daemon and the extension's helper
 * pin for every channel; the helper's tests hold this file to the contract.
 */
export const SERVER_PUBKEYS_HEX: readonly string[] = Object.freeze([
  '4c2c9253c426ae4db4cc88703f9ac802a020420c7fea6479c87af530ada72c3e',
]);

/**
 * The offline roots the multi-hop directory's operational certificate must
 * chain to, as a set with the same rotation rule. A mirror of warren-contract
 * `product.rs` `MULTIHOP_ROOT_PUBKEY_HEX`, held to it the same way.
 */
export const MULTIHOP_ROOT_PUBKEYS_HEX: readonly string[] = Object.freeze([
  '33cd9279ad06d1ee884235e763b876fa70598094944bdcfb82375bd9aaa67b08',
]);
