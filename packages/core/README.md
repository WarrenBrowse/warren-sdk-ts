# @warrenbrowse/sdk-core

Pure-TypeScript control plane for the [Warren VPN](https://warrenbrowse.com).
Isomorphic (Node + browser), zero native dependencies. Every frozen format is
pinned byte-for-byte by the shared `warren-vectors`.

This package contains no datapath. It covers identity, the signed account API,
signed-relay-list and multi-hop-directory verification, and exit selection. See
the repository [`SCOPE.md`](../../SCOPE.md) for the full picture.

## Install

```bash
npm install @warrenbrowse/sdk-core
```

## Surface

### Identity

- `generateMnemonic()` the English BIP39 phrase of a new wallet (24 words); `seedFromMnemonic(mnemonic)` BIP39 (full validation: wordlist + checksum, throws `WarrenMnemonicError`; empty passphrase) to the 32-byte seed.
- `keyPairFromSeed(seed32)` HKDF-SHA256 (`warren/identity/v1` / `vpn-node-key`) to an Ed25519 keypair; `wipeKeyPair(pair)` zeroizes it.
- `encodeAddress(publicKey)` / `decodeAddress(address)` Warren SS58 (`wb...`, prefix 13295).
- `signRequest(seed, method, path, body, timestamp, nonceHex)` and `signWithKeyPair(...)` deterministic Ed25519 request signing; `signatureHeaders(sig)` builds the four `X-Warren-*` headers.

### Account API

- `new WarrenApiClient({ baseUrl, seed?, transport?, alternativeHosts?, now?, nonce?, authV2?, clientLabel?, loginDevice?, accountSession? })`. With `authV2: true` the first signed call logs in under authentication `/v2` (`POST /v2/auth/login`, one composite `MLDSA65-Ed25519-SHA512` signature), registering the account's key set silently when the API holds none (`POST /v2/keys/register`); every signed call then carries the session's HMAC tag (`X-Warren-Session`, `X-Warren-Tag`) instead of the `/v1` signature, renewed `SESSION_RENEW_MARGIN_SECS` before it ends and once on `session_expired`. An API without `/v2` keeps the client on `/v1`. Share one `AccountSession` between the clients of a wallet so they share one login. A signed `/v1` call names the client (`X-Warren-Client`); a `401 update_required` throws `WarrenApiError` code `update_required`.
- `AccountKeys.fromWalletSeed(seed32)` derives the account's keys as `vectors/key_derivation_v1.json` freezes them (the composite login key, the SLH-DSA-SHA2-192s anchor) and signs the registration of its `wb...` address; `signLogin`, `SessionCredential` and `verifyRevocationV2` are the rest of authentication `/v2`, replayed against `auth_v2.json` and `device_revocation_v2.json`.
- The full `/v1/*` endpoint set: `exits()`, `register()`, `subscription()`, `check()`, `deleteAccount()`, `sessionOpen()`, `sessionClose()`, `submitSupport()`, `initApplePayment()`, `checkApplePayment()`, `reportExitDown()`, `reportPubkeyMismatch()`, `pullPendingVoucher()`, and `multihopDirectory()` (the dual-stack `/v2/multihop/directory`, falling back to `/v1` on a `404`; each exit's `endpointV6` carries the relay's second address family for IPv6-only networks).
- `HttpTransport` seam with a default isomorphic `fetch` transport; anti-censorship host fallback (primary, alternative hosts, then no-SNI, advancing only on connect failures); typed, redacted `WarrenApiError` / `WarrenTransportError`; `dispose()` zeroizes the signing key.

### Discovery

- `verifySignedRelayList(signedJson, pinnedServerPubkeys?, { allowAnyServerKey? })` verifies the v8 signed list (strict RFC8032 Ed25519 over the canonical payload, version and 7-day validity checks, `deny_unknown_fields`) and resolves dialable relays. Anti-rollback (`generation`) and expiry (`isExpired`) are caller-enforced. With no pin given, the product keys are pinned; `allowAnyServerKey` is the explicit opt-in to trust any signer.
- `verifyMultihopDirectory(json, serverPins?, rootPins?, { allowAnyServerKey? })` verifies the v2 multi-hop directory PKI chain (envelope, operational cert, per-node relay/exit/attestation signatures); `isDirectoryExpired`. Unnamed pins default to the product server key and root, the same way.
- `acceptSignedRelayList` / `acceptMultihopDirectory` add the full acceptance policy on top of verification: expiry against the wall clock, an anti-rollback `GenerationStore` floor and `ServerKeyStore` TOFU pinning (in-memory implementations provided; supply persistent ones to survive restarts), mirroring the Rust client flow.
- `SignedDocumentReader({ client, channel, anchorStore?, v3MarkStore?, generationStores?, now? })` reads the relay list, the multi-hop directory and both issuer directories from their `/v3` routes under the channel's anchors, follows each anchor's succession chain, and reads the legacy route only on a `404` from `/v3` (`document()` takes `200` as the only success). A `/v3` route that served a verified document the policy accepted is marked for good in the `V3MarkStore` (one per API; `fileV3MarkStore` in the Node SDK keeps it beside the anchor store, and heals a marks file that cannot be read, does not parse or is empty to every route marked, rewritten whole as `{"all_routes_marked":true}` with one warning): a later `404` there is refused, never a fallback. A store that marks every route (`allRoutesMarked()`, `InMemoryV3MarkStore.markAllRoutes()`), or that cannot be read, refuses a `404` on every `/v3` document route and never on a succession route (`markedByAll`). The relay list and the directory are held to their expiry and their anti-rollback floor on every route; `relayList({ generationStore })` and `multihopDirectory({ generationStore })` hold one read to a floor the caller hands it.
- `selectExit` / `selectExitWeighted` / `selectExitForAttempt` with `ExitQuery` (country/city, IP availability, IPv6 egress).

### EdgeConnect (browser WebTransport tier)

The `edge/` module is the wire layer for EdgeConnect: a browser-reachable,
code-initiated-traffic tier that tunnels the Warren multi-hop protocol over
WebTransport (HTTP/3) instead of the native TUN datapath. It is a LOWER
protection tier than the native datapath (a Warren session nested inside
TLS-over-HTTP/3, the nested-TLS shape the native path avoids) and it does
**not** replace the native tunnel; use it only where a page or extension
genuinely cannot run the native datapath.

`TokenManager` (and the one-shot `acquireTokens`) mints the Privacy Pass session
tokens (RFC 9578) an `IpRequestV7` control message carries. Every batch derives
from the wallet: pass `blindingKeyFromSeed(seed, BLINDING_PURPOSE_SESSION)` for the
session class and `BLINDING_PURPOSE_BROWSER_PROXY` for the browser-proxy class,
the labels the Rust SDK and the desktop app use (`vectors/token_blinding_v1.json`).
The issuer signs one batch per account, class and epoch and serves it again only
to a client sending it bit for bit, so a batch from the CSPRNG would lock the
wallet's other clients out for the epoch; a manager without a key refuses to
mint. `TokenManager.refresh` mints the current epoch first, then the later ones
of its horizon; pass `onCurrentSettled` to connect as soon as the current epoch
is in stock instead of waiting for all of them. A session walks `TokenManager.sessionStack(now)` (every current token, in a
per-manager rotation, minus the serials `claim` holds), one token per dial,
moving on when the exit refuses a serial another session holds. `WARREN_EDGE_PORT` (8443) is the well-known port every edge
listens on, and `VerifiedExit.edgeCertSha256` (from the verified multi-hop
directory) is the ephemeral cert pin for the zero-config production path. The
actual WebTransport transport (which needs browser-only APIs) lives in
`@warrenbrowse/sdk-extension`'s `connectEdgeTunnel` / `connectEdgeTunnelToExit`, the
one-call entry points for this tier.

## Secret handling

Seeds and signing keys are secret material. This package never logs identity
material and zeroizes what it can (`seedFromMnemonic` wipes the intermediate
64-byte BIP39 seed; `wipeKeyPair` / `WarrenApiClient.dispose()` clear signing
keys). JS cannot guarantee no copies exist; callers remain responsible for not
persisting seeds in clear.

## License

AGPL-3.0-or-later.
