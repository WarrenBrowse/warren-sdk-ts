# Scope and status

`warren-sdk-ts` is a standalone, clean-room, wire-compatible TypeScript SDK for
the Warren VPN (sibling of `warren-sdk-rs` and `warren-sdk-dart`). The
architecture and decisions live in [`ARCHITECTURE.md`](./ARCHITECTURE.md); the
contributor workflow in [`CONTRIBUTING.md`](./CONTRIBUTING.md). This file is the
current status: what is implemented, what is validated against reality, and what
remains.

## Scope

One npm-published SDK exposing everything a TypeScript developer needs on Warren:
identity and account management, the signed account API, exit discovery and
selection, and the VPN datapath up to the full system-VPN mode, across Node, the
browser and Electron, with no dead weight. The datapath is reused as native code
(never reimplemented in TS); the control plane is pure TS, vector-locked.

## Implemented

- **Control plane** (`@warrenbrowse/sdk-core`, isomorphic): identity (BIP39 ->
  Ed25519, SS58, request signing, mnemonic generation), the signed account API
  with the full `/v1/*` endpoint set + anti-censorship host fallback, discovery
  (signed relay list v10 + multi-hop directory v2 verification) and exit selection.
  Authentication `/v2` (opt-in `authV2`): the account's post-quantum keys from the
  wallet seed (`key_derivation_v1`), the silent registration of its key set, the
  composite-signed login and the session tag per request (`account_keys_v1`,
  `auth_v2`), and the `/v2` device revocation check (`device_revocation_v2`),
  replayed against the vectors and a fake API; the registration and the login
  also run against the beta API through the browser extension (2026-12-22).
- **Datapath, Node** (`@warrenbrowse/sdk-node`): proxy mode via the napi-rs engine
  binding (`ProxyTunnel`: exit selection, failover, state events, DAITA, HTTP
  proxy, metrics, NAT-PMP port forwarding, persistent anti-rollback/TOFU via
  `stateDir`) and system-VPN via the `warrend` daemon IPC (`WarrendClient`).
- **Browser** (`@warrenbrowse/sdk-web`): `WarrenWebClient`, the unsigned account
  API plus verification/selection, with no signing key in the page.
- **Facade** (`@warrenbrowse/sdk`): isomorphic control-plane entry.

Every frozen format is replayed from the shared `warren-vectors` (minted by
warren-core): identity, SS58, canonical signing, the signed relay list, and the
multi-hop directory. Cross-implementation compatibility with the source of truth
is proven byte-for-byte, including the multi-hop directory vector that
warren-core's own conformance suite also replays.

## Validated against reality

- **Proxy datapath**: driven from Node through the packaged `ProxyTunnel`, a real
  multi-hop tunnel came up and a SOCKS5 CONNECT egressed at a real production
  exit. Harness: `packages/node/native/validate-egress.mjs`.
- **System-VPN IPC**: the TS `WarrendClient` drove the real privileged `warrend`
  daemon and parsed its real state/error events (network-safe, no reroute).
  Harness: `packages/node/native/validate-warrend.mjs`.
- **Browser is not a VPN**: settled by research + code analysis (see
  ARCHITECTURE.md). The web build is control plane only.

## Quality gates

`pnpm build` + `pnpm lint` + `pnpm typecheck` + `pnpm test` + `pnpm coverage`,
all green. CI runs the same on Linux and Windows (GitHub-hosted) and macOS
(self-hosted) plus a coverage job, and lints and tests the Rust of the helper and
of the native addon against the pinned engine. The addon's binaries come from the
dispatched `native-prebuilds.yml`.

## Remaining (externally gated)

- **The npm publication of `@warrenbrowse/sdk-node`** with its native addon. The
  prebuilt binaries for linux-x64, darwin-arm64 and win32-x64 are assets of the
  rolling `native-prebuilds` release; the package itself is not on npm. Release
  steps: [`packages/node/native/README.md`](./packages/node/native/README.md).
- **`@warrenbrowse/sdk-extension` real-browser validation**: DONE (2026-07-11).
  The full loop was run inside a real Chromium browser (Brave 149 / Chromium
  150): the example MV3 extension loaded, the native messaging host was
  registered for its assigned id and connected, the wallet was imported into the
  extension vault, `connect()` brought up the multi-hop tunnel and took control
  of `chrome.proxy` (`controlled_by_this_extension`, `fixed_servers` SOCKS5 with
  loopback bypass), a real tab egressed at the NL exit `50.7.46.90` (vs the
  machine's real IP), and `disconnect()` released the proxy. Harness:
  `packages/extension/validate-browser-egress.mjs` (CDP over Node's built-in
  WebSocket). The host protocol + datapath alone are covered by
  `packages/extension/validate-host-egress.mjs`. Note: stable Google Chrome
  137+ removed command-line extension loading, so the browser harness uses a
  Chromium that still honours `--load-extension` (Brave or Chrome for Testing).
