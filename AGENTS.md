# warren-sdk-ts: rules for Claude Code

Standalone TypeScript client SDK for the Warren VPN, a clean-room, wire-compatible
sibling of `warren-sdk-rs` (the Rust reference) and `warren-sdk-dart`. Read
`ARCHITECTURE.md` for the canonical architecture (the control-plane/datapath
split, per-environment capabilities, the napi-rs and warrend bindings),
`CONTRIBUTING.md` for the workflow and gates, and `SCOPE.md` for current status.

> Shared Warren rules (single source of truth: WarrenBrowse/warren-workspace).
> They resolve when this repo is checked out inside the workspace (mani sync);
> cloned standalone, the imports just warn harmlessly.
@../shared/rules/00-conventions.md
@../shared/rules/10-tdd.md
@../shared/rules/20-errors-secrets.md
@../shared/rules/30-git-commits.md
@../shared/rules/40-wire-vectors.md

## Prime directive: clean-room, native datapath

- **Standalone.** Never depends on `warren-core`; `../warren-core` is read-only
  reference material.
- **The datapath is never reimplemented in TypeScript.** Only the control plane
  (identity, signing, account API, discovery, exit selection) is pure TS. The
  datapath is always reused as native code: the napi-rs addon binding
  `warren-sdk` (proxy mode) and the `warrend` daemon IPC (system-VPN). The
  rationale and the full layering are in `ARCHITECTURE.md`.
- **Golden vectors** live in `vectors/`, the private `warren-vectors` submodule,
  minted by warren-core. The shared wire-vectors rule applies; the flow for
  adding a new shared vector is in `CONTRIBUTING.md`.

## Packages (pnpm workspace: `packages/*` + `examples/*`)

| package | role |
|---|---|
| `@warrenbrowse/sdk-core` | isomorphic pure-TS control plane: identity, SS58, signing, account API, discovery, selection |
| `@warrenbrowse/sdk` | app-facing isomorphic facade, re-exports the control plane |
| `@warrenbrowse/sdk-node` | Node/Electron datapath: `ProxyTunnel` (napi-rs engine) + `WarrendClient` (warrend IPC) |
| `@warrenbrowse/sdk-web` | browser control plane, no signing key in the page |
| `@warrenbrowse/sdk-extension` | MV3 browser-extension VPN (`chrome.proxy` + native messaging) plus its Node native host |
| `packages/extension/native-host` (Rust, not a pnpm package) | `warren-host`, the helper users install: one binary linking `warren-sdk`, speaking the same native messaging protocol as the Node host |

## The helper (`warren-host`): what the extension depends on

- **It is the shipped host; the Node host stays for SDK consumers.** Both speak
  `packages/extension/src/protocol.ts` (version 3): a protocol change lands in
  both, with the Rust session tests mirroring `test/host.session.test.ts`.
- **Released on its own tag series**, `host-beta-v*` (beta, prerelease) and
  `host-v*` (prod), by `release-host.yml`, as public
  GitHub release assets (binaries, `Warren-Helper.pkg`,
  `Warren-Helper-Setup.exe`, `install.sh`, `install.ps1`, `SHA256SUMS`). The
  asset names are a contract: warren-extension's setup page links them, and its
  `helperRelease` anchor pins the tag it installs. Renaming an asset breaks every
  published extension.
- **Each build admits only its channel's extension ids** (the Chromium ids the
  extension's manifest `key` fixes, and the gecko ids); both channels register
  the same host name, so one channel's install replaces the other's.
- **It must die with its port.** The browser spawns it per native messaging
  port; `WarrenBrowserVpn` closes a port that only answered a question, and the
  extension's promise to users ("it runs only while you are connected") rests on
  that. Its pin of `warren-sdk` matches warren-napi's; CI checks the two agree.
- Architecture across repos (app, SDK, helper, extension, update host):
  warren-extension `docs/ARCHITECTURE.md`.

## Gates (the CI order, `.github/workflows/ci.yml`)

```bash
git submodule update --init   # warren-vectors; pnpm does not fetch it
pnpm install
pnpm build       # FIRST: workspace deps resolve types from dist/, so build precedes typecheck/test on a clean tree
pnpm lint        # biome
pnpm typecheck   # tsc --noEmit per package
pnpm test        # vitest, replays the golden vectors
```

All green before any commit; CI adds `pnpm coverage` (v8, thresholds enforced).
The native addon's crate (`packages/node/native/warren-napi`) goes through fmt,
clippy and its tests in the `native-host` job; the addon itself is built by the
dispatched `native-prebuilds.yml`, or locally per `packages/node/native/README.md`.
Datapath features are additionally validated against a real exit / the real
daemon: `CONTRIBUTING.md`, "Live validations".

Runners: Linux and Windows jobs run on GitHub-hosted runners (`ubuntu-24.04`,
`ubuntu-24.04-arm`, `windows-2025`), macOS jobs on the self-hosted Mac.
native-prebuilds.yml `linux-x64` builds a glibc-linked addon shipped to users,
so it runs inside the Debian 11 job image `ghcr.io/warrenbrowse/warren-ci-linux`
(glibc 2.31 floor; ubuntu-24.04 would raise it to 2.39). Every Windows leg (ci.yml `js-windows`, native-prebuilds.yml
`addon-windows`, release-host.yml `build-windows`) runs its
`scripts/ci/codemagic/*.sh` phases in Git Bash under `watchdog.sh`, a
byte-identical copy of warren-app's; `test-watchdog.sh` fails CI if a workflow
step runs one of those scripts outside it.

## Downstream consumer

`warren-extension` consumes these packages via `link:../warren-sdk-ts/packages/*`
and its CI clones this repo, so a breaking change to a package's public surface
breaks that repo. Keep it green, or fix it in the same push, when you change a
published surface.
