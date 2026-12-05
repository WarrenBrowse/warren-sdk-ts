#!/usr/bin/env bash
#
# native-prebuilds.yml `addon-windows`: the win32-x64 native proxy datapath
# addon, built against the pinned engine.
#
#   scripts/ci/codemagic/napi-windows.sh <prepare|build>
set -euo pipefail
source scripts/ci/codemagic/windows-env.sh

crate=packages/node/native/warren-napi

enter_tools() {
    install_rustup
    # The repo's rust-toolchain.toml governs the crate, as in host-windows.sh.
    (cd "$crate" && rustup toolchain install && rustup target add x86_64-pc-windows-msvc)
    install_node 20
}

case "${1:?usage: napi-windows.sh <prepare|build>}" in
    prepare)
        check_commit
        timed enter_tools
        timed engine_siblings "$crate" ../../../../..
        ;;
    build)
        enter_tools
        cd "$crate"
        # --dts keeps the generated typings away from the curated index.d.ts
        # (napi's default output path, left empty on cached builds).
        timed pnpm --package=@napi-rs/cli dlx napi build --release --platform \
            --target x86_64-pc-windows-msvc --dts index.generated.d.ts
        src="$(ls warren-napi.*.node | head -1)"
        test -n "$src"
        # napi names it win32-x64-msvc; the loader wants <platform>-<arch>.
        [ "$src" = warren-napi.win32-x64.node ] || mv "$src" warren-napi.win32-x64.node
        # Never a bench build (the addon's bench feature): its marker, the
        # check scripts/ci/refuse-bench-helper.py makes elsewhere.
        if grep -aqF 'BENCH, not for release' warren-napi.win32-x64.node; then
            echo "::error::the addon is a bench build: a bench build is never packaged" >&2; exit 1
        fi
        cd - > /dev/null
        export_outputs "$crate/warren-napi.win32-x64.node"
        ;;
    *) echo "unknown phase: $1" >&2; exit 2 ;;
esac
