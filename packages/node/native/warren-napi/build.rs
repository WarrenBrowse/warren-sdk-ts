//! napi's build setup, and a bench build's configuration (`--features bench`):
//! the same file and checks as the helper's (`bench_config.rs` of the native
//! host), refused on CI.

// The addon reads the API and the roots; the server keys are the caller's.
#[allow(dead_code)]
#[path = "../../../extension/native-host/src/bench_config.rs"]
mod bench_config;

fn main() {
    napi_build::setup();
    println!("cargo:rerun-if-changed=build.rs");
    println!("cargo:rerun-if-changed=../../../extension/native-host/src/bench_config.rs");
    if std::env::var_os("CARGO_FEATURE_BENCH").is_none() {
        return;
    }
    println!("cargo:rerun-if-env-changed=CI");
    println!(
        "cargo:rerun-if-env-changed={}",
        bench_config::BENCH_CONFIG_ENV
    );
    let path = std::env::var(bench_config::BENCH_CONFIG_ENV).ok();
    if let Some(refusal) =
        bench_config::bench_build_refusal(std::env::var_os("CI").is_some(), path.as_deref())
    {
        panic!("{refusal}");
    }
    let path = path.unwrap_or_default();
    println!("cargo:rerun-if-changed={path}");
    let raw = std::fs::read_to_string(&path)
        .unwrap_or_else(|e| panic!("bench config {path} cannot be read: {e}"));
    let config = bench_config::parse_bench_config(&raw).unwrap_or_else(|e| panic!("{e}"));
    println!("cargo:rustc-env=WARREN_BENCH_API_BASE={}", config.api_base);
    println!(
        "cargo:rustc-env=WARREN_BENCH_ROOT_PINS={}",
        config.multihop_root_pubkeys_hex.join(",")
    );
}
