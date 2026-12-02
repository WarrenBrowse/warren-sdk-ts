//! The configuration of a bench build, read at build time: the helper (and the
//! napi addon, whose build script includes this file) pointed at an isolated
//! test fleet with its own API and throwaway keys.
//!
//! `WARREN_HOST_BENCH_CONFIG=<path to a JSON file>` names it, in the same
//! format as the extension's `WARREN_BENCH_CONFIG`, so one file serves both:
//! `{"apiBase": "https://...", "serverPubkeysHex": [..], "multihopRootPubkeysHex": [..]}`.
//! The bench's keys replace the product's; nothing is relaxed, so a bench build
//! still refuses a document signed by any other key.
//!
//! This file depends on `serde_json` only, so a build script can include it.

/// The environment variable naming the bench configuration file.
pub const BENCH_CONFIG_ENV: &str = "WARREN_HOST_BENCH_CONFIG";

/// A bench the build is pointed at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BenchConfig {
    /// The bench API, `https` only.
    pub api_base: String,
    /// The keys the bench signs its exit list and directory envelope with.
    pub server_pubkeys_hex: Vec<String>,
    /// The offline roots the bench directory's operational key chains to.
    pub multihop_root_pubkeys_hex: Vec<String>,
}

fn keys(value: Option<&serde_json::Value>, name: &str) -> Result<Vec<String>, String> {
    let list = value
        .and_then(serde_json::Value::as_array)
        .filter(|list| !list.is_empty())
        .ok_or_else(|| format!("bench config: {name} must name at least one key"))?;
    list.iter()
        .map(|key| {
            key.as_str()
                .filter(|k| {
                    k.len() == 64 && k.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
                })
                .map(str::to_owned)
                .ok_or_else(|| {
                    format!("bench config: {name} holds a value that is not a 64-hex key")
                })
        })
        .collect()
}

/// Reads a bench configuration. Refuses one that would leave a key unpinned,
/// the API in clear, or a value that cannot be carried into the build.
pub fn parse_bench_config(raw: &str) -> Result<BenchConfig, String> {
    let value: serde_json::Value =
        serde_json::from_str(raw).map_err(|_| "bench config: not a JSON object".to_owned())?;
    let api_base = value
        .get("apiBase")
        .and_then(serde_json::Value::as_str)
        .filter(|base| {
            base.strip_prefix("https://")
                .is_some_and(|rest| !rest.is_empty() && !rest.contains(char::is_whitespace))
        })
        .ok_or_else(|| "bench config: apiBase must be an https URL".to_owned())?
        .trim_end_matches('/')
        .to_owned();
    Ok(BenchConfig {
        api_base,
        server_pubkeys_hex: keys(value.get("serverPubkeysHex"), "serverPubkeysHex")?,
        multihop_root_pubkeys_hex: keys(
            value.get("multihopRootPubkeysHex"),
            "multihopRootPubkeysHex",
        )?,
    })
}

/// Why a bench build must not run, or `None`: never on CI, which is where
/// release artifacts are built, and never without its configuration.
pub fn bench_build_refusal(ci: bool, config_path: Option<&str>) -> Option<&'static str> {
    if ci {
        return Some(
            "a bench build never runs on CI: CI builds what ships, and a bench build must never ship",
        );
    }
    if config_path.is_none_or(str::is_empty) {
        return Some(
            "a bench build needs WARREN_HOST_BENCH_CONFIG, the path of the bench's JSON configuration",
        );
    }
    None
}
