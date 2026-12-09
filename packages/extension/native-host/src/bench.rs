//! What differs in a bench build of the helper (`--features bench`, binary
//! `warren-host-bench`, configuration in [`crate::bench_config`]): the API and
//! the keys the engine pins, the version line, the state directory, and the
//! commands it refuses. A product build answers each of these as before.
//!
//! What keeps a bench build out of a release: its build script refuses to run
//! on CI; its binary has its own name (a compile-time check ties the feature to
//! that name, both ways); its `--version` says BENCH, which the release
//! packaging refuses (`scripts/ci/refuse-bench-helper.sh`); and it never
//! installs itself, so it cannot replace a user's registered helper.

use std::path::{Path, PathBuf};

use warren_sdk::product::{Channel, UnprovisionedAnchor};

/// Whether this is a bench build.
pub const IS_BENCH: bool = cfg!(feature = "bench");

/// The API and the keys the engine is pinned to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Endpoint {
    /// The API base URL.
    pub api_base: String,
    /// The keys the signed exit list and directory envelope must verify under.
    pub server_pins: Vec<String>,
    /// The offline roots the directory's operational key must chain to.
    pub root_pins: Vec<String>,
    /// The environment whose composite anchors the `/v3` documents are
    /// verified under, followed along their succession chains: the
    /// channel's, `None` in a bench build, whose stack signs under no
    /// anchor of this build.
    pub composite_environment: Option<warren_sdk::product::Environment>,
}

/// The endpoint for `channel`: the product's, with the channel's key sets
/// from the contract's table, or in a bench build the bench's for every
/// channel, the product's keys replaced rather than joined.
///
/// # Errors
///
/// [`UnprovisionedAnchor`] for a channel the table holds no key for: an
/// empty pin set would let the engine trust the first key it meets.
pub fn endpoint(channel: Channel) -> Result<Endpoint, UnprovisionedAnchor> {
    #[cfg(feature = "bench")]
    {
        let _ = channel;
        let split = |list: &str| list.split(',').map(str::to_owned).collect();
        Ok(Endpoint {
            api_base: env!("WARREN_BENCH_API_BASE").to_owned(),
            server_pins: split(env!("WARREN_BENCH_SERVER_PINS")),
            root_pins: split(env!("WARREN_BENCH_ROOT_PINS")),
            composite_environment: None,
        })
    }
    #[cfg(not(feature = "bench"))]
    {
        let anchors = warren_sdk::product::TrustAnchors::resolve(channel, None, None)?;
        Ok(Endpoint {
            api_base: channel.api_url().to_owned(),
            server_pins: anchors.server_pubkeys_hex,
            root_pins: anchors.multihop_root_pubkeys_hex,
            composite_environment: anchors.composite_environment,
        })
    }
}

/// The marker a bench build's `--version` carries, and so its binary: the
/// release packaging refuses any file holding it
/// (`scripts/ci/refuse-bench-helper.py`). The text exists only in a bench
/// build (it is chosen by `cfg`, not by a branch the optimizer may keep).
#[cfg(feature = "bench")]
pub const BENCH_MARKER: &str = "BENCH, not for release";

/// The line `--version` prints.
#[must_use]
pub fn version_line(channel: Channel) -> String {
    let version = env!("CARGO_PKG_VERSION");
    #[cfg(feature = "bench")]
    {
        format!(
            "warren-host-bench {version} ({BENCH_MARKER}: {})",
            endpoint(channel)
                .map(|end| end.api_base)
                .unwrap_or_default()
        )
    }
    #[cfg(not(feature = "bench"))]
    {
        format!("warren-host {version} ({} channel)", channel.name())
    }
}

/// Where the helper keeps its anti-rollback floors and device files: the
/// product's state directory, or in a bench build a directory next to the
/// bench binary, so a bench's generations never reach the floors of the
/// helper the user has installed.
#[must_use]
pub fn state_root(product_dir: PathBuf, own_dir: Option<&Path>) -> Option<PathBuf> {
    if IS_BENCH {
        own_dir.map(|dir| dir.join("warren-host-bench-state"))
    } else {
        Some(product_dir)
    }
}

/// Why a bench build refuses a command that would touch the user's browsers
/// (`install`, `uninstall`, `status` read or write the real registrations), or
/// `None`.
#[must_use]
pub fn refusal(command: &str) -> Option<String> {
    #[cfg(feature = "bench")]
    {
        Some(format!(
            "a bench helper never runs `{command}`: it would replace or read the registration of the helper this account has installed; register it in a throwaway browser profile instead"
        ))
    }
    #[cfg(not(feature = "bench"))]
    {
        let _ = command;
        None
    }
}

/// Whether two strings are equal, at compile time.
#[must_use]
pub const fn same(a: &str, b: &str) -> bool {
    let (a, b) = (a.as_bytes(), b.as_bytes());
    if a.len() != b.len() {
        return false;
    }
    let mut i = 0;
    while i < a.len() {
        if a[i] != b[i] {
            return false;
        }
        i += 1;
    }
    true
}

/// The name of the bench binary; the product binary is `warren-host`.
pub const BENCH_BIN: &str = "warren-host-bench";

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bench_config::{bench_build_refusal, parse_bench_config};
    use warren_sdk::product;

    const KEY_A: &str = "f76e7dae9bd8e71040c556d9e43c40b83cdfba29e25a2fc3dece5b65312a421e";
    const KEY_B: &str = "a2a61005de3cca27c8581499e52178aaa76c449aeab47e9ded682524b61260b4";

    #[test]
    fn a_bench_build_never_runs_on_ci_nor_without_its_configuration() {
        assert!(bench_build_refusal(true, Some("/b/bench.json")).is_some());
        assert!(bench_build_refusal(false, None).is_some());
        assert!(bench_build_refusal(false, Some("")).is_some());
        assert_eq!(bench_build_refusal(false, Some("/b/bench.json")), None);
    }

    #[test]
    fn the_configuration_pins_every_key_and_keeps_the_api_in_tls() {
        let ok = format!(
            r#"{{"apiBase":"https://bench.example/","serverPubkeysHex":["{KEY_A}"],"multihopRootPubkeysHex":["{KEY_B}"]}}"#
        );
        let config = parse_bench_config(&ok).unwrap();
        assert_eq!(config.api_base, "https://bench.example");
        assert_eq!(config.server_pubkeys_hex, vec![KEY_A.to_owned()]);
        assert_eq!(config.multihop_root_pubkeys_hex, vec![KEY_B.to_owned()]);

        for bad in [
            format!(r#"{{"apiBase":"http://bench.example","serverPubkeysHex":["{KEY_A}"],"multihopRootPubkeysHex":["{KEY_B}"]}}"#),
            format!(r#"{{"apiBase":"https://bench.example","serverPubkeysHex":[],"multihopRootPubkeysHex":["{KEY_B}"]}}"#),
            format!(r#"{{"apiBase":"https://bench.example","serverPubkeysHex":["{KEY_A}"]}}"#),
            format!(r#"{{"apiBase":"https://bench.example","serverPubkeysHex":["{}"],"multihopRootPubkeysHex":["{KEY_B}"]}}"#, KEY_A.to_uppercase()),
            r#"{"apiBase":"https://bench.example","serverPubkeysHex":["ab"],"multihopRootPubkeysHex":["cd"]}"#.to_owned(),
            "not json".to_owned(),
        ] {
            assert!(parse_bench_config(&bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn same_compares_whole_strings() {
        assert!(same(BENCH_BIN, "warren-host-bench"));
        assert!(!same(BENCH_BIN, "warren-host"));
        assert!(!same("warren-host-benci", BENCH_BIN));
    }

    #[cfg(not(feature = "bench"))]
    #[test]
    fn a_product_build_pins_the_product_and_says_its_channel() {
        let end = endpoint(Channel::Beta).expect("beta is provisioned");
        assert_eq!(end.api_base, Channel::Beta.api_url());
        assert_eq!(end.server_pins, vec![product::SERVER_PUBKEY_HEX.to_owned()]);
        assert_eq!(
            end.root_pins,
            vec![product::MULTIHOP_ROOT_PUBKEY_HEX.to_owned()]
        );
        let refused = endpoint(Channel::Prod).expect_err("prod has no key in the table");
        assert_eq!(refused.anchor, product::Anchor::ServerKey);
        for channel in [Channel::Prod, Channel::Beta] {
            let line = version_line(channel);
            assert_eq!(
                line,
                format!(
                    "warren-host {} ({} channel)",
                    env!("CARGO_PKG_VERSION"),
                    channel.name()
                )
            );
            assert!(!line.contains("BENCH"));
        }
        assert_eq!(
            state_root(PathBuf::from("/s"), Some(Path::new("/bin"))),
            Some(PathBuf::from("/s"))
        );
        assert_eq!(refusal("install"), None);
    }

    #[cfg(feature = "bench")]
    #[test]
    fn a_bench_build_replaces_the_product_keys_says_bench_and_keeps_out_of_the_real_helper() {
        for channel in [Channel::Prod, Channel::Beta] {
            let end = endpoint(channel).expect("a bench names its keys");
            assert_ne!(end.api_base, Channel::Prod.api_url());
            assert_ne!(end.api_base, Channel::Beta.api_url());
            assert!(
                !end.server_pins
                    .iter()
                    .any(|k| k == product::SERVER_PUBKEY_HEX)
            );
            assert!(
                !end.root_pins
                    .iter()
                    .any(|k| k == product::MULTIHOP_ROOT_PUBKEY_HEX)
            );
            assert!(!end.server_pins.is_empty() && !end.root_pins.is_empty());
            let line = version_line(channel);
            assert!(
                line.starts_with("warren-host-bench ") && line.contains("BENCH"),
                "{line}"
            );
        }
        assert_eq!(
            state_root(PathBuf::from("/s"), Some(Path::new("/bin"))),
            Some(PathBuf::from("/bin/warren-host-bench-state"))
        );
        assert_eq!(state_root(PathBuf::from("/s"), None), None);
        for command in ["install", "uninstall", "status"] {
            assert!(refusal(command).is_some(), "{command}");
        }
    }
}
