//! `warren-host-bench`: the helper pointed at a bench (see
//! [`warren_native_host::bench`]). Built only with
//! `cargo build --release --features bench --bin warren-host-bench` and a
//! `WARREN_HOST_BENCH_CONFIG`; never on CI, never shipped.

include!("main.rs");
