// `warren-host`: see the crate docs of `warren_native_host`. The bench binary
// `warren-host-bench` (`src/bench_main.rs`) includes this same file, built with
// `--features bench`, so it holds no inner attribute (`include!` refuses one);
// the crate's lints forbid unsafe code in both.

use std::io::{BufRead, IsTerminal, Write};
use std::path::PathBuf;
use std::process::ExitCode;

use warren_native_host::bench;
use warren_native_host::cli::{self, Invocation, USAGE};
use warren_native_host::engine::EngineBackend;
use warren_native_host::host::{self, HostExit};
use warren_native_host::ids::{Allowlist, BUILD_CHANNEL, Caller, ExtraIds};
use warren_native_host::install::{self, Platform};

// The bench feature and the bench binary name go together: the product
// binary can never be built pointed at a bench, nor the bench one without it.
const _: () = assert!(
    cfg!(feature = "bench") == bench::same(env!("CARGO_BIN_NAME"), bench::BENCH_BIN),
    "warren-host is never built with the bench feature, and warren-host-bench only with it"
);

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args_os()
        .skip(1)
        .map(|a| a.to_string_lossy().into_owned())
        .collect();
    match cli::parse(&args) {
        Ok(Invocation::Host(caller)) => run_host(&caller),
        Ok(Invocation::Install { .. }) if bench::IS_BENCH => refused("install"),
        Ok(Invocation::Uninstall) if bench::IS_BENCH => refused("uninstall"),
        Ok(Invocation::Status) if bench::IS_BENCH => refused("status"),
        Ok(Invocation::Install { extra, interactive }) => {
            let code = run_install(&extra, interactive);
            if interactive && cfg!(windows) && std::io::stdin().is_terminal() {
                // A double-clicked console closes with the process: keep the
                // result on screen until it has been read.
                print!("Press Enter to close.");
                let _ = std::io::stdout().flush();
                let _ = std::io::stdin().lock().read_line(&mut String::new());
            }
            code
        }
        Ok(Invocation::Uninstall) => run_uninstall(),
        Ok(Invocation::Status) => run_status(),
        Ok(Invocation::Version) => {
            println!("{}", version_line());
            ExitCode::SUCCESS
        }
        Ok(Invocation::Help) => {
            print!("{USAGE}");
            ExitCode::SUCCESS
        }
        Err(message) => {
            eprintln!("warren-host: {message}\n\n{USAGE}");
            ExitCode::from(2)
        }
    }
}

fn version_line() -> String {
    bench::version_line(BUILD_CHANNEL)
}

fn refused(command: &str) -> ExitCode {
    eprintln!(
        "warren-host-bench: {}",
        bench::refusal(command).unwrap_or_default()
    );
    ExitCode::from(2)
}

/// The directory of the running binary: the ids recorded at install time
/// live next to it.
fn own_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|exe| exe.parent().map(PathBuf::from))
}

fn run_host(caller: &Caller) -> ExitCode {
    let extra = own_dir()
        .map(|dir| ExtraIds::load(&dir.join(ExtraIds::FILE_NAME)))
        .unwrap_or_default();
    if !Allowlist::new(BUILD_CHANNEL, &extra).admits(caller) {
        // stderr only: stdout belongs to the browser's framing.
        eprintln!("warren-host: this extension is not allowed to use the helper");
        return ExitCode::from(1);
    }
    let state_root = match Platform::current() {
        Ok(platform) => bench::state_root(platform.state_dir(), own_dir().as_deref()),
        Err(e) => {
            eprintln!("warren-host: {e}");
            return ExitCode::from(1);
        }
    };
    let Some(state_root) = state_root else {
        eprintln!("warren-host: the bench helper cannot locate its own directory");
        return ExitCode::from(1);
    };
    let runtime = match tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
    {
        Ok(runtime) => runtime,
        Err(_) => {
            eprintln!("warren-host: cannot start the async runtime");
            return ExitCode::from(1);
        }
    };
    let exit = runtime.block_on(host::serve(
        EngineBackend::new(state_root),
        tokio::io::stdin(),
        tokio::io::stdout(),
        stop_signal(),
    ));
    // The stdin reader parks a blocking thread that only the process exit
    // releases; do not wait for it.
    runtime.shutdown_background();
    match exit {
        HostExit::EndOfStream | HostExit::Signalled => ExitCode::SUCCESS,
        HostExit::CorruptStream => {
            eprintln!("warren-host: corrupt message from the browser, tunnel torn down");
            ExitCode::from(1)
        }
    }
}

/// Resolves when the process is asked to stop. A handler that cannot be
/// registered never resolves: the helper then lives until the browser closes
/// the pipe, rather than stopping at launch.
async fn stop_signal() {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{SignalKind, signal};
        let terminate = async {
            match signal(SignalKind::terminate()) {
                Ok(mut term) => {
                    term.recv().await;
                }
                Err(_) => std::future::pending::<()>().await,
            }
        };
        let interrupt = async {
            if tokio::signal::ctrl_c().await.is_err() {
                std::future::pending::<()>().await;
            }
        };
        tokio::select! {
            () = terminate => {}
            () = interrupt => {}
        }
    }
    #[cfg(not(unix))]
    {
        if tokio::signal::ctrl_c().await.is_err() {
            std::future::pending::<()>().await;
        }
    }
}

/// `error` and every cause under it, for a person reading a terminal.
fn describe(error: &dyn std::error::Error) -> String {
    let mut text = error.to_string();
    let mut source = error.source();
    while let Some(cause) = source {
        text.push_str(": ");
        text.push_str(&cause.to_string());
        source = cause.source();
    }
    text
}

fn run_install(extra: &ExtraIds, interactive: bool) -> ExitCode {
    let result = Platform::current().and_then(|platform| {
        let source = std::env::current_exe().map_err(|source| install::InstallError::Io {
            action: "locate",
            path: PathBuf::from("the running helper"),
            source,
        })?;
        install::install(&platform, &source, extra)
    });
    match result {
        Ok(report) => {
            if report.detected {
                println!(
                    "Warren helper installed for: {}. Go back to your browser, it is detected automatically.",
                    report.browsers.join(", ")
                );
            } else {
                println!(
                    "Warren helper installed. No browser was found yet, so it is registered for every supported browser: {}. Go back to your browser, it is detected automatically.",
                    report.browsers.join(", ")
                );
            }
            if !interactive {
                println!("Helper: {}", report.binary.display());
            }
            ExitCode::SUCCESS
        }
        Err(e) => {
            eprintln!("warren-host: installation failed: {}", describe(&e));
            ExitCode::from(1)
        }
    }
}

fn run_uninstall() -> ExitCode {
    let platform = match Platform::current() {
        Ok(platform) => platform,
        Err(e) => {
            eprintln!("warren-host: {e}");
            return ExitCode::from(1);
        }
    };
    let report = install::uninstall(&platform);
    for path in &report.removed {
        println!("removed {}", path.display());
    }
    for path in &report.left {
        eprintln!(
            "could not remove {} (close every browser, then run uninstall again)",
            path.display()
        );
    }
    if report.left.is_empty() {
        println!("Warren helper uninstalled.");
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    }
}

fn run_status() -> ExitCode {
    let platform = match Platform::current() {
        Ok(platform) => platform,
        Err(e) => {
            eprintln!("warren-host: {e}");
            return ExitCode::from(1);
        }
    };
    println!("{}", version_line());
    let binary = platform.binary_path();
    let installed = if binary.exists() {
        "installed"
    } else {
        "not installed"
    };
    println!("helper: {} ({installed})", binary.display());
    for (browser, registered) in install::registrations(&platform) {
        let mark = if registered { "registered" } else { "-" };
        println!("  {:<14} {mark}", browser.name);
    }
    ExitCode::SUCCESS
}
