mod api;
mod auth;
mod cli;
mod config;
mod geodata;
mod network;
mod plugins;
mod stats;
mod storage;
mod users;

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, ensure};
use core_runtime::{hardware::HardwareProfile, panel};
use tokio::runtime::Builder;

fn main() -> std::process::ExitCode {
    match run() {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

fn run() -> Result<()> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if cli::requested(&args) {
        return cli::follow();
    }
    match args.as_slice() {
        [cmd] if cmd == "version" => {
            println!("rusty {}", env!("CARGO_PKG_VERSION"));
            return Ok(());
        }
        [cmd, flag, path] if cmd == "check" && flag == "-c" => {
            let runtime = Builder::new_current_thread().enable_all().build()?;
            let _guard = runtime.enter();
            return panel::load(Path::new(path))
                .and_then(|root| panel::check(&root))
                .map_err(|error| anyhow::anyhow!(panel::message(&error)));
        }
        [cmd] if cmd == "import-traffic" => {
            let root = std::env::var_os("TACHYON_DATA_DIR").context("missing staging directory")?;
            core_runtime::clash_state::import_traffic(Path::new(&root), std::io::stdin().lock())?;
            println!("traffic imported");
            return Ok(());
        }
        [] => {}
        [cmd] if cmd == "run" => {}
        _ => anyhow::bail!("usage: rusty version | check -c profile.json | run | xlogs | xerrors"),
    }

    let port: u16 = std::env::var("NODE_PORT")
        .context("missing NODE_PORT")?
        .parse()
        .context("invalid NODE_PORT")?;
    ensure!(port != 0, "invalid NODE_PORT");
    let auth = auth::Auth::load().context("invalid SECRET_KEY or TLS configuration")?;
    let disable_hash_check = match std::env::var("DISABLE_HASHED_SET_CHECK").as_deref() {
        Ok("true") => true,
        Ok("false" | "") | Err(std::env::VarError::NotPresent) => false,
        _ => anyhow::bail!("DISABLE_HASHED_SET_CHECK must be true or false"),
    };
    #[cfg(target_os = "linux")]
    raise_rlimit_nofile();
    storage::open().map_err(|e| anyhow::anyhow!("storage: {e:#}"))?;
    let _logs = cli::open()?;
    let hw = HardwareProfile::detect();
    let runtime = Builder::new_multi_thread()
        .worker_threads(hw.workers)
        .max_blocking_threads(hw.max_blocking_threads)
        .enable_all()
        .build()?;
    let result = runtime.block_on(async {
        plugins::recover().await.context("recovering nft tables")?;
        let (control, shutdown, owner) = config::channel(disable_hash_check);
        // Keep profile work on the calling thread, outside the I/O workers.
        let network = tokio::spawn(network::poll());
        tokio::spawn(core_runtime::clash_state::recover_traffic());
        let mut server = tokio::spawn(api::serve(port, auth, control));
        tokio::pin!(owner);
        let result = tokio::select! {
            result = &mut server => {
                let _ = shutdown.send(());
                tokio::time::timeout(Duration::from_secs(10), owner).await
                    .context("core shutdown timed out")?;
                result?
            }
            () = &mut owner => server.await?,
        };
        network.abort();
        result
    });
    runtime.shutdown_timeout(Duration::from_secs(1));
    core_runtime::clash_state::persist_traffic();
    result
}

#[cfg(target_os = "linux")]
fn raise_rlimit_nofile() {
    let mut rlim = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    unsafe {
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut rlim) != 0 {
            eprintln!(
                "warning: getrlimit(RLIMIT_NOFILE): {}",
                std::io::Error::last_os_error()
            );
            return;
        }
        // Raise the soft limit without exceeding the inherited hard limit.
        let target = rlim.rlim_max.min(65535);
        if rlim.rlim_cur < target {
            rlim.rlim_cur = target;
            if libc::setrlimit(libc::RLIMIT_NOFILE, &rlim) != 0 {
                eprintln!(
                    "warning: setrlimit(RLIMIT_NOFILE): {}",
                    std::io::Error::last_os_error()
                );
            }
        }
    }
}
