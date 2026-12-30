use std::path::Path;
use std::process::ExitCode;

use core_runtime::panel;
use tokio::runtime::Builder;

fn check(path: Option<&Path>) -> anyhow::Result<()> {
    let root = match path {
        Some(path) => panel::load(path)?,
        None => panel::receive_profile("startup")?,
    };
    let runtime = Builder::new_current_thread().enable_all().build()?;
    let _guard = runtime.enter();
    panel::check(&root)
}

fn run() -> anyhow::Result<()> {
    #[cfg(target_os = "linux")]
    raise_rlimit_nofile();
    let root = panel::receive_profile("startup")?;
    let hw = core_runtime::hardware::HardwareProfile::detect();
    // Even with one worker, keep profile updates on the block_on thread
    // so the I/O worker can continue serving established connections.
    let runtime = Builder::new_multi_thread()
        .worker_threads(hw.workers)
        .event_interval(31)
        .max_blocking_threads(hw.max_blocking_threads)
        .enable_all()
        .build()?;
    let result = runtime.block_on(core_runtime::run(root));
    runtime.shutdown_timeout(std::time::Duration::from_millis(250));
    result
}

fn main() -> ExitCode {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    let result = match args.as_slice() {
        [cmd] if cmd == "version" => {
            println!("tachyon-core {}", env!("CARGO_PKG_VERSION"));
            return ExitCode::SUCCESS;
        }
        [cmd] if cmd == "check" => check(None),
        [cmd, flag, path] if cmd == "check" && flag == "-c" => check(Some(Path::new(path))),
        [cmd] if cmd == "run" => run(),
        _ => {
            eprintln!("usage: tachyon-core version | check [-c profile.json] | run");
            return ExitCode::FAILURE;
        }
    };
    if let Err(error) = result {
        eprintln!("{}", panel::message(&error));
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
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
