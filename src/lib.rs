pub mod profiler;
pub mod protos;
pub mod redirect;
pub mod rules;
pub mod settings;
pub mod sniffer;
pub mod socks5;
pub mod stats;
pub mod tproxy;
pub mod utils;

#[cfg(target_os = "macos")]
pub mod ne_macos;

use std::sync::{Arc, OnceLock};

use anyhow::{anyhow, Result};
use tokio::sync::RwLock;
use tokio::try_join;
use tracing::{error, info};

use settings::Settings;

static SETTINGS: OnceLock<Arc<RwLock<Settings>>> = OnceLock::new();

pub fn get_settings() -> &'static Arc<RwLock<Settings>> {
    SETTINGS.get_or_init(|| {
        // main() runs init_settings() first; this fallback only guards
        // against get_settings() being called before initialization and
        // cannot return a Result from a static initializer.
        match Settings::new() {
            Ok(settings) => Arc::new(RwLock::new(settings)),
            Err(err) => {
                error!("Failed to load settings: {}", err);
                std::process::exit(1);
            }
        }
    })
}

pub fn init_settings() -> Result<()> {
    let settings = Arc::new(RwLock::new(Settings::new()?));
    SETTINGS
        .set(settings)
        .map_err(|_| anyhow!("settings already initialized"))
}

/// Initialize or atomically replace the global `Settings` for embedded hosts
/// (such as the macOS `NETransparentProxyProvider` system extension).
pub async fn replace_settings(settings: Settings) {
    if let Some(lock) = SETTINGS.get() {
        *lock.write().await = settings;
        return;
    }
    if let Err(rejected) = SETTINGS.set(Arc::new(RwLock::new(settings))) {
        let new_settings = Arc::try_unwrap(rejected)
            .ok()
            .map(|rw| rw.into_inner());
        if let (Some(lock), Some(s)) = (SETTINGS.get(), new_settings) {
            *lock.write().await = s;
        }
    }
}

async fn reload_worker(
    profiler_store: Arc<std::sync::Mutex<Option<profiler::Profiler>>>,
) -> Result<()> {
    #[cfg(unix)]
    {
        use tokio::signal::unix::{signal, SignalKind};
        let mut sighup = signal(SignalKind::hangup())?;

        loop {
            sighup.recv().await;
            tracing::info!("Received SIGHUP, reloading settings...");

            let new_settings = match Settings::load() {
                Ok(s) => s,
                Err(e) => {
                    tracing::error!("Failed to reload settings: {}", e);
                    continue;
                }
            };
            #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")))]
            if let Err(e) = tproxy::validate_cli_settings(&new_settings) {
                tracing::error!("Rejecting reloaded settings: {}", e);
                continue;
            }

            let new_pprof_config = new_settings.pprof.clone();

            crate::rules::clear_socks5_udp_unsupported_cache();
            *get_settings().write().await = new_settings;
            tracing::info!("Settings reloaded successfully.");

            let mut store = profiler_store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let current_path = store.as_ref().map(|p| p.path.clone());

            if current_path != new_pprof_config {
                let _ = store.take();
                if let Some(path) = new_pprof_config {
                    tracing::info!("Starting profiler at {}", path);
                    *store = Some(profiler::start(&path)?);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        let _ = profiler_store;
        std::future::pending::<()>().await;
        Ok(())
    }
}

#[cfg(unix)]
fn is_executable_file(path: &std::path::Path) -> bool {
    use std::os::unix::fs::PermissionsExt;

    std::fs::metadata(path)
        .map(|meta| meta.is_file() && (meta.permissions().mode() & 0o111 != 0))
        .unwrap_or(false)
}

#[cfg(not(unix))]
fn is_executable_file(path: &std::path::Path) -> bool {
    path.is_file()
}

/// Resolve the running executable without relying on `std::env::current_exe()`.
///
/// Rust 1.100.1's OpenBSD implementation of `current_exe()` uses
/// `KERN_PROC_ARGV` and panics when the returned size is not pointer-aligned.
/// Resolve `argv[0]` directly (with `PATH` lookup for bare command names,
/// checking executable permissions on Unix) and anchor relative paths to `cwd`.
pub fn executable_path() -> Option<std::path::PathBuf> {
    let arg0 = std::env::args_os().next()?;
    if arg0.is_empty() {
        return None;
    }

    let arg0 = std::path::PathBuf::from(arg0);
    let resolved = if arg0.is_absolute() || arg0.components().count() > 1 {
        arg0
    } else {
        let path = std::env::var_os("PATH")?;
        std::env::split_paths(&path).find_map(|dir| {
            let candidate = dir.join(&arg0);
            is_executable_file(&candidate).then_some(candidate)
        })?
    };

    if resolved.is_absolute() {
        Some(resolved)
    } else {
        Some(
            std::env::current_dir()
                .map(|cwd| cwd.join(&resolved))
                .unwrap_or(resolved),
        )
    }
}

fn executable_hash() -> Option<u64> {
    use std::hash::{Hash, Hasher};

    let exe_path = executable_path()?;
    let bytes = std::fs::read(exe_path).ok()?;
    let mut hasher = std::collections::hash_map::DefaultHasher::new();
    bytes.hash(&mut hasher);
    Some(hasher.finish())
}

pub async fn run_cli_main() -> Result<()> {
    init_logging();
    init_settings()?;

    let settings = get_settings().read().await;
    #[cfg(not(any(target_os = "linux", target_os = "freebsd", target_os = "openbsd")))]
    tproxy::validate_cli_settings(&settings)?;

    let exe_hash = executable_hash()
        .map(|hash| format!("{hash:016x}"))
        .unwrap_or_else(|| "unavailable".to_owned());
    info!(
        "rfor {} [exe_hash={}], settings:\n{}",
        env!("CARGO_PKG_VERSION"),
        exe_hash,
        settings.to_yaml()
    );

    let profiler = settings
        .pprof
        .as_ref()
        .map(|path| profiler::start(path))
        .transpose()?;
    drop(settings);

    let profiler_store = Arc::new(std::sync::Mutex::new(profiler));

    // Poll top-level workers directly inside `try_join!` rather than detached `tokio::spawn`
    // tasks so that when any worker or signal exits `select!`, all worker futures are dropped
    // synchronously before `main()` runs `tproxy::clean_environment()`.
    let result = tokio::select! {
        res = async {
            try_join!(
                tproxy::tproxy_worker(),
                socks5::socks5_worker(),
                redirect::redirect_worker(),
                stats::stats_logger_worker(),
                reload_worker(profiler_store.clone())
            )
            .map(|_| ())
        } => res,
        _ = utils::wait_for_shutdown_signal() => {
            Ok(())
        }
    };

    match result {
        Ok(()) => {
            tproxy::clean_environment().await?;
            Ok(())
        }
        Err(err) => {
            if let Err(cleanup_err) = tproxy::clean_environment().await {
                error!("tproxy cleanup failed after error: {:#}", cleanup_err);
            }
            Err(err)
        }
    }
}

fn init_logging() {
    use std::io::IsTerminal;

    let env_filter = tracing_subscriber::EnvFilter::try_from_default_env()
        .unwrap_or_else(|_| "rfor=info".into());

    // Only emit ANSI escapes when both streams are interactive terminals so
    // redirected logs (e.g. rc.subr -> syslog) stay plain text.
    tracing_subscriber::fmt()
        .with_env_filter(env_filter)
        .with_ansi(std::io::stdout().is_terminal() && std::io::stderr().is_terminal())
        .with_target(true)
        .with_thread_ids(false)
        .with_file(true)
        .with_line_number(true)
        .init();
}
