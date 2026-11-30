mod rules;
mod protos;
mod sniffer;
mod settings;
mod socks5;
mod stats;

mod tproxy;
mod redirect;
mod utils;
mod profiler;

use std::sync::OnceLock;
use redirect::redirect_worker;
use tokio::try_join;

use std::sync::Arc;
use tokio::sync::RwLock;

use settings::Settings;

use anyhow::anyhow;
use anyhow::Result;
use tracing::{error, info};
use tracing_subscriber;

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

            let new_pprof_config = new_settings.pprof.clone();

            *get_settings().write().await = new_settings;
            tracing::info!("Settings reloaded successfully.");


            // Handle Profiler update
            let mut store = profiler_store
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let current_path = store.as_ref().map(|p| p.path.clone());

            if current_path != new_pprof_config {
                // Configuration changed

                // 1. Stop old profiler if exists
                // Drop will handle flamegraph generation
                let _ = store.take();

                // 2. Start new profiler if enabled
                if let Some(path) = new_pprof_config {
                    tracing::info!("Starting profiler at {}", path);
                    *store = Some(profiler::start(&path)?);
                }
            }
        }
    }
    #[cfg(not(unix))]
    {
        // Suppress unused variable warning on non-unix
        let _ = profiler_store;
        std::future::pending::<()>().await;
        Ok(())
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    init_logging();
    init_settings()?;

    let settings = get_settings().read().await;

    let exe_hash = {
        use std::hash::{Hash, Hasher};
        let mut hasher = std::collections::hash_map::DefaultHasher::new();
        if let Ok(exe_path) = std::env::current_exe() {
            if let Ok(bytes) = std::fs::read(&exe_path) {
                bytes.hash(&mut hasher);
            }
        }
        hasher.finish()
    };
    info!(
        "rfor {} [exe_hash={:016x}], settings:\n{}",
        env!("CARGO_PKG_VERSION"),
        exe_hash,
        settings.to_yaml()
    );

    #[cfg(target_os = "macos")]
    if matches!(settings.intercept_mode, settings::InterceptMode::MANUAL) {
        if let Some(iface) = settings.egress_interface.as_deref() {
            tproxy::configure_manual_egress(iface)?;
            info!("macOS manual egress interface bound: {}", iface);
        }
    }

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
                redirect_worker(),
                stats::stats_logger_worker(),
                reload_worker(profiler_store.clone())
            )
            .map(|_| ())
        } => res,
        _ = tokio::signal::ctrl_c() => {
            tracing::info!("Received Ctrl+C, shutting down...");
            Ok(())
        }
    };

    // A failure in any non-tproxy worker (or Ctrl-C winning the select) can
    // cancel tproxy_worker before its own cleanup runs. Always run the
    // idempotent environment cleanup from the main exit path so local-traffic
    // routes and PF anchors cannot be left behind by an ordinary error exit.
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
