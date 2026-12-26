#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod autostart;
mod commands;
mod logfile;
mod tray;
mod update;

use commands::BridgeState;
use std::sync::Arc;
use tauri::{Manager, WebviewWindowBuilder};
use tokio::sync::Mutex;
use tutabridge_core::bridge::{BridgeHandle, BridgeStatus};
use tutabridge_core::{bridge_password, config};

fn main() {
    // Info by default, with the HTTP/2 + TLS transport firehose
    // (h2/hyper/rustls/mio) silenced. Debug logs are opt-in through RUST_LOG:
    // they show protocol commands, more than an always-on log should keep.
    const LOG_FILTER: &str =
        "info,h2=warn,hyper=warn,hyper_util=warn,rustls=warn,mio=warn,tokio_util=warn,want=warn";
    logfile::init(LOG_FILTER);
    tutabridge_core::util::harden_process();

    tokio_rustls::rustls::crypto::ring::default_provider()
        .install_default()
        .expect("Failed to install TLS crypto provider");

    let handle = BridgeHandle::new();
    let log_rx = handle.subscribe_logs();
    let stats_rx = handle.subscribe_stats();
    let activity_rx = handle.subscribe_activity();
    let shared = Arc::new(Mutex::new(handle));
    let hidden = autostart::is_hidden(std::env::args_os());

    let app = tauri::Builder::default()
        // Reopening the launcher restores the background instance instead
        // of starting another bridge on the same IMAP/SMTP ports.
        .plugin(tauri_plugin_single_instance::init(|app, args, _| {
            if !autostart::is_hidden(args) {
                tray::show_main_window(app);
            }
        }))
        .plugin(tauri_plugin_shell::init())
        .plugin(tauri_plugin_dialog::init())
        .plugin(tauri_plugin_updater::Builder::new().build())
        .manage(shared as BridgeState)
        .manage(commands::TotpState(std::sync::Mutex::new(None)))
        .manage(autostart::env_for_restart())
        .invoke_handler(tauri::generate_handler![
            commands::get_config,
            commands::save_config,
            commands::has_saved_session,
            commands::start_bridge,
            commands::submit_totp,
            commands::stop_bridge,
            commands::get_status,
            commands::get_stats,
            commands::get_bridge_password,
            commands::regenerate_bridge_password,
            commands::export_mails,
            commands::get_mcp_client_config,
            commands::log_frontend_error,
            update::check_update,
            update::install_update,
            update::get_app_version,
            update::pending_update,
            update::restart_app,
            autostart::get_start_at_login,
            autostart::set_start_at_login,
        ])
        .setup(move |app| {
            log::info!("TutaBridge {} starting", tutabridge_core::VERSION);
            if let Some(path) = logfile::path() {
                log::info!("Logging to {}", path.display());
            }
            create_main_window(app, !hidden)?;
            // macOS gives the focus to an app that starts: hand it back.
            #[cfg(target_os = "macos")]
            if hidden {
                app.hide()?;
            }
            if let Err(error) = tray::setup(app) {
                #[cfg(target_os = "macos")]
                app.set_activation_policy(tauri::ActivationPolicy::Regular);
                log::warn!("Tray unavailable; closing the window will exit: {error}");
            }

            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                stream_logs(app_handle, log_rx).await;
            });

            let app_handle = app.handle().clone();
            tauri::async_runtime::spawn(async move {
                stream_activity(app_handle, activity_rx).await;
            });

            tauri::async_runtime::spawn(update::run(app.handle().clone()));

            let app_handle = app.handle().clone();
            let stats_state = app.state::<BridgeState>().inner().clone();
            tauri::async_runtime::spawn(async move {
                stream_stats(app_handle, stats_rx, stats_state).await;
            });

            autostart::refresh();
            let app_handle = app.handle().clone();
            let state = app.state::<BridgeState>().inner().clone();
            tauri::async_runtime::spawn(async move {
                if hidden {
                    tokio::join!(
                        tray::show_window_without_tray(&app_handle),
                        autostart::start_hidden(app_handle.clone(), state),
                    );
                } else {
                    auto_start(&state).await;
                }
            });

            Ok(())
        })
        .on_window_event(tray::on_window_event)
        .build(tauri::generate_context!())
        .expect("error building TutaBridge");

    #[cfg(target_os = "macos")]
    let app = {
        let mut app = app;
        app.set_activation_policy(tauri::ActivationPolicy::Accessory);
        app
    };

    app.run(|_app, _event| {
        #[cfg(target_os = "macos")]
        if let tauri::RunEvent::Reopen { .. } = _event {
            tray::show_main_window(_app);
        }
    });
}

/// How a start with the saved session ended.
enum AutoStart {
    Started,
    /// Tuta is out of reach for now.
    RetryLater,
    /// No session yet, or an error that waiting does not solve.
    NeedsUser,
}

async fn auto_start(state: &BridgeState) -> AutoStart {
    let cfg = match config::load_config() {
        Ok(Some(cfg)) if !cfg.email.is_empty() => cfg,
        _ => return AutoStart::NeedsUser,
    };

    // Ensure bridge password exists (so the UI can display it)
    let (cfg, bridge_pw, _) = match bridge_password::ensure_async(cfg).await {
        Ok(resolved) => resolved,
        Err(e) => {
            let msg = format!("Bridge password setup failed: {e}");
            state.lock().await.fail_start(msg).await;
            return AutoStart::NeedsUser;
        }
    };

    let store = state.lock().await.session_store(&cfg);
    match store.load().await {
        Ok(Some(_)) => {}
        Ok(None) => return AutoStart::NeedsUser,
        Err(e) => {
            log::warn!("Auto-start failed: {e}");
            return AutoStart::NeedsUser;
        }
    }

    let mut handle = state.lock().await;
    if handle.status().await == BridgeStatus::Running {
        return AutoStart::Started;
    }
    match handle.start(cfg, None, Some(bridge_pw), None).await {
        Ok(()) => AutoStart::Started,
        Err(e) => {
            log::warn!("Auto-start failed: {e}");
            if handle.can_retry_start() {
                AutoStart::RetryLater
            } else {
                AutoStart::NeedsUser
            }
        }
    }
}

async fn stream_stats(
    app: tauri::AppHandle,
    mut rx: tokio::sync::broadcast::Receiver<()>,
    state: BridgeState,
) {
    use tauri::Emitter;
    // Emit a single snapshot covering both bridge status and stats. Status
    // transitions (start / stop) and stats changes (new mail, ws state) all
    // pulse the same channel, so the UI replaces its periodic poll with one
    // listen per topic.
    async fn emit_snapshot(app: &tauri::AppHandle, state: &BridgeState) {
        let handle = state.lock().await;
        let status = handle.status().await;
        let stats = handle.stats().await;
        drop(handle);
        let _ = app.emit("bridge://stats", &stats);
        let _ = app.emit("bridge://status", &status);
    }

    emit_snapshot(&app, &state).await;

    // A 1s tick alongside the dirty pulses. Pulses give instant updates on
    // state changes (ws transitions, new mail); the tick keeps the time-based
    // uptime climbing and self-heals any pulse the UI missed during startup
    // (e.g. while the lock was held through an interactive 2FA wait).
    let mut tick = tokio::time::interval(std::time::Duration::from_secs(1));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            r = rx.recv() => match r {
                Ok(()) | Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => {
                    emit_snapshot(&app, &state).await;
                }
                Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
            },
            _ = tick.tick() => emit_snapshot(&app, &state).await,
        }
    }
}

async fn stream_logs(app: tauri::AppHandle, mut rx: tokio::sync::broadcast::Receiver<String>) {
    use tauri::Emitter;
    loop {
        match rx.recv().await {
            Ok(line) => {
                let _ = app.emit("bridge://log", &line);
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(n)) => {
                let _ = app.emit("bridge://log", &format!("... skipped {n} log lines"));
            }
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Forwards live activity (mail synced, received, sent...) to the UI. Missed
/// events are simply skipped: the view is a live feed, not a record.
async fn stream_activity(
    app: tauri::AppHandle,
    mut rx: tokio::sync::broadcast::Receiver<tutabridge_core::activity::ActivityEvent>,
) {
    use tauri::Emitter;
    loop {
        match rx.recv().await {
            Ok(event) => {
                let _ = app.emit("bridge://activity", &event);
            }
            Err(tokio::sync::broadcast::error::RecvError::Lagged(_)) => continue,
            Err(tokio::sync::broadcast::error::RecvError::Closed) => break,
        }
    }
}

/// Opens the window at the same share of the screen everywhere: the
/// configured 700 × 520 is right on a laptop and a thumbnail on a 4K
/// monitor. Set the final size before creation: GTK resizes asynchronously,
/// so centering immediately after set_size() would use stale dimensions.
fn create_main_window(app: &tauri::App, visible: bool) -> tauri::Result<()> {
    let mut config = app
        .config()
        .app
        .windows
        .iter()
        .find(|window| window.label == "main")
        .expect("main window configuration is missing")
        .clone();
    config.visible = visible;
    // Wayland may have no primary monitor, and a hidden window cannot tell
    // us which monitor it is on yet. Enumerate outputs as a fallback.
    let monitor = match app.primary_monitor()? {
        Some(monitor) => Some(monitor),
        None => app.available_monitors()?.into_iter().next(),
    };
    if let Some(monitor) = monitor {
        let screen = monitor.size().to_logical::<f64>(monitor.scale_factor());
        config.width = (screen.width * 0.35).max(config.min_width.unwrap_or(0.0));
        config.height = (screen.height * 0.45).max(config.min_height.unwrap_or(0.0));
        // Tell the builder which monitor to center on, including when there
        // is no primary. Wayland leaves placement to the compositor.
        let origin = monitor.position().to_logical::<f64>(monitor.scale_factor());
        config.x = Some(origin.x);
        config.y = Some(origin.y);
    }
    WebviewWindowBuilder::from_config(app, &config)?.build()?;
    Ok(())
}
