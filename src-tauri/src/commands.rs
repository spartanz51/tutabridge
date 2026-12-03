use std::sync::Arc;
use tauri::{AppHandle, Emitter, State};
use tokio::sync::Mutex;
use tutabridge_core::backup;
use tutabridge_core::bridge::{BridgeHandle, BridgeStats, BridgeStatus};
use tutabridge_core::bridge_password;
use tutabridge_core::config::{self, Config};
use tutabridge_core::tuta;

pub type BridgeState = Arc<Mutex<BridgeHandle>>;

/// Progress event pushed to the UI during a backup (`bridge://backup-progress`).
#[derive(Clone, serde::Serialize)]
struct BackupProgressEvent {
    folder: String,
    done: usize,
    total: usize,
    finished: bool,
}

#[tauri::command]
pub async fn get_config() -> Result<Config, String> {
    match config::load_config() {
        Ok(Some(cfg)) => Ok(cfg),
        Ok(None) => Ok(Config::default()),
        Err(e) => Err(format!("Failed to load config: {e}")),
    }
}

#[tauri::command]
pub async fn save_config(config: config::EditableSettings) -> Result<Config, String> {
    config::save_settings(&config).map_err(|e| format!("Failed to save config: {e}"))
}

#[tauri::command]
pub async fn has_saved_session(
    state: State<'_, BridgeState>,
) -> Result<tutabridge_core::session_store::SessionStatus, String> {
    let cfg = match config::load_config() {
        Ok(Some(cfg)) if !cfg.email.is_empty() => cfg,
        Ok(_) => {
            return Ok(tutabridge_core::session_store::SessionStatus {
                available: false,
                warning: None,
            })
        }
        Err(e) => return Err(format!("Failed to load config: {e}")),
    };
    let store = state.lock().await.session_store(&cfg);
    store.inspect().await.map_err(|e| e.to_string())
}

/// Holds the sender side of the channel the 2FA callback blocks on. `submit_totp`
/// pushes the code here while a login is waiting for it. Kept separate from
/// `BridgeState` so submitting the code never contends with the start lock.
pub struct TotpState(pub std::sync::Mutex<Option<std::sync::mpsc::Sender<u32>>>);

#[tauri::command]
pub async fn start_bridge(
    email: Option<String>,
    password: Option<String>,
    app: AppHandle,
    totp_state: State<'_, TotpState>,
    state: State<'_, BridgeState>,
) -> Result<(), String> {
    let cfg = match config::load_config() {
        Ok(Some(cfg)) if !cfg.email.is_empty() => cfg,
        // First run: no account yet. Bootstrap a default config from the email
        // the user just entered on the dashboard, instead of erroring out.
        _ => {
            let email = email.unwrap_or_default().trim().to_string();
            if email.is_empty() {
                return Err("Enter your Tuta email to get started".into());
            }
            let cfg = Config {
                email,
                ..Default::default()
            };
            config::save_config(&cfg).map_err(|e| format!("Failed to save config: {e}"))?;
            cfg
        }
    };

    let (cfg, bridge_pw, _) = bridge_password::ensure_async(cfg)
        .await
        .map_err(|e| format!("Bridge password setup failed: {e}"))?;

    // Interactive 2FA, like the CLI: a single login. The callback fires only if
    // the account actually needs a code; it tells the UI to show the field
    // (`bridge://need-totp`) and blocks until `submit_totp` delivers the code.
    // One `initiate_session` either way, so it never trips Tuta's auth rate limit.
    let (tx, rx) = std::sync::mpsc::channel::<u32>();
    *totp_state.0.lock().unwrap() = Some(tx);
    let rx = std::sync::Mutex::new(rx);
    let app_for_cb = app.clone();
    let totp_cb = tuta::TwoFactorCallback::Totp(Box::new(move || {
        let _ = app_for_cb.emit("bridge://need-totp", ());
        rx.lock()
            .unwrap()
            .recv_timeout(std::time::Duration::from_secs(120))
            .map_err(|_| {
                Box::<dyn std::error::Error + Send + Sync>::from(
                    "Two-factor code was not entered in time",
                )
            })
    }));

    let result = {
        let mut handle = state.lock().await;
        handle
            .start(cfg, password, Some(bridge_pw), Some(totp_cb))
            .await
    };
    *totp_state.0.lock().unwrap() = None;
    result
}

/// Deliver the 2FA code to a login currently waiting on it (see `start_bridge`).
#[tauri::command]
pub async fn submit_totp(code: String, totp_state: State<'_, TotpState>) -> Result<(), String> {
    let parsed: u32 = code
        .trim()
        .parse()
        .map_err(|_| "Two-factor code must be digits".to_string())?;
    let tx = totp_state.0.lock().unwrap().clone();
    match tx {
        Some(tx) => tx
            .send(parsed)
            .map_err(|_| "No sign-in is waiting for a code".to_string()),
        None => Err("No sign-in is waiting for a code".to_string()),
    }
}

#[tauri::command]
pub async fn stop_bridge(state: State<'_, BridgeState>) -> Result<(), String> {
    let mut handle = state.lock().await;
    handle.stop().await;
    Ok(())
}

#[tauri::command]
pub async fn get_status(state: State<'_, BridgeState>) -> Result<BridgeStatus, String> {
    let handle = state.lock().await;
    Ok(handle.status().await)
}

#[tauri::command]
pub async fn get_stats(state: State<'_, BridgeState>) -> Result<BridgeStats, String> {
    let handle = state.lock().await;
    Ok(handle.stats().await)
}

#[tauri::command]
pub async fn get_bridge_password(state: State<'_, BridgeState>) -> Result<Option<String>, String> {
    if let Some(pw) = state.lock().await.active_bridge_password().await {
        return tutabridge_core::bridge_auth::reveal(pw).map(Some);
    }
    let Some(cfg) = config::load_config().map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    bridge_password::resolve_async(cfg)
        .await?
        .map(|resolved| tutabridge_core::bridge_auth::reveal(resolved.value))
        .transpose()
}

#[tauri::command]
pub async fn regenerate_bridge_password() -> Result<String, String> {
    let cfg = config::load_config()
        .map_err(|e| e.to_string())?
        .ok_or("No config found")?;
    let (_, password) = bridge_password::regenerate_async(cfg).await?;
    Ok(password)
}

/// Build the MCP client config snippet (URL + bearer token) to paste into
/// Claude Desktop / Code. Read-only; reflects the saved port + bridge password.
#[tauri::command]
pub async fn get_mcp_client_config(state: State<'_, BridgeState>) -> Result<String, String> {
    let cfg = config::load_config()
        .map_err(|e| e.to_string())?
        .unwrap_or_default();
    let active = state.lock().await.active_bridge_password().await;
    let mut token = match active {
        Some(pw) => pw,
        None => bridge_password::resolve_async(cfg.clone())
            .await?
            .map(|resolved| resolved.value)
            .unwrap_or_default(),
    };
    if tutabridge_core::bridge_auth::is_hashed(&token) {
        token = "<your bridge password>".into();
    }
    let snippet = serde_json::json!({
        "mcpServers": {
            "tutabridge": {
                "type": "http",
                "url": format!("http://127.0.0.1:{}/mcp", cfg.mcp_port),
                "headers": { "Authorization": format!("Bearer {token}") }
            }
        }
    });
    serde_json::to_string_pretty(&snippet).map_err(|e| e.to_string())
}

/// Export every mail to `output_dir` as a tree of `.eml` files. Requires the
/// bridge to be running (reuses its live session + cache). Streams progress
/// via `bridge://backup-progress` events and resolves with the final stats.
#[tauri::command]
pub async fn export_mails(
    output_dir: String,
    app: AppHandle,
    state: State<'_, BridgeState>,
) -> Result<backup::BackupStats, String> {
    // Grab the live backend + cache, then drop the lock immediately — a
    // backup can run for minutes and must not block status/stats reads.
    let (backend, local_store) = {
        let handle = state.lock().await;
        handle
            .backend_and_store()
            .ok_or("Start the bridge before backing up")?
    };

    let out = std::path::Path::new(&output_dir);
    let stats = backup::export_eml(&*backend, &local_store, out, |p| {
        // Throttle: emit every 20 mails plus the last one of each folder.
        if p.done == p.total || p.done % 20 == 0 {
            let _ = app.emit(
                "bridge://backup-progress",
                BackupProgressEvent {
                    folder: p.folder.clone(),
                    done: p.done,
                    total: p.total,
                    finished: false,
                },
            );
        }
    })
    .await?;

    let _ = app.emit(
        "bridge://backup-progress",
        BackupProgressEvent {
            folder: String::new(),
            done: 0,
            total: 0,
            finished: true,
        },
    );
    Ok(stats)
}

/// Errors the window could not show, reported by the handler in
/// `ui/index.html` so they reach the log file. Capped: the page decides what
/// it sends.
#[tauri::command]
pub fn log_frontend_error(message: String) {
    let message: String = message.chars().take(4000).collect();
    log::error!("Window error: {message}");
}
