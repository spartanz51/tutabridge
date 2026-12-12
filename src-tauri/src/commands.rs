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

async fn prepare_start(
    mut cfg: Config,
    email: Option<String>,
) -> Result<(Config, bridge_password::ResolvedPassword), String> {
    let email = email.as_deref().unwrap_or_default().trim();
    if cfg.email.is_empty() {
        if email.is_empty() {
            return Err("Enter your Tuta email to get started".into());
        }
        cfg.email = email.to_owned();
        bridge_password::prepare_first_login(cfg).await
    } else {
        if !email.is_empty() && email != cfg.email {
            return Err("Account changed. Check Settings and try again.".into());
        }
        bridge_password::ensure_async(cfg)
            .await
            .map(|(cfg, pw, _)| (cfg, pw))
    }
    .map_err(|e| format!("Bridge password setup failed: {e}"))
}

#[tauri::command]
pub async fn start_bridge(
    email: Option<String>,
    password: Option<String>,
    app: AppHandle,
    totp_state: State<'_, TotpState>,
    state: State<'_, BridgeState>,
) -> Result<String, String> {
    let original = get_config().await?;
    let (cfg, bridge_pw) = prepare_start(original.clone(), email).await?;
    let mut handle = state.lock().await;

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

    let result = handle
        .start(cfg.clone(), password, Some(bridge_pw), Some(totp_cb))
        .await;
    *totp_state.0.lock().unwrap() = None;
    result?;

    if original.email.is_empty() {
        if let Err(e) = config::save_first_account(&original, &cfg) {
            handle.stop().await;
            return Err(handle
                .fail_start(format!("Failed to save config: {e}"))
                .await);
        }
    }
    Ok(cfg.email)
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
        return Ok(Some(pw));
    }
    let Some(cfg) = config::load_config().map_err(|e| e.to_string())? else {
        return Ok(None);
    };
    Ok(bridge_password::resolve_async(cfg)
        .await?
        .map(|resolved| resolved.value))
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
    let token = match active {
        Some(pw) => pw,
        None => bridge_password::resolve_async(cfg.clone())
            .await?
            .map(|resolved| resolved.value)
            .unwrap_or_default(),
    };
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

#[cfg(test)]
mod tests {
    use super::*;

    // Give the real config loader a disposable home without changing the
    // environment of any other tests running in this process.
    #[cfg(unix)]
    #[tokio::test]
    async fn first_login_retry_uses_the_corrected_email_and_its_authinfo_entry() {
        const HOME: &str = "TUTABRIDGE_FIRST_LOGIN_TEST_HOME";
        let Some(home) = std::env::var_os(HOME) else {
            let dir = tempfile::tempdir().unwrap();
            let output = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", std::thread::current().name().unwrap()])
                .env(HOME, dir.path())
                .env("HOME", dir.path())
                .env("XDG_CONFIG_HOME", dir.path())
                .output()
                .unwrap();
            let stdout = String::from_utf8_lossy(&output.stdout);
            assert!(
                output.status.success() && stdout.contains("1 passed"),
                "{stdout}"
            );
            return;
        };
        assert!(config::config_path().starts_with(&home));
        let path = std::path::PathBuf::from(home).join("authinfo");
        std::fs::write(
            &path,
            "machine 127.0.0.1 port 2143 login correct@example.org password external\n",
        )
        .unwrap();
        let original = Config {
            imap_port: 2143,
            authinfo_path: Some(path.display().to_string()),
            ..Config::default()
        };
        config::save_config(&original).unwrap();
        let (first, pw) =
            prepare_start(get_config().await.unwrap(), Some("typo@example.org".into()))
                .await
                .unwrap();
        assert_eq!(first.email, "typo@example.org");
        assert_eq!(first.bridge_password.as_ref(), Some(&pw.value));

        let reloaded = get_config().await.unwrap();
        assert_eq!(reloaded, original);
        let (retry, pw) = prepare_start(reloaded, Some(" correct@example.org ".into()))
            .await
            .unwrap();
        assert_eq!(retry.email, "correct@example.org");
        assert_eq!(retry.imap_port, 2143);
        assert_eq!(pw.value, "external");
        assert_eq!(retry.bridge_password, None);
    }

    #[tokio::test]
    async fn first_login_requires_an_email_and_cannot_replace_an_existing_account() {
        assert!(prepare_start(Config::default(), Some("  ".into()))
            .await
            .is_err());
        let saved = Config {
            email: "saved@example.org".into(),
            bridge_password: Some("existing".into()),
            ..Config::default()
        };
        assert!(
            prepare_start(saved.clone(), Some("other@example.org".into()))
                .await
                .is_err()
        );
        let (cfg, pw) = prepare_start(saved.clone(), None).await.unwrap();
        assert_eq!(cfg, saved);
        assert_eq!(pw.value, "existing");
    }
}
