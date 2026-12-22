//! Starting when the user logs in: the entry the system runs at login, and
//! the start it asks for, in the tray without the window.
use crate::commands::BridgeState;
use crate::{tray, AutoStart};
use auto_launch::{AutoLaunch, AutoLaunchBuilder, WindowsEnableMode};
use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::time::Duration;
use tauri::AppHandle;
use tutabridge_core::bridge::BridgeStatus;

/// Launch argument written in the login entry: start without the window.
const HIDDEN: &str = "--hidden";

const FIRST_RETRY: Duration = Duration::from_secs(5);
const MAX_RETRY: Duration = Duration::from_secs(120);

pub fn is_hidden<S: AsRef<OsStr>>(args: impl IntoIterator<Item = S>) -> bool {
    args.into_iter().any(|arg| arg.as_ref() == HIDDEN)
}

/// Tauri starts the app again with the arguments kept here, after an update
/// for example. The user asked for that restart: show the window.
pub fn env_for_restart() -> tauri::Env {
    let mut env = tauri::Env::default();
    env.args_os.retain(|arg| arg != HIDDEN);
    env
}

/// An AppImage runs from a temporary mount: register the file itself. Both
/// variables also reach an app started from a terminal that is an AppImage,
/// and they name the terminal then.
fn app_to_register(exe: PathBuf, image: Option<OsString>, mount: Option<OsString>) -> PathBuf {
    match (image, mount) {
        (Some(image), Some(mount)) if exe.starts_with(&mount) => image.into(),
        _ => exe,
    }
}

fn login_entry() -> Result<AutoLaunch, String> {
    let app = app_to_register(
        std::env::current_exe().map_err(|e| e.to_string())?,
        std::env::var_os("APPIMAGE"),
        std::env::var_os("APPDIR"),
    );
    AutoLaunchBuilder::new()
        // The Windows uninstaller removes the entry of this name.
        .set_app_name("TutaBridge")
        .set_app_path(app.to_str().ok_or("The app path is not valid UTF-8")?)
        .set_args(&[HIDDEN])
        .set_windows_enable_mode(WindowsEnableMode::CurrentUser)
        .set_bundle_identifiers(&["com.tutabridge.app"])
        // launchd would otherwise kill the new process when the app restarts
        // itself to finish an update.
        .set_agent_extra_config("<key>AbandonProcessGroup</key><true/>")
        .build()
        .map_err(|e| e.to_string())
}

/// Whether the system starts the app at login. A Linux desktop turns an entry
/// off inside its file, where the library does not look.
fn is_on(entry: &AutoLaunch) -> Result<bool, String> {
    let file = dirs::home_dir().map(|home| home.join(".config/autostart/TutaBridge.desktop"));
    let text = file.and_then(|file| std::fs::read_to_string(file).ok());
    let on = entry.is_enabled().map_err(|e| e.to_string())?;
    Ok(on && !text.is_some_and(|text| turned_off(&text)))
}

/// XFCE and KDE write the first key, GNOME the second.
fn turned_off(desktop_entry: &str) -> bool {
    desktop_entry
        .lines()
        .any(|line| matches!(line, "Hidden=true" | "X-GNOME-Autostart-enabled=false"))
}

/// Keep the login entry on this app: it may have been moved since.
pub fn refresh() {
    if tauri::is_dev() {
        return;
    }
    let result = login_entry().and_then(|entry| {
        if is_on(&entry)? {
            entry.enable().map_err(|e| e.to_string())?;
        }
        Ok(())
    });
    if let Err(error) = result {
        log::warn!("Could not check the login entry: {error}");
    }
}

#[tauri::command]
pub fn get_start_at_login() -> Result<bool, String> {
    is_on(&login_entry()?)
}

#[tauri::command]
pub fn set_start_at_login(enabled: bool) -> Result<(), String> {
    let entry = login_entry()?;
    let result = if enabled {
        entry.enable()
    } else {
        entry.disable()
    };
    result.map_err(|e| e.to_string())
}

/// Start the bridge without the window, and open it only when the user has
/// something to do. The network is often not up yet at login: keep trying.
pub async fn start_hidden(app: AppHandle, state: BridgeState) {
    let mut delay = FIRST_RETRY;
    loop {
        match crate::auto_start(&state).await {
            AutoStart::Started => return,
            AutoStart::NeedsUser => return tray::show_main_window(&app),
            AutoStart::RetryLater => {}
        }
        log::info!("Trying again in {} s", delay.as_secs());
        tokio::time::sleep(delay).await;
        delay = (delay * 2).min(MAX_RETRY);
        // The user may have started or stopped the bridge from the window.
        if !matches!(state.lock().await.status().await, BridgeStatus::Error(_)) {
            return;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_login_entry_starts_hidden() {
        assert!(is_hidden(["tutabridge-gui", "--hidden"]));
        assert!(!is_hidden(["tutabridge-gui"]));
        assert!(!is_hidden(["tutabridge-gui", "--hidden-files"]));
    }

    #[test]
    fn an_entry_turned_off_by_the_desktop_stays_off() {
        let entry = "[Desktop Entry]\nExec=/usr/bin/tutabridge-gui --hidden\nTerminal=false";
        assert!(!turned_off(entry));
        assert!(turned_off(&format!("{entry}\nHidden=true\n")));
        assert!(turned_off(&format!(
            "{entry}\nX-GNOME-Autostart-enabled=false\n"
        )));
    }

    #[test]
    fn an_appimage_registers_its_own_file() {
        let image = || Some("/home/me/TutaBridge.AppImage".into());
        let mount = || Some("/tmp/.mount_TutaBrX1".into());
        let mounted = PathBuf::from("/tmp/.mount_TutaBrX1/usr/bin/tutabridge-gui");
        let installed = PathBuf::from("/usr/bin/tutabridge-gui");
        assert_eq!(
            app_to_register(mounted, image(), mount()),
            PathBuf::from("/home/me/TutaBridge.AppImage")
        );
        // Installed, but started from a terminal that is an AppImage.
        assert_eq!(
            app_to_register(installed.clone(), image(), mount()),
            installed
        );
        assert_eq!(app_to_register(installed.clone(), None, None), installed);
    }
}
