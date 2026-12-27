//! Everything the window can ask for. Each command is listed in `build.rs` and allowed in
//! `capabilities/main.json`. None of them takes a path of a file or the address of a request.

use std::{fs, sync::PoisonError, time::Duration};

use percent_encoding::percent_decode_str;
use serde::Serialize;
use tauri::{
    AppHandle, State,
    ipc::{Channel, InvokeBody},
};
use tauri_plugin_dialog::DialogExt;
use zeroize::Zeroizing;

use crate::{
    App, clipboard,
    server::{self, Answer, Failure, Request},
    settings::{Settings, Window, server_origin},
    window::{self, Labels, Signal},
};

/// Why something did not happen. The names are known to the window.
#[derive(Debug, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Problem {
    NotSaved,
    Unavailable,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) struct Shown {
    #[serde(flatten)]
    settings: Settings,
    version: &'static str,
    /// Whether the application notices that the computer is locked.
    can_lock_with_system: bool,
}

#[tauri::command]
pub(crate) fn state(app: State<'_, App>) -> Shown {
    Shown {
        settings: app.settings(),
        version: env!("CARGO_PKG_VERSION"),
        can_lock_with_system: app.sees_lock.get().copied().unwrap_or(false),
    }
}

/// Chooses the server, if one answers there. Returns its origin.
#[tauri::command]
pub(crate) async fn connect(app: State<'_, App>, address: String) -> Result<String, String> {
    let name = |failure: Failure| match failure {
        Failure::Certificate => "certificate",
        Failure::Network | Failure::Refused => "serverUnknown",
    };
    let server = server_origin(&address).ok_or("serverInvalid")?;
    server::answers(&app.clients, &server).await.map_err(name)?;
    let origin = server.origin().ascii_serialization();
    app.update(|settings| settings.server = Some(origin.clone()))
        .map_err(|_| "notSaved")?;
    Ok(origin)
}

#[tauri::command]
pub(crate) fn change(app: State<'_, App>, window: Window) -> Result<(), Problem> {
    app.update(|settings| settings.window = window)
        .map_err(|_| Problem::NotSaved)
}

#[tauri::command]
pub(crate) async fn request(app: State<'_, App>, request: Request) -> Result<Answer, Failure> {
    let server = app
        .settings()
        .server
        .and_then(|server| server_origin(&server))
        // Meant for a server that was chosen before: it would get the token of another one.
        .filter(|server| request.is_for(server))
        .ok_or(Failure::Refused)?;
    server::send(&app.clients, &server, request).await
}

#[tauri::command]
pub(crate) fn copy(
    app: AppHandle,
    state: State<'_, App>,
    value: String,
    seconds: u32,
) -> Result<(), Problem> {
    let lifetime = clipboard::lifetime(seconds);
    let number = state
        .copies
        .copy(Zeroizing::new(value), lifetime.is_some())
        .map_err(|_| Problem::Unavailable)?;
    if let Some(lifetime) = lifetime {
        tauri::async_runtime::spawn(async move {
            use tauri::Manager;
            tokio::time::sleep(lifetime).await;
            // Other programs may hold the clipboard for a moment.
            for _ in 0..30 {
                if app.state::<App>().copies.clear(Some(number)) {
                    break;
                }
                tokio::time::sleep(Duration::from_secs(1)).await;
            }
        });
    }
    Ok(())
}

/// Saves what the window sends where the person decides. Returns false if they cancel.
#[tauri::command]
pub(crate) async fn save_file(
    app: AppHandle,
    request: tauri::ipc::Request<'_>,
) -> Result<bool, Problem> {
    let InvokeBody::Raw(content) = request.body() else {
        return Err(Problem::NotSaved);
    };
    let name = request
        .headers()
        .get("x-name")
        .and_then(|name| name.to_str().ok())
        .map(|name| file_name(&percent_decode_str(name).decode_utf8_lossy()))
        .unwrap_or_default();
    let content = Zeroizing::new(content.clone());
    let chosen = tauri::async_runtime::spawn_blocking(move || {
        app.dialog()
            .file()
            .set_file_name(name)
            .blocking_save_file()
            .map(|path| {
                let path = path.into_path().map_err(|_| Problem::NotSaved)?;
                fs::write(path, content.as_slice()).map_err(|_| Problem::NotSaved)
            })
            .transpose()
    });
    let saved = chosen.await.map_err(|_| Problem::NotSaved)??;
    Ok(saved.is_some())
}

/// A name to suggest. Never a path, whatever the window sends.
fn file_name(name: &str) -> String {
    let safe: String = name
        .chars()
        .filter(|c| c.is_alphanumeric() || matches!(c, '-' | '_' | '.' | ' ' | '(' | ')'))
        .collect();
    let safe = safe.trim_matches(['.', ' ']);
    let length = safe.chars().count();
    // The ending says what kind of file it is.
    safe.chars().skip(length.saturating_sub(150)).collect()
}

/// Opens the chosen server in the browser. The window cannot name another address.
#[tauri::command]
pub(crate) fn open_web_vault(app: State<'_, App>) -> Result<(), Problem> {
    let server = app.settings().server.ok_or(Problem::Unavailable)?;
    open::that_detached(server).map_err(|_| Problem::Unavailable)
}

#[tauri::command]
pub(crate) fn describe(app: AppHandle, labels: Labels) -> Result<(), Problem> {
    window::describe(&app, &labels).map_err(|_| Problem::Unavailable)
}

#[tauri::command]
pub(crate) fn watch(app: State<'_, App>, channel: Channel<Signal>) {
    app.listener.set(channel);
}

#[tauri::command]
pub(crate) fn quit(app: AppHandle) {
    window::end(&app);
}

impl App {
    pub(crate) fn settings(&self) -> Settings {
        self.settings
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    pub(crate) fn window(&self) -> Window {
        self.settings().window
    }

    /// Changes the settings only if they can be stored.
    fn update(&self, change: impl FnOnce(&mut Settings)) -> std::io::Result<()> {
        let mut settings = self.settings.lock().unwrap_or_else(PoisonError::into_inner);
        let mut next = settings.clone();
        change(&mut next);
        self.store.save(&next)?;
        *settings = next;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn suggested_names_are_never_paths() {
        for (name, expected) in [
            ("cyphrnex-2026-12-27.age", "cyphrnex-2026-12-27.age"),
            ("../../.ssh/authorized_keys", "sshauthorized_keys"),
            ("C:\\Windows\\x.dll", "CWindowsx.dll"),
            ("..", ""),
            ("Ключ сервера (1).pem", "Ключ сервера (1).pem"),
            ("a\u{202e}fdp.exe", "afdp.exe"),
        ] {
            let safe = file_name(name);
            assert!(!safe.contains(['/', '\\', ':']) && !safe.starts_with('.'));
            if name != "../../.ssh/authorized_keys" {
                assert_eq!(safe, expected);
            }
        }
    }
}
