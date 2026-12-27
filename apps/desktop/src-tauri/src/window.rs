//! The window, its tray icon, and what happens when they are closed.

use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};

use serde::{Deserialize, Serialize};
use tauri::{
    AppHandle, Manager, Url, WebviewUrl, WebviewWindow, WebviewWindowBuilder, WindowEvent,
    ipc::Channel,
    menu::{Menu, MenuItem},
    tray::{MouseButton, MouseButtonState, TrayIconBuilder, TrayIconEvent},
    utils::config::BackgroundThrottlingPolicy,
    webview::{NewWindowResponse, PermissionKind, PermissionResponse},
};

use crate::App;

pub(crate) const MAIN: &str = "main";
const TRAY: &str = "tray";
/// The only address outside of the application that the window may open, in the browser.
const SOURCE: &str = "https://github.com/Nemu-x/Cyphrnex";
/// The policy for content does not cover WebRTC, which could send data to anybody. So nothing
/// can create a connection, and what still tries is sent to a proxy that does not exist.
/// Requests to the program itself never reach the network.
const NO_WEBRTC: &str = "for (const name of ['RTCPeerConnection', 'webkitRTCPeerConnection', \
    'RTCDataChannel', 'WebTransport']) delete globalThis[name];";
#[cfg(not(any(windows, target_os = "macos")))]
const NO_PROXY: &str = "http://127.0.0.1:1";
/// The first list repeats what is the default without own arguments.
const BROWSER_ARGUMENTS: &str = "--disable-features=msWebOOUI,msPdfOOUI,msSmartScreenProtection \
    --proxy-server=http://127.0.0.1:1 --proxy-bypass-list=<-loopback> \
    --force-webrtc-ip-handling-policy=disable_non_proxied_udp";
/// How long the interface may take to end its session before the application ends anyway.
const PATIENCE: Duration = Duration::from_secs(3);

/// What the interface has to do.
#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "camelCase")]
pub(crate) enum Signal {
    Lock,
    Quit,
}

/// Names in the menu of the tray, in the language of the interface.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Labels {
    open: String,
    lock: String,
    quit: String,
}

#[derive(Default)]
pub(crate) struct Listener(Mutex<Option<Channel<Signal>>>);

impl Listener {
    pub(crate) fn set(&self, channel: Channel<Signal>) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Some(channel);
    }

    /// Returns whether somebody listens.
    fn send(&self, signal: Signal) -> bool {
        let listener = self.0.lock().unwrap_or_else(PoisonError::into_inner);
        listener
            .as_ref()
            .is_some_and(|channel| channel.send(signal).is_ok())
    }
}

/// Whether an address belongs to the interface that is part of the application.
fn is_own(url: &Url) -> bool {
    let (scheme, host) = if cfg!(windows) {
        ("https", "tauri.localhost")
    } else {
        ("tauri", "localhost")
    };
    let is_bundled = url.scheme() == scheme && url.host_str() == Some(host) && url.port().is_none();
    let is_development =
        cfg!(dev) && url.host_str() == Some("localhost") && url.port() == Some(5174);
    is_bundled || is_development
}

pub(crate) fn create(app: &AppHandle) -> tauri::Result<()> {
    let builder = WebviewWindowBuilder::new(app, MAIN, WebviewUrl::default())
        .title("Cyphrnex")
        .inner_size(1120.0, 760.0)
        .min_inner_size(380.0, 480.0)
        .center()
        .use_https_scheme(true)
        .on_navigation(is_own)
        .on_new_window(|url, _| {
            if url.as_str() == SOURCE {
                // Without a browser there is nothing to show.
                let _ = open::that_detached(SOURCE);
            }
            NewWindowResponse::Deny
        })
        // Files are saved with a dialog of the system instead, see `save_file`.
        .on_download(|_, _| false)
        // The camera reads QR codes. The system still asks, where it does so for programs.
        .on_permission_request(|_, kind| match kind {
            PermissionKind::Camera => PermissionResponse::Default,
            _ => PermissionResponse::Deny,
        })
        // Otherwise files dropped into the import would not arrive there.
        .disable_drag_drop_handler()
        // Neither printing nor saving the page, which may show secrets, and no reloading.
        .browser_accelerator_keys(false)
        // The browser inside must not offer to remember passwords.
        .general_autofill_enabled(false)
        // Otherwise the vault would not lock on time while the window is hidden.
        .background_throttling(BackgroundThrottlingPolicy::Disabled)
        .initialization_script_for_all_frames(NO_WEBRTC)
        .additional_browser_args(BROWSER_ARGUMENTS)
        .devtools(cfg!(debug_assertions));
    // Needs its own arguments on Windows, see above, and is not available on macOS.
    #[cfg(not(any(windows, target_os = "macos")))]
    let builder = builder.proxy_url(NO_PROXY.parse().map_err(tauri::Error::InvalidUrl)?);
    let window = match app.state::<App>().data.clone() {
        Some(data) => builder.data_directory(data.join("webview")),
        None => builder,
    }
    .build()?;
    let handle = app.clone();
    window.on_window_event(move |event| match event {
        WindowEvent::CloseRequested { api, .. } => {
            api.prevent_close();
            if handle.state::<App>().window().close_to_tray {
                hide(&handle);
            } else {
                quit(&handle);
            }
        }
        // There is no event for minimizing. macOS reports only that the window lost the focus.
        WindowEvent::Resized(_) | WindowEvent::Focused(false) => {
            let is_minimized = main(&handle).is_some_and(|w| w.is_minimized().unwrap_or(false));
            if is_minimized {
                hidden(&handle);
            }
        }
        _ => {}
    });
    Ok(())
}

fn main(app: &AppHandle) -> Option<WebviewWindow> {
    app.get_webview_window(MAIN)
}

pub(crate) fn show(app: &AppHandle) {
    if let Some(window) = main(app) {
        let _ = window.unminimize();
        let _ = window.show();
        let _ = window.set_focus();
    }
}

fn hide(app: &AppHandle) {
    if let Some(window) = main(app) {
        let _ = window.hide();
    }
    hidden(app);
}

fn hidden(app: &AppHandle) {
    let app = app.state::<App>();
    if app.window().lock_when_hidden {
        app.listener.send(Signal::Lock);
    }
}

/// The person locked the computer or switched to another account.
#[cfg(windows)]
pub(crate) fn away(app: &AppHandle) {
    let app = app.state::<App>();
    if app.window().lock_with_system {
        app.listener.send(Signal::Lock);
    }
}

/// Lets the interface end its session first. An application that hangs ends as well.
pub(crate) fn quit(app: &AppHandle) {
    if !app.state::<App>().listener.send(Signal::Quit) {
        end(app);
        return;
    }
    let app = app.clone();
    tauri::async_runtime::spawn(async move {
        tokio::time::sleep(PATIENCE).await;
        end(&app);
    });
}

pub(crate) fn end(app: &AppHandle) {
    app.state::<App>().copies.clear(None);
    app.exit(0);
}

/// The menu at the top of the screen. Without it, the usual shortcuts do not work.
#[cfg(target_os = "macos")]
pub(crate) fn menu(app: &AppHandle) -> tauri::Result<Menu<tauri::Wry>> {
    use tauri::menu::{PredefinedMenuItem, Submenu};
    Menu::with_items(
        app,
        &[
            &Submenu::with_items(
                app,
                "Cyphrnex",
                true,
                &[
                    &PredefinedMenuItem::hide(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    // Not the predefined one, which ends the application at once.
                    &MenuItem::with_id(app, "quit", "Quit Cyphrnex", true, Some("Cmd+Q"))?,
                ],
            )?,
            &Submenu::with_items(
                app,
                "Edit",
                true,
                &[
                    &PredefinedMenuItem::undo(app, None)?,
                    &PredefinedMenuItem::redo(app, None)?,
                    &PredefinedMenuItem::separator(app)?,
                    &PredefinedMenuItem::cut(app, None)?,
                    &PredefinedMenuItem::copy(app, None)?,
                    &PredefinedMenuItem::paste(app, None)?,
                    &PredefinedMenuItem::select_all(app, None)?,
                ],
            )?,
        ],
    )
}

pub(crate) fn on_menu(app: &AppHandle, event: tauri::menu::MenuEvent) {
    match event.id().as_ref() {
        "open" => show(app),
        "lock" => {
            app.state::<App>().listener.send(Signal::Lock);
        }
        "quit" => quit(app),
        _ => {}
    }
}

/// Creates the tray icon, or renames the entries of its menu.
pub(crate) fn describe(app: &AppHandle, labels: &Labels) -> tauri::Result<()> {
    let menu = Menu::with_items(
        app,
        &[
            &MenuItem::with_id(app, "open", &labels.open, true, None::<&str>)?,
            &MenuItem::with_id(app, "lock", &labels.lock, true, None::<&str>)?,
            &MenuItem::with_id(app, "quit", &labels.quit, true, None::<&str>)?,
        ],
    )?;
    if let Some(tray) = app.tray_by_id(TRAY) {
        return tray.set_menu(Some(menu));
    }
    let mut builder = TrayIconBuilder::with_id(TRAY)
        .tooltip("Cyphrnex")
        .menu(&menu)
        .show_menu_on_left_click(false)
        .on_menu_event(on_menu)
        .on_tray_icon_event(|tray, event| {
            if let TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                ..
            } = event
            {
                show(tray.app_handle());
            }
        });
    if let Some(icon) = app.default_window_icon() {
        builder = builder.icon(icon.clone());
    }
    builder.build(app)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_window_stays_in_the_application() {
        for (address, expected) in [
            ("https://tauri.localhost/", cfg!(windows)),
            ("https://tauri.localhost:8443/", false),
            ("tauri://localhost/index.html", !cfg!(windows)),
            ("https://tauri.localhost.evil.example/", false),
            ("https://evil.example/", false),
            ("https://github.com/Nemu-x/Cyphrnex", false),
            ("file:///etc/passwd", false),
            ("data:text/html,x", false),
            ("about:blank", false),
        ] {
            assert_eq!(is_own(&address.parse().unwrap()), expected, "{address}");
        }
    }
}
