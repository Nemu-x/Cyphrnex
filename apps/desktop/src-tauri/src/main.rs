//! Desktop application: the interface of the web vault, delivered with the program instead of
//! by the server. This process keeps the window away from the network, the files and
//! everything else of the system, see ADR 0017.

#![cfg_attr(not(debug_assertions), windows_subsystem = "windows")]

mod clipboard;
mod commands;
mod instance;
mod server;
#[cfg(windows)]
mod session;
mod settings;
mod window;

use std::{
    path::PathBuf,
    sync::{Mutex, OnceLock},
};

use tauri::Manager;

/// What the commands share.
struct App {
    clients: server::Clients,
    store: settings::Store,
    settings: Mutex<settings::Settings>,
    copies: clipboard::Copies,
    listener: window::Listener,
    /// Another place for everything that the application stores, if one was chosen.
    data: Option<PathBuf>,
    /// Whether locking the computer is noticed.
    sees_lock: OnceLock<bool>,
    _instance: Option<instance::Instance>,
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let builder = tauri::Builder::default();
    // The usual one ends the application without asking anybody.
    #[cfg(target_os = "macos")]
    let builder = builder
        .enable_macos_default_menu(false)
        .menu(window::menu)
        .on_menu_event(window::on_menu);
    builder
        .plugin(tauri_plugin_dialog::init())
        .invoke_handler(tauri::generate_handler![
            commands::state,
            commands::connect,
            commands::change,
            commands::request,
            commands::copy,
            commands::save_file,
            commands::open_web_vault,
            commands::describe,
            commands::watch,
            commands::quit,
        ])
        .setup(|app| {
            // For tests, and for people who carry the application on a drive.
            let data = std::env::var_os("CYPHRNEX_DESKTOP_DATA").map(PathBuf::from);
            let directory = match &data {
                Some(data) => data.clone(),
                None => app.path().app_config_dir()?,
            };
            // The system erases this one of Linux when the person signs out.
            let folder = std::env::var_os("XDG_RUNTIME_DIR")
                .filter(|_| cfg!(target_os = "linux") && data.is_none())
                .map_or_else(
                    || directory.clone(),
                    |folder| PathBuf::from(folder).join(&app.config().identifier),
                );
            let instance = instance::claim(&folder);
            if let Ok(None) = instance {
                std::process::exit(0);
            }
            let store = settings::Store::new(directory.join("settings.json"));
            app.manage(App {
                clients: server::Clients::new()?,
                settings: Mutex::new(store.load()),
                store,
                copies: clipboard::Copies::default(),
                listener: window::Listener::default(),
                data,
                sees_lock: OnceLock::new(),
                _instance: instance.ok().flatten(),
            });
            window::create(app.handle())?;
            // The interface still locks after its time, and a second start opens another window.
            let handle = app.handle().clone();
            #[cfg(windows)]
            {
                let watched = session::watch(&folder, move |event| match event {
                    session::Event::Away => window::away(&handle),
                    session::Event::Started => window::show(&handle),
                });
                // The settings offer it only if it works.
                let _ = app.state::<App>().sees_lock.set(watched.is_ok());
            }
            #[cfg(unix)]
            let _ = instance::listen(&folder, move || window::show(&handle));
            Ok(())
        })
        .build(tauri::generate_context!())?
        .run(|app, event| {
            // Also when the system ends the application and does not wait for the interface.
            if matches!(event, tauri::RunEvent::Exit) {
                app.state::<App>().copies.clear(None);
            }
        });
    Ok(())
}
