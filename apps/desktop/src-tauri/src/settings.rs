//! What the application remembers: the address of the server and how the window behaves.
//! Never anything about an account. There is no "stay signed in", see ADR 0017.

use std::{fs, io, path::PathBuf};

use serde::{Deserialize, Serialize};
use url::Url;

/// Contents of the settings file. Unknown or damaged content counts as missing.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Settings {
    pub(crate) server: Option<String>,
    #[serde(flatten)]
    pub(crate) window: Window,
}

/// What people can choose in the settings.
#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Serialize)]
#[serde(default, rename_all = "camelCase")]
pub(crate) struct Window {
    pub(crate) close_to_tray: bool,
    pub(crate) lock_when_hidden: bool,
    /// Together with the computer. Has no effect where the application does not notice it.
    pub(crate) lock_with_system: bool,
}

impl Default for Window {
    fn default() -> Self {
        Self {
            close_to_tray: false,
            lock_when_hidden: false,
            lock_with_system: true,
        }
    }
}

pub(crate) struct Store {
    path: PathBuf,
}

impl Store {
    pub(crate) const fn new(path: PathBuf) -> Self {
        Self { path }
    }

    pub(crate) fn load(&self) -> Settings {
        let mut settings: Settings = fs::read(&self.path)
            .ok()
            .and_then(|content| serde_json::from_slice(&content).ok())
            .unwrap_or_default();
        // The file could have been edited. The rules for addresses still apply.
        settings.server = settings
            .server
            .and_then(|server| server_origin(&server))
            .map(|url| url.origin().ascii_serialization());
        settings
    }

    pub(crate) fn save(&self, settings: &Settings) -> io::Result<()> {
        if let Some(directory) = self.path.parent() {
            fs::create_dir_all(directory)?;
        }
        // Replaced as a whole, so that a crash leaves either the old or the new content.
        let temporary = self.path.with_extension("tmp");
        fs::write(&temporary, serde_json::to_vec_pretty(settings)?)?;
        fs::rename(temporary, &self.path)
    }
}

/// The origin of an address that people typed. Without a scheme, https is meant. Plain http
/// is for this computer only: on a network, anybody could replace the answers of the server.
pub(crate) fn server_origin(address: &str) -> Option<Url> {
    let address = address.trim();
    let mut url = if address.contains("://") {
        Url::parse(address)
    } else {
        Url::parse(&format!("https://{address}"))
    }
    .ok()?;
    let is_safe = url.scheme() == "https" || (url.scheme() == "http" && is_local(&url));
    // A name before the host often hides where an address really leads.
    if !is_safe || !url.username().is_empty() || url.password().is_some() {
        return None;
    }
    url.set_path("/");
    url.set_query(None);
    url.set_fragment(None);
    Some(url)
}

pub(crate) fn is_local(url: &Url) -> bool {
    matches!(url.host_str(), Some("localhost" | "127.0.0.1"))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(address: &str) -> Option<String> {
        server_origin(address).map(|url| url.origin().ascii_serialization())
    }

    #[test]
    fn addresses_are_reduced_to_a_safe_origin() {
        for (typed, expected) in [
            ("vault.example.com", Some("https://vault.example.com")),
            (
                " https://vault.example.com:8443/a?b#c ",
                Some("https://vault.example.com:8443"),
            ),
            ("http://localhost:8088", Some("http://localhost:8088")),
            ("http://127.0.0.1:1/", Some("http://127.0.0.1:1")),
            ("http://vault.example.com", None),
            ("http://localhost.example.com", None),
            ("https://vault.example.com@evil.example", None),
            ("file:///etc/passwd", None),
            ("javascript:alert(1)", None),
            ("", None),
        ] {
            assert_eq!(origin(typed).as_deref(), expected, "{typed}");
        }
    }

    #[test]
    fn settings_survive_and_unsafe_ones_do_not() {
        let directory = std::env::temp_dir().join(format!("cyphrnex-{}", std::process::id()));
        let store = Store::new(directory.join("new/settings.json"));
        assert_eq!(store.load(), Settings::default());
        let settings = Settings {
            server: Some("https://vault.example.com".into()),
            window: Window {
                close_to_tray: true,
                lock_when_hidden: false,
                lock_with_system: false,
            },
        };
        store.save(&settings).unwrap();
        assert_eq!(store.load(), settings);
        // Written by a version that did not know the choice.
        fs::write(&store.path, r#"{"closeToTray": true}"#).unwrap();
        assert!(store.load().window.lock_with_system);
        for damaged in ["{", r#"{"server": "http://evil.example"}"#] {
            fs::write(&store.path, damaged).unwrap();
            assert_eq!(store.load(), Settings::default(), "{damaged}");
        }
        fs::remove_dir_all(directory).unwrap();
    }
}
