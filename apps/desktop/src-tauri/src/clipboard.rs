//! Copies values so that they leave few traces: out of the history of the system where it
//! allows that, and cleared after some time, also while the window is locked or hidden.

use std::{
    sync::{Mutex, PoisonError},
    time::Duration,
};

use arboard::{Clipboard, Error, Set};
use zeroize::Zeroizing;

#[derive(Default)]
pub(crate) struct Copies {
    state: Mutex<State>,
}

#[derive(Default)]
struct State {
    /// On Linux, the content belongs to the program that copied it and disappears with it.
    clipboard: Option<Clipboard>,
    /// What was copied last and has to be cleared, with a number to tell copies apart.
    pending: Option<(u64, Zeroizing<String>)>,
    count: u64,
}

/// The system refused. Without details: they could contain the value.
pub(crate) struct Refused;

impl State {
    fn clipboard(&mut self) -> Result<&mut Clipboard, Refused> {
        if self.clipboard.is_none() {
            self.clipboard = Some(Clipboard::new().map_err(|_| Refused)?);
        }
        self.clipboard.as_mut().ok_or(Refused)
    }
}

impl Copies {
    /// Copies a value. Returns the number that [`Self::clear`] needs later.
    pub(crate) fn copy(&self, value: Zeroizing<String>, clears: bool) -> Result<u64, Refused> {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        let clipboard = state.clipboard()?;
        private(clipboard.set())
            .text(value.as_str())
            .map_err(|_| Refused)?;
        state.count += 1;
        state.pending = clears.then_some((state.count, value));
        Ok(state.count)
    }

    /// Clears a copy if nothing else was copied since, here or in another program. Returns
    /// false if the clipboard could not be used. Then the copy is still pending.
    pub(crate) fn clear(&self, copy: Option<u64>) -> bool {
        let mut state = self.state.lock().unwrap_or_else(PoisonError::into_inner);
        if copy.is_some_and(|copy| state.pending.as_ref().is_none_or(|(last, _)| *last != copy)) {
            return true;
        }
        let Some((_, value)) = state.pending.clone() else {
            return true;
        };
        let Ok(clipboard) = state.clipboard() else {
            return false;
        };
        let is_done = match clipboard.get_text().map(Zeroizing::new) {
            Ok(now) if now == value => clipboard.clear().is_ok(),
            // Somebody copied something else.
            Ok(_) | Err(Error::ContentNotAvailable) => true,
            // Another program uses the clipboard at this moment.
            Err(_) => false,
        };
        if is_done {
            state.pending = None;
        }
        is_done
    }
}

/// How long a value may stay. Zero means until something else is copied.
pub(crate) fn lifetime(seconds: u32) -> Option<Duration> {
    (seconds > 0).then(|| Duration::from_secs(seconds.min(3600).into()))
}

#[cfg(windows)]
fn private(set: Set<'_>) -> Set<'_> {
    use arboard::SetExtWindows;
    set.exclude_from_history().exclude_from_cloud()
}

#[cfg(target_os = "macos")]
fn private(set: Set<'_>) -> Set<'_> {
    use arboard::SetExtApple;
    set.exclude_from_history()
}

#[cfg(all(unix, not(target_os = "macos")))]
fn private(set: Set<'_>) -> Set<'_> {
    use arboard::SetExtLinux;
    set.exclude_from_history()
}
