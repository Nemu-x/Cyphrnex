//! Notices on Windows when the person locks the computer, switches to another account or
//! ends a remote connection, and when the application is started again. Such messages go to
//! windows only, so there is an invisible one that nobody can reach with the keyboard.

#![expect(unsafe_code, reason = "Windows has no safe interface for this")]

use std::{io, os::windows::ffi::OsStrExt, path::Path, ptr, sync::OnceLock, sync::mpsc, thread};

use windows_sys::{
    Win32::{
        Foundation::{HWND, LPARAM, LRESULT, WPARAM},
        System::{
            LibraryLoader::GetModuleHandleW,
            RemoteDesktop::{NOTIFY_FOR_THIS_SESSION, WTSRegisterSessionNotification},
        },
        UI::WindowsAndMessaging::{
            ASFW_ANY, AllowSetForegroundWindow, CreateWindowExW, DefWindowProcW, DispatchMessageW,
            FindWindowExW, GetMessageW, HWND_MESSAGE, MSG, PostMessageW, RegisterClassW, WM_APP,
            WM_CLOSE, WM_DESTROY, WM_WTSSESSION_CHANGE, WNDCLASSW, WTS_CONSOLE_DISCONNECT,
            WTS_REMOTE_DISCONNECT, WTS_SESSION_LOCK,
        },
    },
    core::PCWSTR,
    w,
};

/// What happened.
#[derive(Clone, Copy, Debug, PartialEq)]
pub(crate) enum Event {
    /// Somebody else could use the computer now.
    Away,
    /// The person started the application again.
    Started,
}

const CLASS: PCWSTR = w!("CyphrnexSession");
const STARTED: u32 = WM_APP + 1;
static LISTENER: OnceLock<Box<dyn Fn(Event) + Send + Sync>> = OnceLock::new();

/// Each folder has an application of its own, so its window has the name of the folder.
fn name_of(folder: &Path) -> Vec<u16> {
    folder.as_os_str().encode_wide().chain([0]).collect()
}

/// Tells the application that uses the folder about a further start.
pub(crate) fn reach(folder: &Path) -> bool {
    let name = name_of(folder);
    // SAFETY: both names end with zero and live longer than the call. Windows checks the
    // window that it returned.
    unsafe {
        let window = FindWindowExW(HWND_MESSAGE, ptr::null_mut(), CLASS, name.as_ptr());
        // Only the program that the person just started may bring another one to the front.
        AllowSetForegroundWindow(ASFW_ANY);
        !window.is_null() && PostMessageW(window, STARTED, 0, 0) != 0
    }
}

/// Calls `listener` for each event until the application ends. Works once.
pub(crate) fn watch(
    folder: &Path,
    listener: impl Fn(Event) + Send + Sync + 'static,
) -> io::Result<()> {
    let name = name_of(folder);
    LISTENER
        .set(Box::new(listener))
        .map_err(|_| io::ErrorKind::AlreadyExists)?;
    let (sender, receiver) = mpsc::channel();
    // Messages arrive in the thread that created the window.
    thread::Builder::new()
        .name("session".into())
        .spawn(move || {
            let created = create(&name);
            let is_ready = created.is_ok();
            let _ = sender.send(created);
            if is_ready {
                receive();
            }
        })?;
    receiver.recv().map_err(io::Error::other)?
}

fn create(name: &[u16]) -> io::Result<()> {
    // SAFETY: all pointers are null or point to texts that end with zero and outlive the calls,
    // and `notice` has the signature that Windows expects.
    unsafe {
        let class = WNDCLASSW {
            lpfnWndProc: Some(notice),
            hInstance: GetModuleHandleW(ptr::null()),
            lpszClassName: CLASS,
            ..Default::default()
        };
        if RegisterClassW(&raw const class) == 0 {
            return Err(io::Error::last_os_error());
        }
        let window = CreateWindowExW(
            0,
            CLASS,
            name.as_ptr(),
            0,
            0,
            0,
            0,
            0,
            HWND_MESSAGE,
            ptr::null_mut(),
            class.hInstance,
            ptr::null(),
        );
        if window.is_null() || WTSRegisterSessionNotification(window, NOTIFY_FOR_THIS_SESSION) == 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn receive() {
    let mut message = MSG::default();
    // SAFETY: `message` is valid for both calls, and belongs to this thread.
    unsafe {
        while GetMessageW(&raw mut message, ptr::null_mut(), 0, 0) > 0 {
            DispatchMessageW(&raw const message);
        }
    }
}

extern "system" fn notice(window: HWND, message: u32, reason: WPARAM, detail: LPARAM) -> LRESULT {
    let is_away = [
        WTS_SESSION_LOCK,
        WTS_CONSOLE_DISCONNECT,
        WTS_REMOTE_DISCONNECT,
    ]
    .iter()
    .any(|known| *known as usize == reason);
    let event = match message {
        // Any program of the person can ask a window to close. This one stays.
        WM_CLOSE => return 0,
        // Nobody would notice a locked computer any more.
        WM_DESTROY => Some(Event::Away),
        STARTED => Some(Event::Started),
        WM_WTSSESSION_CHANGE if is_away => Some(Event::Away),
        _ => None,
    };
    if let (Some(event), Some(listener)) = (event, LISTENER.get()) {
        listener(event);
        return 0;
    }
    // SAFETY: the values are those that Windows passed.
    unsafe { DefWindowProcW(window, message, reason, detail) }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use windows_sys::Win32::UI::WindowsAndMessaging::{SendMessageW, WM_NULL};

    use super::*;

    #[test]
    fn locking_is_noticed_and_unlocking_is_not() {
        let (sender, receiver) = mpsc::channel();
        let folder = Path::new("C:\\synthetic folder\\ключ");
        assert!(!reach(folder));
        watch(folder, move |event| sender.send(event).unwrap()).unwrap();
        // SAFETY: the class is a constant, and Windows checks the window.
        let send = |message, reason: u32| unsafe {
            let window = FindWindowExW(HWND_MESSAGE, ptr::null_mut(), CLASS, ptr::null());
            assert!(!window.is_null());
            SendMessageW(window, message, reason as usize, 0);
        };
        const UNLOCK: u32 = 8;
        send(WM_WTSSESSION_CHANGE, UNLOCK);
        send(WM_NULL, WTS_SESSION_LOCK);
        assert!(receiver.try_recv().is_err());
        for reason in [
            WTS_SESSION_LOCK,
            WTS_CONSOLE_DISCONNECT,
            WTS_REMOTE_DISCONNECT,
        ] {
            send(WM_WTSSESSION_CHANGE, reason);
            let event = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
            assert_eq!(event, Event::Away);
        }
        // Asking the window to close does not blind it.
        send(WM_CLOSE, 0);
        assert!(!reach(Path::new("C:\\other")));
        assert!(reach(folder));
        let event = receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(event, Event::Started);
        assert!(watch(folder, |_| ()).is_err());
    }
}
