//! One application for each person. The usual plugin talks to other programs over D-Bus on
//! Linux, with a library that any of them can bring to a halt (RUSTSEC-2026-0724). A locked
//! file is enough to notice the first application, and a socket or a window to reach it.

use std::{
    fs::{self, File, TryLockError},
    io,
    path::Path,
    thread,
    time::Duration,
};

/// How often a second start tries to reach the first one, which may still be starting.
const ATTEMPTS: u32 = 20;
const PAUSE: Duration = Duration::from_millis(100);

/// Keeps other applications from starting with the same folder until it is dropped or the
/// process ends.
pub(crate) struct Instance(#[expect(dead_code, reason = "only has to exist")] File);

/// Returns nothing if another application uses the folder and shows its window now. One that
/// does not answer is no reason to refuse the start.
pub(crate) fn claim(folder: &Path) -> io::Result<Option<Instance>> {
    fs::create_dir_all(folder)?;
    let lock = File::create(folder.join("instance.lock"))?;
    match lock.try_lock() {
        Ok(()) => return Ok(Some(Instance(lock))),
        Err(TryLockError::WouldBlock) => {}
        Err(TryLockError::Error(error)) => return Err(error),
    }
    for _ in 0..ATTEMPTS {
        if reach(folder) {
            return Ok(None);
        }
        thread::sleep(PAUSE);
    }
    Err(io::ErrorKind::TimedOut.into())
}

#[cfg(windows)]
use crate::session::reach;

#[cfg(unix)]
fn reach(folder: &Path) -> bool {
    std::os::unix::net::UnixStream::connect(folder.join(SOCKET)).is_ok()
}

#[cfg(unix)]
const SOCKET: &str = "instance.sock";

/// Calls `shown` for each further start.
#[cfg(unix)]
pub(crate) fn listen(folder: &Path, shown: impl Fn() + Send + 'static) -> io::Result<()> {
    let socket = folder.join(SOCKET);
    // Left behind by an application that did not end properly.
    match fs::remove_file(&socket) {
        Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
        _ => {}
    }
    let listener = std::os::unix::net::UnixListener::bind(&socket)?;
    thread::Builder::new()
        .name("instance".into())
        .spawn(move || {
            // Being reached is the whole message. Nothing is read.
            for connection in listener.incoming() {
                match connection {
                    Ok(_) => shown(),
                    Err(_) => thread::sleep(PAUSE),
                }
            }
        })?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn folder(name: &str) -> std::path::PathBuf {
        std::env::temp_dir().join(format!("cyphrnex-{name}-{}", std::process::id()))
    }

    #[test]
    fn an_application_that_does_not_answer_is_no_obstacle() {
        let folder = folder("silent");
        let first = claim(&folder).unwrap().unwrap();
        assert_eq!(
            claim(&folder).err().unwrap().kind(),
            io::ErrorKind::TimedOut
        );
        drop(first);
        assert!(claim(&folder).unwrap().is_some());
        fs::remove_dir_all(folder).unwrap();
    }

    #[cfg(unix)]
    #[test]
    fn a_second_start_shows_the_first_one() {
        use std::{os::unix::net::UnixListener, sync::mpsc};

        let folder = folder("one");
        fs::create_dir_all(&folder).unwrap();
        // As after a crash.
        fs::write(folder.join("instance.lock"), "").unwrap();
        drop(UnixListener::bind(folder.join(SOCKET)).unwrap());

        let first = claim(&folder).unwrap();
        assert!(first.is_some());
        let (sender, receiver) = mpsc::channel();
        listen(&folder, move || sender.send(()).unwrap()).unwrap();
        assert!(claim(&folder).unwrap().is_none());
        receiver.recv_timeout(Duration::from_secs(5)).unwrap();
        assert!(receiver.try_recv().is_err());
        // Another folder belongs to another application.
        assert!(claim(&folder.join("other")).unwrap().is_some());
        fs::remove_dir_all(folder).unwrap();
    }
}
