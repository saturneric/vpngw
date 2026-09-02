//! Entering a network namespace, and getting back out again.
//!
//! `runner.rs` and `deployment.rs` each carried a byte-for-byte copy of this — two `extern "C"`
//! declarations of `setns` and two identical helpers in one crate. One copy, with the restore
//! made a guard rather than a hopeful line at the end of a function.

use std::fs::File;

use anyhow::{Context, Result};

extern "C" {
    #[link_name = "setns"]
    fn libc_setns(fd: i32, nstype: i32) -> i32;
}

fn setns(file: &File) -> Result<()> {
    use std::os::fd::AsRawFd;
    // SAFETY: a plain syscall with a valid fd; nothing is borrowed across it.
    let rc = unsafe { libc_setns(file.as_raw_fd(), 0) };
    if rc != 0 {
        anyhow::bail!("setns failed: {}", std::io::Error::last_os_error());
    }
    Ok(())
}

/// Restores the previous network namespace on drop.
///
/// The restore cannot be allowed to fail quietly: every observation taken afterwards would be
/// of the wrong kernel, and the run would still report a verdict. There is no correct way to
/// carry on from here, so this aborts rather than returning to a caller that cannot know.
pub struct NetnsGuard {
    previous: Option<File>,
}

impl NetnsGuard {
    /// Enter `ns`, remembering where we were.
    pub fn enter(ns: &str) -> Result<NetnsGuard> {
        let previous = File::open("/proc/self/ns/net").context("opening our namespace")?;
        let target = File::open(format!("/var/run/netns/{ns}"))
            .with_context(|| format!("opening the {ns} namespace"))?;
        setns(&target)?;
        Ok(NetnsGuard { previous: Some(previous) })
    }
}

impl Drop for NetnsGuard {
    fn drop(&mut self) {
        if let Some(previous) = self.previous.take() {
            if let Err(e) = setns(&previous) {
                eprintln!("FATAL: could not restore the original network namespace: {e}");
                std::process::abort();
            }
        }
    }
}

/// Run `f` inside the `ns` namespace, restoring the previous one whatever happens — including
/// a panic, which the old hand-written version leaked.
pub fn in_netns<T>(ns: &str, f: impl FnOnce() -> Result<T>) -> Result<T> {
    let _guard = NetnsGuard::enter(ns)?;
    f()
}
