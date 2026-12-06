//! Low-level process helpers for the watchdog: serialized spawning, safe
//! diagnostic text, signal reset on Unix and a kill-on-close job on Windows.
#[cfg(all(test, unix, any(target_os = "macos", target_env = "gnu")))]
use std::sync::MutexGuard;
use std::{
    io,
    process::{Child, Command},
    sync::Mutex,
};

static SPAWN_LOCK: Mutex<()> = Mutex::new(());

/// Starts `command`, never at the same moment as another spawn made through
/// this function.
///
/// On macOS a new child's pipe ends are marked close-on-exec only after they
/// are created, so a process forked by another thread in that gap keeps a copy
/// of them. If that copy is a watchdog's stdin, the watchdog never sees its
/// owner exit. Serializing spawns closes the gap for every caller that uses
/// this function, so applications that start other processes should use it
/// as well.
pub fn spawn(command: &mut Command) -> io::Result<Child> {
    let _guard = crate::lock(&SPAWN_LOCK);
    command.spawn()
}

/// Holds every spawn made through [`spawn`] until dropped, so a test can stop
/// one partway.
#[cfg(all(test, unix, any(target_os = "macos", target_env = "gnu")))]
pub(crate) fn hold_spawns() -> MutexGuard<'static, ()> {
    crate::lock(&SPAWN_LOCK)
}

/// Where [`printable`] is inside an ANSI escape sequence.
#[derive(Clone, Copy)]
enum Escape {
    Outside,
    /// Just read ESC.
    Started,
    /// Inside a control sequence (ESC `[`), until its final byte.
    Sequence,
}

/// `line` with ANSI escape sequences and other control characters removed,
/// trimmed: safe to show or log.
pub(crate) fn printable(line: &str) -> String {
    let mut text = String::with_capacity(line.len());
    let mut escape = Escape::Outside;
    for char in line.chars() {
        escape = match escape {
            Escape::Outside if char == '\x1b' => Escape::Started,
            Escape::Outside => {
                if !char.is_control() {
                    text.push(char);
                }
                Escape::Outside
            }
            // ESC followed by anything but `[` is a two-character sequence.
            Escape::Started if char == '[' => Escape::Sequence,
            Escape::Started => Escape::Outside,
            Escape::Sequence if ('@'..='~').contains(&char) => Escape::Outside,
            Escape::Sequence => Escape::Sequence,
        };
    }
    text.trim().to_owned()
}

/// Starts `command`'s child apart from its parent: in its own process group
/// with default signal handling on Unix, and without a console on Windows.
pub(crate) fn isolate(command: &mut Command) {
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
        unmask_signals(command);
    }
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        command.creation_flags(windows_sys::Win32::System::Threading::CREATE_NO_WINDOW);
    }
}

/// Makes `command`'s child start with no blocked signals and the default
/// SIGTERM action.
///
/// A child inherits the signal mask of the thread that forks it, and an
/// ignored SIGTERM survives exec; either would let the CLI shrug off the
/// watchdog's SIGTERM.
#[cfg(unix)]
fn unmask_signals(command: &mut Command) {
    use std::os::unix::process::CommandExt;

    fn reset() -> io::Result<()> {
        // SAFETY: called in the forked child before exec, where only
        // async-signal-safe functions may run; sigemptyset, sigprocmask and
        // sigaction are. Both structs are fully initialised before use.
        unsafe {
            let mut nothing: libc::sigset_t = std::mem::zeroed();
            libc::sigemptyset(&mut nothing);
            if libc::sigprocmask(libc::SIG_SETMASK, &nothing, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
            let mut default: libc::sigaction = std::mem::zeroed();
            default.sa_sigaction = libc::SIG_DFL;
            if libc::sigaction(libc::SIGTERM, &default, std::ptr::null_mut()) != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        Ok(())
    }
    // SAFETY: `reset` only makes async-signal-safe calls (see above).
    unsafe {
        command.pre_exec(reset);
    }
}

/// Puts `process` in a new job object that kills every process in it when
/// the returned handle, the job's last, is closed.
#[cfg(windows)]
pub(crate) fn kill_on_close_job(
    process: &impl std::os::windows::io::AsRawHandle,
) -> io::Result<std::os::windows::io::OwnedHandle> {
    use std::os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle};
    use windows_sys::Win32::System::JobObjects as jobs;

    fn check(succeeded: i32) -> io::Result<()> {
        if succeeded == 0 {
            Err(io::Error::last_os_error())
        } else {
            Ok(())
        }
    }

    // SAFETY: both arguments may be null (default security, no name).
    let raw = unsafe { jobs::CreateJobObjectW(std::ptr::null(), std::ptr::null()) };
    if raw.is_null() {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `raw` is a new handle with no other owner.
    let job = unsafe { OwnedHandle::from_raw_handle(raw) };
    let limits = jobs::JOBOBJECT_EXTENDED_LIMIT_INFORMATION {
        BasicLimitInformation: jobs::JOBOBJECT_BASIC_LIMIT_INFORMATION {
            LimitFlags: jobs::JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE,
            ..Default::default()
        },
        ..Default::default()
    };
    // SAFETY: `job` is open, and the pointer and length describe `limits`,
    // which outlives the call.
    check(unsafe {
        jobs::SetInformationJobObject(
            job.as_raw_handle(),
            jobs::JobObjectExtendedLimitInformation,
            std::ptr::from_ref(&limits).cast(),
            size_of::<jobs::JOBOBJECT_EXTENDED_LIMIT_INFORMATION>() as u32,
        )
    })?;
    // SAFETY: both handles are open for the duration of the call.
    check(unsafe { jobs::AssignProcessToJobObject(job.as_raw_handle(), process.as_raw_handle()) })?;
    Ok(job)
}
