//! Disposable read-only probe: can the installed log reader run without root?
use std::{
    io::{self, Read},
    os::unix::process::CommandExt,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

unsafe extern "C" {
    fn setgroups(count: usize, groups: *const u32) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
}

fn main() -> io::Result<()> {
    for id in [514, 81, 60003] {
        let mut command = Command::new("/sbin/logread");
        command
            .args(["-l", "10"])
            .env_clear()
            .stdin(Stdio::null())
            .stderr(Stdio::null());
        unsafe {
            command.pre_exec(move || {
                if setgroups(0, std::ptr::null()) != 0 || setgid(id) != 0 || setuid(id) != 0 {
                    return Err(io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = command.stdout(Stdio::piped()).spawn()?;
        let deadline = Instant::now() + Duration::from_secs(3);
        let status = loop {
            if let Some(status) = child.try_wait()? {
                break Some(status);
            }
            if Instant::now() >= deadline {
                child.kill()?;
                child.wait()?;
                break None;
            }
            thread::sleep(Duration::from_millis(20));
        };
        let mut output = Vec::new();
        child
            .stdout
            .take()
            .unwrap()
            .take(65_537)
            .read_to_end(&mut output)?;
        println!(
            "uid={id} exit={:?} timeout={} bytes={}",
            status.and_then(|s| s.code()),
            status.is_none(),
            output.len()
        );
    }
    Ok(())
}
