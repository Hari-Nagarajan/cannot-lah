//! Independent, bounded restoration of factory uHTTPd after a LuCI-off trial.
use std::{
    env,
    fs::{self, OpenOptions},
    io::{self, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::MetadataExt,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

fn invalid(message: &'static str) -> io::Error {
    io::Error::other(message)
}

fn marker(path: PathBuf, contents: &[u8]) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(contents)?;
    file.sync_all()
}

fn port_open(port: u16) -> bool {
    let address = SocketAddr::from(([127, 0, 0, 1], port));
    TcpStream::connect_timeout(&address, Duration::from_millis(500)).is_ok()
}

fn listeners_restored(open: impl Fn(u16) -> bool) -> bool {
    open(8080) && open(8443)
}

fn main() -> io::Result<()> {
    let mut args = env::args();
    let _ = args.next();
    let mode = args
        .next()
        .ok_or_else(|| invalid("missing watchdog mode"))?;
    if mode != "--watchdog" && mode != "--deploy-watchdog" {
        return Err(invalid("unexpected watchdog mode"));
    }
    let arg = args.next().ok_or_else(|| invalid("missing work path"))?;
    if args.next().is_some() {
        return Err(invalid("unexpected argument"));
    }
    let suffix = arg
        .strip_prefix("/tmp/cannotlah-luci-off.")
        .ok_or_else(|| invalid("invalid work path"))?;
    if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(invalid("invalid work suffix"));
    }
    let work = PathBuf::from(arg);
    let meta = fs::symlink_metadata(&work)?;
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
        return Err(invalid("invalid work directory"));
    }
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
    {
        return Err(invalid("unexpected device firmware"));
    }
    marker(work.join("ready"), b"watchdog_ready=yes\n")?;
    if mode == "--watchdog" {
        thread::sleep(Duration::from_secs(40));
    } else {
        let deadline = Instant::now() + Duration::from_secs(60);
        while Instant::now() < deadline {
            let committed = work.join("commit");
            if committed.exists() {
                let meta = fs::symlink_metadata(&committed)?;
                if !meta.file_type().is_file()
                    || meta.uid() != 0
                    || meta.mode() & 0o777 != 0o600
                    || fs::read(&committed)? != b"yes\n"
                {
                    break;
                }
                return marker(work.join("done"), b"uhttpd_boot_block=committed\n");
            }
            thread::sleep(Duration::from_millis(100));
        }
        if !Command::new("/etc/init.d/uhttpd")
            .arg("enable")
            .env_clear()
            .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success()
        {
            return Err(invalid("factory uHTTPd boot enable failed"));
        }
    }
    if !Command::new("/etc/init.d/uhttpd")
        .arg("start")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?
        .success()
    {
        return Err(invalid("factory uHTTPd start failed"));
    }
    let deadline = Instant::now() + Duration::from_secs(12);
    while !listeners_restored(port_open) {
        if Instant::now() >= deadline {
            return Err(invalid("factory uHTTPd listeners did not return"));
        }
        thread::sleep(Duration::from_millis(200));
    }
    if mode == "--deploy-watchdog" {
        let state = PathBuf::from("/etc/cannotlah-luci-off");
        if state.exists() {
            let meta = fs::symlink_metadata(&state)?;
            if !meta.file_type().is_file()
                || meta.uid() != 0
                || meta.mode() & 0o777 != 0o600
                || fs::read(&state)? != b"cannotlah-luci-off-v1\n"
            {
                return Err(invalid("invalid LuCI policy marker"));
            }
            fs::remove_file(state)?;
        }
        marker(work.join("done"), b"uhttpd_boot_block=rolled_back\n")
    } else {
        marker(
            work.join("done"),
            b"uhttpd_restore=passed ports=8080,8443\n",
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn both_listeners_must_return() {
        for available in [vec![], vec![8080], vec![8443]] {
            assert!(!listeners_restored(|port| available.contains(&port)));
        }
        assert!(listeners_restored(|port| matches!(port, 8080 | 8443)));
    }
}
