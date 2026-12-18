//! Candidate procd command: prepare a fresh runtime and supervise one nginx tree.
//! A root-owned init file with a separately reviewed manifest pin is still needed.
use std::{
    env, fs,
    io::{self, Read},
    os::unix::{fs::MetadataExt, process::CommandExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const ALPHABET: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
const POLL: Duration = Duration::from_millis(100);
const STOP_WAIT: Duration = Duration::from_secs(3);
static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn signal(number: i32, handler: extern "C" fn(i32)) -> usize;
    fn kill(pid: i32, signal: i32) -> i32;
    fn setpgid(pid: i32, pgid: i32) -> i32;
    fn getppid() -> u32;
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn prctl(option: i32, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> i32;
}

extern "C" fn stop(_signal: i32) {
    STOP.store(true, Ordering::SeqCst);
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn path_for(random: &[u8; 6]) -> PathBuf {
    let suffix = random
        .iter()
        .map(|byte| ALPHABET[(usize::from(*byte)) % ALPHABET.len()] as char)
        .collect::<String>();
    PathBuf::from(format!("/tmp/cannotlah-webpath.{suffix}"))
}

fn fresh_path() -> io::Result<PathBuf> {
    let mut source = fs::File::open("/dev/urandom")?;
    for _ in 0..32 {
        let mut random = [0_u8; 6];
        source.read_exact(&mut random)?;
        let path = path_for(&random);
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(path),
            Ok(_) => continue,
            Err(error) => return Err(error),
        }
    }
    Err(invalid("could not allocate a fresh runtime name"))
}

fn parent_bound_process(command: &mut Command, new_group: bool) {
    let parent = std::process::id();
    unsafe {
        command.pre_exec(move || {
            #[cfg(target_os = "linux")]
            if prctl(1, 9, 0, 0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            if getppid() != parent {
                return Err(io::Error::from_raw_os_error(10));
            }
            if new_group && setpgid(0, 0) != 0 {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
}

fn spawn(
    path: &Path,
    install: &Path,
    pin: &str,
    runtime: &Path,
    new_group: bool,
) -> io::Result<Child> {
    let mut command = Command::new(path);
    command
        .arg(install)
        .arg(pin)
        .arg(runtime)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    parent_bound_process(&mut command, new_group);
    command.spawn()
}

fn wait_preparer(child: &mut Child) -> io::Result<()> {
    loop {
        if STOP.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err(invalid("preparation interrupted"));
        }
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(invalid(format!("runtime preparation failed: {status}")))
            };
        }
        thread::sleep(POLL);
    }
}

fn signal_group(child: &Child, number: i32) -> io::Result<()> {
    let group = i32::try_from(child.id()).map_err(|_| invalid("child PID overflow"))?;
    if unsafe { kill(-group, number) } != 0 {
        let error = io::Error::last_os_error();
        if error.raw_os_error() != Some(3) {
            return Err(error);
        }
    }
    Ok(())
}

fn wait_group_gone(group: u32, timeout: Duration) -> io::Result<()> {
    let group = i32::try_from(group).map_err(|_| invalid("process group overflow"))?;
    let deadline = Instant::now() + timeout;
    loop {
        if unsafe { kill(-group, 0) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() == Some(3) {
                return Ok(());
            }
            return Err(error);
        }
        if Instant::now() >= deadline {
            return Err(invalid("web process group still exists after stop"));
        }
        thread::sleep(POLL);
    }
}

fn wait_supervisor(child: &mut Child) -> io::Result<()> {
    loop {
        if STOP.load(Ordering::SeqCst) {
            signal_group(child, 15)?;
            let deadline = Instant::now() + STOP_WAIT;
            while Instant::now() < deadline {
                if child.try_wait()?.is_some() {
                    signal_group(child, 9)?;
                    return Ok(());
                }
                thread::sleep(POLL);
            }
            signal_group(child, 9)?;
            let _ = child.wait();
            return Ok(());
        }
        if let Some(status) = child.try_wait()? {
            signal_group(child, 9)?;
            return Err(invalid(format!("web supervisor exited: {status}")));
        }
        thread::sleep(POLL);
    }
}

fn cleanup_runtime(path: &Path) -> io::Result<()> {
    let metadata = match fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(invalid("runtime cleanup refused unexpected directory"));
    }
    // Only after all descendants are gone. Removing the empty cgroup
    // releases its network programs even if the supervisor was killed.
    panel_network::cleanup(path)?;
    fs::remove_dir_all(path)
}

// A SIGKILL of this runner also kills its direct supervisor, but nginx workers
// can outlive both. Reap only workers attributable to this exact boot package.
fn candidate_worker(pid: i32, install: &Path) -> io::Result<Option<PathBuf>> {
    let base = PathBuf::from(format!("/proc/{pid}"));
    let (Ok(status), Ok(command), Ok(maps)) = (
        fs::read_to_string(base.join("status")),
        fs::read(base.join("cmdline")),
        fs::read_to_string(base.join("maps")),
    ) else {
        return Ok(None);
    };
    let uid = status
        .lines()
        .any(|line| line == "Uid:\t60001\t60001\t60001\t60001");
    if !uid || !command.starts_with(b"nginx: worker process") {
        return Ok(None);
    }
    let confined = status.lines().any(|line| line == "NoNewPrivs:\t1")
        && status.lines().any(|line| line == "Seccomp:\t2")
        && fs::read_link(base.join("exe")).ok().as_deref() == Some(Path::new("/usr/sbin/nginx"));
    if !confined {
        return Err(invalid(format!("ambiguous nginx worker {pid}")));
    }
    let filter = fs::read(install.join("worker-filter.so"))?;
    for line in maps.lines() {
        let Some(path) = line.split_whitespace().nth(5) else {
            continue;
        };
        let Some(runtime) = path.strip_suffix("/worker-filter.so") else {
            continue;
        };
        let Some(suffix) = runtime.strip_prefix("/tmp/cannotlah-webpath.") else {
            continue;
        };
        if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            continue;
        }
        let runtime_path = Path::new(runtime);
        let Ok(meta) = fs::symlink_metadata(runtime_path) else {
            continue;
        };
        if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err(invalid(format!("unsafe worker runtime {runtime}")));
        }
        if fs::read(runtime_path.join("worker-filter.so"))? == filter {
            return Ok(Some(runtime_path.to_path_buf()));
        }
    }
    Err(invalid(format!("unattributed confined nginx worker {pid}")))
}

fn reap_orphans(install: &Path) -> io::Result<()> {
    let mut workers = Vec::new();
    let mut runtimes = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if let Some(runtime) = candidate_worker(pid, install)? {
            let status = fs::read_to_string(entry.path().join("status"))?;
            if !status.lines().any(|line| line == "PPid:\t1") {
                return Err(invalid(format!("confined worker {pid} is still parented")));
            }
            workers.push(pid);
            if !runtimes.contains(&runtime) {
                runtimes.push(runtime);
            }
        }
    }
    if workers.len() > 2 {
        return Err(invalid("unexpected number of orphaned web workers"));
    }
    for pid in &workers {
        if candidate_worker(*pid, install)?.is_none() {
            return Err(invalid(format!("worker {pid} changed before stop")));
        }
        if unsafe { kill(*pid, 9) } != 0 {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(3) {
                return Err(error);
            }
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while workers
        .iter()
        .any(|pid| Path::new(&format!("/proc/{pid}")).exists())
    {
        if Instant::now() >= deadline {
            return Err(invalid("orphaned web worker did not stop"));
        }
        thread::sleep(POLL);
    }
    for runtime in runtimes {
        let name = runtime.to_string_lossy();
        for entry in fs::read_dir("/proc")? {
            let entry = entry?;
            if entry
                .file_name()
                .to_str()
                .and_then(|pid| pid.parse::<u32>().ok())
                .is_none()
            {
                continue;
            }
            if fs::read_to_string(entry.path().join("maps"))
                .is_ok_and(|maps| maps.contains(name.as_ref()))
            {
                return Err(invalid(format!("runtime {name} still mapped")));
            }
        }
        cleanup_runtime(&runtime)?;
    }
    Ok(())
}

fn run(install: &Path, pin: &str) -> io::Result<()> {
    if !install.is_absolute()
        || pin.len() != 64
        || !pin.bytes().all(|byte| byte.is_ascii_hexdigit())
    {
        return Err(invalid("invalid installation path or manifest pin"));
    }
    // procd respawn must not start a second listener tree beside survivors.
    reap_orphans(install)?;
    let runtime = fresh_path()?;
    let mut group = None;
    let result = (|| {
        let mut preparer = spawn(&install.join("boot-prepare"), install, pin, &runtime, false)?;
        wait_preparer(&mut preparer)?;
        let mut supervisor = spawn(
            &install.join("boot-supervisor"),
            install,
            pin,
            &runtime,
            true,
        )?;
        group = Some(supervisor.id());
        let result = wait_supervisor(&mut supervisor);
        // A direct child exit does not imply its descendants exited.
        signal_group(&supervisor, 9)?;
        let _ = supervisor.wait()?;
        result
    })();
    if let Some(group) = group {
        wait_group_gone(group, STOP_WAIT)?;
    }
    let cleanup = cleanup_runtime(&runtime);
    match (result, cleanup) {
        (Err(error), _) => Err(error),
        (Ok(()), cleanup) => cleanup,
    }
}

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() == 3 && args[1] == "--reap-orphans" {
        let install = Path::new(&args[2]);
        if !install.is_absolute() {
            return Err(invalid("invalid reaper arguments"));
        }
        return reap_orphans(install);
    }
    if args.len() != 3 {
        return Err(invalid(
            "usage: cannotlah-web-boot-runner INSTALL_DIR PINNED_MANIFEST_SHA256",
        ));
    }
    for signal_number in [1, 2, 15] {
        unsafe { signal(signal_number, stop) };
    }
    run(Path::new(&args[1]), &args[2])
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn runtime_name_matches_preparer_contract() {
        let path = path_for(&[0, 1, 2, 3, 4, 5]);
        assert_eq!(path, PathBuf::from("/tmp/cannotlah-webpath.ABCDEF"));
        assert_eq!(path.file_name().unwrap().to_str().unwrap().len(), 24);
    }

    #[test]
    fn failed_preparer_is_not_accepted() {
        let mut child = Command::new("/bin/sh")
            .args(["-c", "exit 1"])
            .spawn()
            .unwrap();
        assert!(wait_preparer(&mut child).is_err());
    }

    #[test]
    fn process_group_can_be_stopped_and_reaped() {
        let mut command = Command::new("/bin/sleep");
        command.arg("5");
        parent_bound_process(&mut command, true);
        let mut child = command.spawn().unwrap();
        signal_group(&child, 9).unwrap();
        assert!(!child.wait().unwrap().success());
        wait_group_gone(child.id(), Duration::from_secs(1)).unwrap();
    }
}
