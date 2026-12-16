//! Fixed, one-shot recovery watchdog for the factory nginx restart rehearsal.
//! It accepts only a root-owned disposable work directory and pinned backups.
use serde_json::{Value, json};

use panel_network::recovery::{ProtectedFile, Trial, http_ok, marker};
use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

unsafe extern "C" {
    fn kill(pid: i32, signal: i32) -> i32;
}

const FILES: &[ProtectedFile] = &[
    ProtectedFile {
        name: "nginx.init.before",
        installed: "/etc/init.d/nginx",
        digest: "4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340",
        mode: 0o755,
    },
    ProtectedFile {
        name: "nginx.conf.before",
        installed: "/etc/nginx/nginx.conf",
        digest: "4f17c842a4d181f68b761c0aec453dd564a554f3603a5e245ea10a05a2786a1d",
        mode: 0o600,
    },
    ProtectedFile {
        name: "gl.conf.before",
        installed: "/etc/nginx/conf.d/gl.conf",
        digest: "d1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615",
        mode: 0o644,
    },
];

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

fn switch_work(path: &Path) -> io::Result<Option<PathBuf>> {
    let marker = path.join("switch-work");
    if !marker.exists() {
        return Ok(None);
    }
    let meta = fs::symlink_metadata(&marker)?;
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o600 {
        return Err(invalid("invalid switch marker"));
    }
    let value = fs::read_to_string(marker)?;
    let name = value.trim_end_matches('\n');
    let suffix = name
        .strip_prefix("/tmp/cannotlah-webpath.")
        .ok_or_else(|| invalid("invalid switch work path"))?;
    if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(invalid("invalid switch work suffix"));
    }
    let work = PathBuf::from(name);
    let meta = fs::symlink_metadata(&work)?;
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid("switch work is not root-owned"));
    }
    let config = fs::symlink_metadata(work.join("operational.conf"))?;
    if !config.file_type().is_file() || config.uid() != 0 || config.mode() & 0o022 != 0 {
        return Err(invalid("invalid operational nginx config"));
    }
    Ok(Some(work))
}

fn route_trial(work: &Path) -> io::Result<bool> {
    let path = work.join("live-route-mode");
    let meta = match fs::symlink_metadata(&path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0o600
        || fs::read(&path)? != b"1\n"
    {
        return Err(invalid("invalid route trial marker"));
    }
    Ok(true)
}

fn stop_trial_master(work: &Path) -> io::Result<bool> {
    let expected = format!("/usr/sbin/nginx -c {}/operational.conf", work.display());
    let mut matches = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
        else {
            continue;
        };
        let Ok(command) = fs::read(entry.path().join("cmdline")) else {
            continue;
        };
        if command
            .windows(expected.len())
            .any(|part| part == expected.as_bytes())
            && fs::read_link(entry.path().join("exe")).ok().as_deref()
                == Some(Path::new("/usr/sbin/nginx"))
        {
            matches.push(pid);
        }
    }
    if matches.len() > 1 {
        return Err(invalid("multiple operational trial masters"));
    }
    let Some(pid) = matches.pop() else {
        return Ok(false);
    };
    if unsafe { kill(pid, 15) } != 0 {
        return Err(io::Error::last_os_error());
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while let Ok(status) = fs::read_to_string(format!("/proc/{pid}/status")) {
        if status
            .lines()
            .any(|line| line.starts_with("State:") && line.contains("Z (zombie)"))
        {
            break;
        }
        if Instant::now() >= deadline {
            return Err(invalid("trial master did not stop"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(true)
}

fn stop_orphan_trial_workers(work: &Path) -> io::Result<()> {
    let filter = format!("{}/worker-filter.so", work.display());
    let mut workers = Vec::new();
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<i32>().ok())
        else {
            continue;
        };
        let base = entry.path();
        let (Ok(status), Ok(command), Ok(maps)) = (
            fs::read_to_string(base.join("status")),
            fs::read(base.join("cmdline")),
            fs::read_to_string(base.join("maps")),
        ) else {
            continue;
        };
        if !status.lines().any(|line| line == "PPid:\t1")
            || !status
                .lines()
                .any(|line| line == "Uid:\t60001\t60001\t60001\t60001")
            || !status.lines().any(|line| line == "NoNewPrivs:\t1")
            || !status.lines().any(|line| line == "Seccomp:\t2")
            || !command.starts_with(b"nginx: worker process")
            || !maps.contains(&filter)
        {
            continue;
        }
        workers.push(pid);
    }
    if workers.len() > 2 {
        return Err(invalid("unexpected number of orphaned trial workers"));
    }
    for pid in &workers {
        if unsafe { kill(*pid, 9) } != 0
            && io::Error::last_os_error().kind() != io::ErrorKind::NotFound
        {
            return Err(io::Error::last_os_error());
        }
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    while workers
        .iter()
        .any(|pid| Path::new(&format!("/proc/{pid}")).exists())
    {
        if Instant::now() >= deadline {
            return Err(invalid("orphaned trial worker did not stop"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    Ok(())
}

fn panel_path(value: &str) -> io::Result<PathBuf> {
    let suffix = value
        .strip_prefix("/tmp/cannotlah-webpath.")
        .ok_or_else(|| invalid("invalid panel directory"))?;
    if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Err(invalid("invalid panel suffix"));
    }
    let path = PathBuf::from(value);
    let meta = fs::symlink_metadata(&path)?;
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid("invalid panel directory metadata"));
    }
    let filter = fs::symlink_metadata(path.join("worker-filter.so"))?;
    if !filter.file_type().is_file() || filter.uid() != 0 || filter.mode() & 0o022 != 0 {
        return Err(invalid("invalid worker filter metadata"));
    }
    Ok(path)
}

fn stop_trial_service(work: &Path, rollback: &Path) -> io::Result<Option<bool>> {
    let marker_path = rollback.join("trial-service");
    let meta = match fs::symlink_metadata(&marker_path) {
        Ok(meta) => meta,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error),
    };
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0o600
        || fs::read(&marker_path)? != b"cannotlah-nginx-operational-trial\n"
    {
        return Err(invalid("invalid trial service marker"));
    }
    let query = r#"{"name":"cannotlah-nginx-operational-trial"}"#;
    let listing = Command::new("/bin/ubus")
        .args(["-S", "call", "service", "list", query])
        .output()?;
    if !listing.status.success() {
        return Err(invalid("trial service lookup failed"));
    }
    let data: Value = serde_json::from_slice(&listing.stdout)?;
    if data != json!({}) {
        let instance = &data["cannotlah-nginx-operational-trial"]["instances"]["instance1"];
        let launcher = format!(
            "{1}/watchdog --reap-orphans {0} && echo 0 > /sys/fs/cgroup/{2}.main/cgroup.procs && exec /usr/sbin/nginx -c {0}/operational.conf -g 'daemon off;' >>{0}/nginx.stdout 2>>{0}/nginx.error",
            work.display(),
            rollback.display(),
            work.file_name()
                .ok_or_else(|| invalid("missing panel name"))?
                .to_string_lossy()
        );
        let expected = json!(["/bin/sh", "-c", launcher]);
        if instance["command"] != expected {
            return Err(invalid("unexpected trial service command"));
        }
        if instance["running"] == true {
            let pid = instance["pid"]
                .as_i64()
                .ok_or_else(|| invalid("trial service PID missing"))?;
            if pid <= 1 || pid > i32::MAX as i64 {
                return Err(invalid("invalid trial service PID"));
            }
            let expected_cmdline =
                format!("/usr/sbin/nginx -c {}/operational.conf", work.display());
            if !fs::read(format!("/proc/{pid}/cmdline"))?
                .windows(expected_cmdline.len())
                .any(|part| part == expected_cmdline.as_bytes())
                || fs::read_link(format!("/proc/{pid}/exe"))? != Path::new("/usr/sbin/nginx")
            {
                return Err(invalid("trial service PID does not match nginx"));
            }
        }
        let deleted = Command::new("/bin/ubus")
            .args(["-S", "call", "service", "delete", query])
            .status()?;
        if !deleted.success() {
            return Err(invalid("trial service deletion failed"));
        }
    }
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        let listing = Command::new("/bin/ubus")
            .args(["-S", "call", "service", "list", query])
            .output()?;
        if !listing.status.success() {
            return Err(invalid("trial service listing failed after deletion"));
        }
        if serde_json::from_slice::<Value>(&listing.stdout)? == json!({}) {
            break;
        }
        if Instant::now() >= deadline {
            return Err(invalid("trial service remained registered"));
        }
        thread::sleep(Duration::from_millis(100));
    }
    stop_trial_master(work)?;
    stop_orphan_trial_workers(work)?;
    Ok(Some(true))
}

fn main() -> io::Result<()> {
    let mut args = env::args();
    if args.next().is_none() {
        return Err(invalid("missing program name"));
    }
    let mode = args.next().ok_or_else(|| invalid("missing mode"))?;
    if mode == "--reap-orphans" {
        let panel = panel_path(&args.next().ok_or_else(|| invalid("missing panel path"))?)?;
        if args.next().is_some() {
            return Err(invalid("unexpected argument"));
        }
        if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
            || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
        {
            return Err(invalid("unexpected device firmware"));
        }
        return stop_orphan_trial_workers(&panel);
    }
    if mode != "--watchdog" {
        return Err(invalid("unexpected mode"));
    }
    let path = Trial::Web.work_path(&args.next().ok_or_else(|| invalid("missing work path"))?)?;
    if args.next().is_some() {
        return Err(invalid("unexpected argument"));
    }
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
    {
        return Err(invalid("unexpected device firmware"));
    }
    let recovery = Trial::Web.arm(&path, FILES)?;
    let switch = switch_work(&path)?;
    let route_mode = switch
        .as_deref()
        .map(route_trial)
        .transpose()?
        .unwrap_or(false);
    marker(&path.join("ready"), "watchdog_ready=yes\n")?;
    let deadline = Instant::now()
        + Duration::from_secs(if route_mode {
            80
        } else if path.join("trial-service").exists() {
            95
        } else if switch.is_some() {
            45
        } else {
            15
        });
    while Instant::now() < deadline {
        if path.join("success").exists() {
            marker(&path.join("done"), "rollback_skipped=approved\n")?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    let stopped = if let Some(work) = switch.as_deref() {
        match stop_trial_service(work, &path)? {
            Some(stopped) => stopped,
            None => stop_trial_master(work)?,
        }
    } else {
        false
    };
    let changed = recovery.restore()?;
    let status = Command::new("/etc/init.d/nginx")
        .arg("restart")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(invalid("factory nginx restart failed"));
    }
    let ready_until = Instant::now() + Duration::from_secs(8);
    while !http_ok() {
        if Instant::now() >= ready_until {
            return Err(invalid("factory HTTP failed after rollback"));
        }
        thread::sleep(Duration::from_millis(200));
    }
    recovery.verify()?;
    let detail = if switch.is_some() {
        format!(" trial_master_stopped={}", u8::from(stopped))
    } else {
        String::new()
    };
    marker(
        &path.join("done"),
        &format!("factory_rollback=passed restored_files={changed} http=passed{detail}\n"),
    )?;
    Ok(())
}
