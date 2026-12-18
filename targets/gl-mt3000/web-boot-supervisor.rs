//! Candidate lifecycle for a prepared confined web runtime.
//! The staged procd init and an ordered installer remain untested on the device.

use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::atomic::{AtomicBool, Ordering},
    thread,
    time::{Duration, Instant},
};

const WORKER_INIT_TEMPLATE: &str = include_str!("worker-init.lua.in");
const NGINX_BOOT_TEMPLATE: &str = include_str!("nginx-boot.conf.in");
const SOCKET_WAIT: Duration = Duration::from_secs(8);
const WORKER_WAIT: Duration = Duration::from_secs(8);
const POLL: Duration = Duration::from_millis(100);
static STOP: AtomicBool = AtomicBool::new(false);

unsafe extern "C" {
    fn signal(number: i32, handler: extern "C" fn(i32)) -> usize;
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

use panel_network::{PanelRuntime, valid_runtime_path};
fn safe_directory(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(invalid(format!(
            "unsafe runtime directory: {}",
            path.display()
        )));
    }
    Ok(())
}

fn safe_file(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() == 0
    {
        return Err(invalid(format!("unsafe runtime file: {}", path.display())));
    }
    Ok(())
}

fn render_worker_init(template: &str, runtime: &Path) -> io::Result<String> {
    let path = runtime
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 runtime path"))?;
    if !runtime.is_absolute()
        || path.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        })
        || template.matches("__CANNOTLAH_WORK__").count() != 2
        || template.matches("__CANNOTLAH_CONFIG__").count() != 1
    {
        return Err(invalid("invalid worker hook template or runtime path"));
    }
    let result = template
        .replace("__CANNOTLAH_WORK__", path)
        .replace("__CANNOTLAH_CONFIG__", &format!("{path}/config"));
    if result.contains("__CANNOTLAH_") {
        return Err(invalid("worker hook contains unresolved placeholder"));
    }
    Ok(result)
}

fn render_nginx_config(template: &str, runtime: &Path) -> io::Result<String> {
    let path = runtime
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 runtime path"))?;
    if !runtime.is_absolute()
        || path.bytes().any(|byte| {
            !(byte.is_ascii_alphanumeric() || matches!(byte, b'/' | b'.' | b'_' | b'-'))
        })
        || !template.contains("__CANNOTLAH_RUNTIME__")
    {
        return Err(invalid("invalid nginx template or runtime path"));
    }
    let result = template.replace("__CANNOTLAH_RUNTIME__", path);
    if result.contains("__CANNOTLAH_") {
        return Err(invalid("nginx config contains unresolved placeholder"));
    }
    Ok(result)
}

fn prepared_runtime(install: &Path, runtime: &Path) -> io::Result<()> {
    safe_directory(runtime)?;
    safe_directory(&runtime.join("lua"))?;
    safe_directory(&runtime.join("config"))?;
    for name in [
        "nginx.conf",
        "worker-filter.so",
        "lua/worker-init.lua",
        "lua/oui-rpc.lua",
    ] {
        safe_file(&runtime.join(name))?;
    }
    let installed = fs::read(install.join("worker-filter.so"))?;
    let runtime_filter = fs::read(runtime.join("worker-filter.so"))?;
    if Sha256::digest(installed) != Sha256::digest(runtime_filter) {
        return Err(invalid(
            "runtime worker filter differs from verified installation",
        ));
    }
    let config = fs::read_to_string(runtime.join("nginx.conf"))?;
    let nginx_template = fs::read_to_string(install.join("nginx-boot.conf.in"))?;
    if nginx_template != NGINX_BOOT_TEMPLATE
        || config != render_nginx_config(&nginx_template, runtime)?
    {
        return Err(invalid("nginx config differs from verified boot template"));
    }
    let template = fs::read_to_string(install.join("worker-init.lua.in"))?;
    if template != WORKER_INIT_TEMPLATE {
        return Err(invalid(
            "installed worker hook template differs from supervisor",
        ));
    }
    let worker_init = fs::read_to_string(runtime.join("lua/worker-init.lua"))?;
    if worker_init != render_worker_init(&template, runtime)? {
        return Err(invalid(
            "rendered worker hook differs from verified template",
        ));
    }
    Ok(())
}

const HELPERS: [(&str, &str); 3] = [
    ("broker", "broker"),
    ("stage", "firmware-stage"),
    ("gate", "fcgi-gate"),
];

fn vacant(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Ok(_) => Err(invalid(format!(
            "stale socket before startup: {}",
            path.display()
        ))),
        Err(error) => Err(error),
    }
}

// Trial children belong to the calling shell. Only that shell may reap them.
fn trial_alive(stat: &str, parent: u32) -> bool {
    let Some((_, fields)) = stat.rsplit_once(") ") else {
        return false;
    };
    let mut fields = fields.split_whitespace();
    !matches!(fields.next(), None | Some("Z" | "X" | "x"))
        && fields.next().and_then(|p| p.parse().ok()) == Some(parent)
}

fn trial_helper(runtime: &Path, role: &str, pid: Option<&str>) -> io::Result<()> {
    if !valid_runtime_path(runtime) || !HELPERS.iter().any(|(name, _)| *name == role) {
        return Err(invalid("invalid trial helper"));
    }
    safe_directory(runtime)?;
    let path = runtime.join(format!("{role}.sock"));
    let Some(pid) = pid else { return vacant(&path) };
    let pid = pid
        .parse::<u32>()
        .map_err(|_| invalid("invalid helper PID"))?;
    let parent = unsafe { getppid() };
    wait_socket(
        &path,
        || {
            Ok(trial_alive(
                &fs::read_to_string(format!("/proc/{pid}/stat"))?,
                parent,
            ))
        },
        SOCKET_WAIT,
        0,
    )
}

fn wait_socket(
    path: &Path,
    mut alive: impl FnMut() -> io::Result<bool>,
    timeout: Duration,
    owner: u32,
) -> io::Result<()> {
    let deadline = Instant::now() + timeout;
    loop {
        if STOP.load(Ordering::SeqCst) {
            return Err(invalid("startup interrupted"));
        }
        if !alive()? {
            return Err(invalid("companion exited before ready"));
        }
        match fs::symlink_metadata(path) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            Err(e) => return Err(e),
            Ok(metadata) => {
                if metadata.file_type().is_socket() && metadata.uid() == owner {
                    return Ok(());
                }
                return Err(invalid(format!(
                    "unexpected socket path: {}",
                    path.display()
                )));
            }
        }
        if Instant::now() >= deadline {
            return Err(invalid(format!(
                "socket readiness timed out: {}",
                path.display()
            )));
        }
        thread::sleep(POLL);
    }
}

#[derive(Default)]
struct Children(Vec<Child>);
impl Drop for Children {
    fn drop(&mut self) {
        stop_children(&mut self.0)
    }
}
impl Children {
    fn add(&mut self, child: Child) -> &mut Child {
        self.0.push(child);
        self.0.last_mut().unwrap()
    }
    fn helper(
        &mut self,
        path: &Path,
        launch: impl FnOnce() -> io::Result<Child>,
    ) -> io::Result<()> {
        vacant(path)?;
        let child = self.add(launch()?);
        wait_socket(path, || Ok(child.try_wait()?.is_none()), SOCKET_WAIT, 0)
    }
}

fn spawn(
    network: &PanelRuntime,
    path: &Path,
    args: &[&str],
    envs: &[(&str, &str)],
) -> io::Result<Child> {
    let mut command = Command::new(path);
    command
        .args(args)
        .envs(envs.iter().copied())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    parent_bound_process(&mut command);
    network.spawn_local(command)
}

fn parent_bound_process(command: &mut Command) {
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
            Ok(())
        });
    }
}

fn stop_children(children: &mut [Child]) {
    for child in children.iter_mut() {
        let _ = child.kill();
    }
    for child in children.iter_mut() {
        let _ = child.wait();
    }
}

fn status_field<'a>(status: &'a str, key: &str) -> Option<&'a str> {
    status
        .lines()
        .find_map(|line| line.strip_prefix(key).map(str::trim))
}

fn status_numbers(status: &str, key: &str) -> Option<Vec<u32>> {
    status_field(status, key)?
        .split_whitespace()
        .map(str::parse::<u32>)
        .collect::<Result<Vec<_>, _>>()
        .ok()
}

fn confined_status(status: &str, master: u32) -> bool {
    status_numbers(status, "PPid:") == Some(vec![master])
        && status_numbers(status, "Uid:") == Some(vec![60001; 4])
        && status_numbers(status, "Gid:") == Some(vec![60001; 4])
        && status_field(status, "Groups:") == Some("")
        && status_field(status, "CapEff:") == Some("0000000000000000")
        && status_field(status, "NoNewPrivs:") == Some("1")
        && status_field(status, "Seccomp:") == Some("2")
}

fn readonly_mount(mountinfo: &str, path: &str) -> bool {
    mountinfo.lines().any(|line| {
        let mut fields = line.split_whitespace();
        let mount = fields.nth(4);
        let options = fields.next();
        mount == Some(path)
            && options.is_some_and(|value| value.split(',').any(|part| part == "ro"))
    })
}

fn confined_worker(pid: u32, master: u32, runtime: &Path) -> io::Result<bool> {
    let root = PathBuf::from(format!("/proc/{pid}"));
    let status = fs::read_to_string(root.join("status"))?;
    if !confined_status(&status, master) {
        return Ok(false);
    }
    let expected = format!("0::/{}\n", runtime.file_name().unwrap().to_string_lossy());
    if fs::read_to_string(root.join("cgroup"))? != expected
        || fs::read_to_string(format!("/proc/{master}/cgroup"))? != expected
    {
        return Ok(false);
    }
    let master_ns = PathBuf::from(format!("/proc/{master}/ns"));
    for namespace in ["mnt", "net"] {
        if fs::read_link(root.join("ns").join(namespace))?
            == fs::read_link(master_ns.join(namespace))?
        {
            return Ok(false);
        }
    }
    let mountinfo = fs::read_to_string(root.join("mountinfo"))?;
    let runtime_path = runtime
        .to_str()
        .ok_or_else(|| invalid("non-UTF-8 runtime path"))?;
    if !readonly_mount(&mountinfo, "/etc/config")
        || !readonly_mount(&mountinfo, "/sys/kernel/debug")
        || !readonly_mount(&mountinfo, runtime_path)
    {
        return Ok(false);
    }
    if !root.join("root/sys/kernel/debug/ppe0").is_dir()
        || root.join("root/sys/kernel/debug/tracing").exists()
        || root.join("root/tmp/gl_clients.sock").exists()
    {
        return Ok(false);
    }
    Ok(true)
}

fn confined_worker_count(master: u32, runtime: &Path) -> io::Result<usize> {
    let mut count = 0;
    for entry in fs::read_dir("/proc")? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<u32>().ok())
        else {
            continue;
        };
        let status = match fs::read_to_string(entry.path().join("status")) {
            Ok(status) => status,
            Err(_) => continue,
        };
        if status_numbers(&status, "PPid:") != Some(vec![master]) {
            continue;
        }
        match confined_worker(pid, master, runtime) {
            Ok(true) => count += 1,
            Err(error) if error.kind() == io::ErrorKind::NotFound => continue,
            Ok(false) | Err(_) => {
                return Err(invalid(format!("unconfined nginx worker: {pid}")));
            }
        }
    }
    Ok(count)
}

fn wait_confined_workers(nginx: &mut Child, runtime: &Path) -> io::Result<()> {
    let deadline = Instant::now() + WORKER_WAIT;
    let mut last_error = None;
    loop {
        if let Some(status) = nginx.try_wait()? {
            return Err(invalid(format!(
                "nginx exited before confinement check: {status}"
            )));
        }
        match confined_worker_count(nginx.id(), runtime) {
            Ok(2) => return Ok(()),
            Ok(0 | 1) => {}
            Ok(count) => return Err(invalid(format!("unexpected nginx worker count: {count}"))),
            Err(error) => last_error = Some(error),
        }
        if Instant::now() >= deadline {
            return Err(
                last_error.unwrap_or_else(|| invalid("confined workers did not become ready"))
            );
        }
        thread::sleep(POLL);
    }
}

fn supervise(mut children: Children, runtime: Option<(&Path, u32)>) -> io::Result<()> {
    let mut last_healthy = Instant::now();
    loop {
        if STOP.load(Ordering::SeqCst) {
            return Ok(());
        }
        let mut stopped = None;
        for child in &mut children.0 {
            match child.try_wait() {
                Ok(Some(status)) => {
                    stopped = Some(format!("{status}"));
                    break;
                }
                Ok(None) => {}
                Err(error) => {
                    stopped = Some(format!("wait failed: {error}"));
                    break;
                }
            }
        }
        if stopped.is_none()
            && let Some((runtime, master)) = runtime
        {
            match confined_worker_count(master, runtime) {
                Ok(2) => last_healthy = Instant::now(),
                Ok(0 | 1) if last_healthy.elapsed() < WORKER_WAIT => {}
                Ok(count) => stopped = Some(format!("confined worker count changed: {count}")),
                Err(error) => stopped = Some(format!("worker confinement lost: {error}")),
            }
        }
        if let Some(reason) = stopped {
            return Err(invalid(format!("required service stopped: {reason}")));
        }
        thread::sleep(POLL);
    }
}

fn run(install: &Path, pin: &str, runtime: &Path) -> io::Result<()> {
    if install.to_str().is_none() || !valid_runtime_path(runtime) || pin.len() != 64 {
        return Err(invalid("invalid boot path or pin"));
    }
    let verify = install.join("boot-verify");
    safe_file(&verify)?;
    let status = Command::new(&verify).arg(install).arg(pin).status()?;
    if !status.success() {
        return Err(invalid("installed artifact verification failed"));
    }
    prepared_runtime(install, runtime)?;
    let config = runtime.join("nginx.conf");
    let status = Command::new("/usr/sbin/nginx")
        .arg("-t")
        .arg("-c")
        .arg(&config)
        .status()?;
    if !status.success() {
        return Err(invalid("nginx config check failed"));
    }
    for (role, _) in HELPERS {
        vacant(&runtime.join(format!("{role}.sock")))?;
    }
    let mut children = Children::default();
    let network = PanelRuntime::prepare(runtime)?;
    for (role, program) in HELPERS {
        let path = runtime.join(format!("{role}.sock"));
        let socket = path.to_str().ok_or_else(|| invalid("helper socket path"))?;
        children.helper(&path, || {
            if role == "broker" {
                spawn(
                    &network,
                    &install.join(program),
                    &[socket, "60001"],
                    &[
                        ("CANNOTLAH_LIVE_LANG", "0"),
                        ("CANNOTLAH_LIVE_DNS", "0"),
                        ("CANNOTLAH_LIVE_ROUTE", "0"),
                    ],
                )
            } else {
                spawn(&network, &install.join(program), &[socket], &[])
            }
        })?;
    }
    let mut nginx_command = Command::new("/usr/sbin/nginx");
    nginx_command
        .args([
            "-c",
            config
                .to_str()
                .ok_or_else(|| invalid("nginx config path"))?,
            "-g",
            "daemon off;",
        ])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::inherit());
    parent_bound_process(&mut nginx_command);
    let nginx = children.add(network.spawn_server(nginx_command)?);
    wait_confined_workers(nginx, runtime)?;
    let master = nginx.id();
    supervise(children, Some((runtime, master)))
}

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    match args.as_slice() {
        [_, flag, path, role] if flag == "--check-helper" => {
            return trial_helper(Path::new(path), role, None);
        }
        [_, flag, path, role, pid] if flag == "--wait-helper" => {
            return trial_helper(Path::new(path), role, Some(pid));
        }
        _ => (),
    }
    if args.len() == 3
        && matches!(
            args[1].as_str(),
            "--helpers" | "--trial-network" | "--switch-network"
        )
    {
        let runtime = Path::new(&args[2]);
        if !valid_runtime_path(runtime) {
            return Err(invalid("invalid trial path"));
        }
        safe_directory(runtime)?;
        return match args[1].as_str() {
            "--helpers" => PanelRuntime::prepare(runtime).map(drop),
            "--switch-network" => panel_network::install_switch(runtime),
            _ => panel_network::install_trial(runtime),
        };
    }
    if args.len() != 4 {
        return Err(invalid(
            "usage: cannotlah-web-boot-supervisor INSTALL_DIR PINNED_MANIFEST_SHA256 RUNTIME_DIR",
        ));
    }
    for signal_number in [1, 2, 15] {
        unsafe { signal(signal_number, stop) };
    }
    run(Path::new(&args[1]), &args[2], &PathBuf::from(&args[3]))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::net::UnixListener;

    #[test]
    fn companion_must_stay_alive_until_socket_is_ready() {
        let mut exited = Command::new("/bin/sh")
            .args(["-c", "exit 1"])
            .spawn()
            .unwrap();
        let missing = env::temp_dir().join(format!("cannotlah-missing-{}", std::process::id()));
        assert!(
            wait_socket(
                &missing,
                || Ok(exited.try_wait()?.is_none()),
                Duration::from_secs(1),
                0
            )
            .is_err()
        );
        let _ = exited.wait();
    }

    #[test]
    fn unix_socket_readiness_when_host_allows_binding() {
        let directory =
            env::temp_dir().join(format!("cannotlah-supervisor-{}", std::process::id()));
        fs::create_dir(&directory).unwrap();
        let socket = directory.join("ready.sock");
        let listener = match UnixListener::bind(&socket) {
            Ok(listener) => listener,
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => {
                // Some host sandboxes forbid Unix socket creation entirely.
                eprintln!("skipped Unix socket success check: host denied bind");
                fs::remove_dir_all(directory).unwrap();
                return;
            }
            Err(error) => panic!("socket bind failed: {error}"),
        };
        let mut alive = Command::new("/bin/sleep").arg("2").spawn().unwrap();
        let host_uid = fs::metadata(&socket).unwrap().uid();
        assert!(
            wait_socket(
                &socket,
                || Ok(alive.try_wait()?.is_none()),
                Duration::from_millis(100),
                host_uid
            )
            .is_ok()
        );
        assert!(vacant(&socket).is_err());
        assert!(wait_socket(&socket, || Ok(true), Duration::ZERO, host_uid + 1).is_err());
        alive.kill().unwrap();
        alive.wait().unwrap();
        drop(listener);
        fs::remove_file(&socket).unwrap();
        vacant(&socket).unwrap();
        let _replacement = UnixListener::bind(&socket).unwrap();
        wait_socket(&socket, || Ok(true), Duration::ZERO, host_uid).unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn trial_checks_parent_and_rejects_zombies() {
        assert!(trial_alive("12 (a ) b) S 42 1", 42));
        assert!(!trial_alive("12 (a) Z 42 1", 42));
        assert!(!trial_alive("12 (a) R 12 1", 42));
    }

    #[test]
    fn partial_startup_reaps_registered_children() {
        let mut children = Children::default();
        let pid = children
            .add(Command::new("/bin/sleep").arg("10").spawn().unwrap())
            .id();
        assert!(
            children
                .helper(Path::new("/"), || panic!("stale socket accepted"))
                .is_err()
        );
        drop(children);
        assert_reaped(pid);
    }

    fn assert_reaped(pid: u32) {
        unsafe extern "C" {
            fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
        }
        assert_eq!(unsafe { waitpid(pid as i32, std::ptr::null_mut(), 1) }, -1);
    }

    #[test]
    fn a_required_child_exit_reaps_other_children() {
        let failed = Command::new("/bin/sh")
            .args(["-c", "exit 1"])
            .spawn()
            .unwrap();
        let alive = Command::new("/bin/sleep").arg("5").spawn().unwrap();
        let pid = alive.id();
        assert!(supervise(Children(vec![failed, alive]), None).is_err());
        assert_reaped(pid);
    }

    #[test]
    fn process_and_mount_checks_require_the_confined_worker_shape() {
        let status = "PPid:\t42\nUid:\t60001\t60001\t60001\t60001\nGid:\t60001 60001 60001 60001\nGroups:\t\nCapEff:\t0000000000000000\nNoNewPrivs:\t1\nSeccomp:\t2\n";
        assert!(confined_status(status, 42));
        assert!(!confined_status(status, 43));
        assert!(!confined_status(
            &status.replace("Seccomp:\t2", "Seccomp:\t0"),
            42
        ));
        assert!(!confined_status(
            &status.replace("Uid:\t60001", "Uid:\t0"),
            42
        ));
        let mounts = "1 0 0:1 / /etc/config ro,relatime - tmpfs tmpfs rw\n2 0 0:2 / /tmp/cannotlah-webpath.ABC123 ro - tmpfs tmpfs rw\n";
        assert!(readonly_mount(mounts, "/etc/config"));
        assert!(readonly_mount(mounts, "/tmp/cannotlah-webpath.ABC123"));
        assert!(!readonly_mount(mounts, "/sys/kernel/debug"));
        assert!(!readonly_mount(
            &mounts.replace("ro,relatime", "rw,relatime"),
            "/etc/config"
        ));
    }

    #[test]
    fn worker_hook_is_an_exact_render_of_the_pinned_template() {
        let runtime = Path::new("/tmp/cannotlah-webpath.ABC123");
        let rendered = render_worker_init(WORKER_INIT_TEMPLATE, runtime).unwrap();
        assert!(rendered.starts_with(
            "local install, err = package.loadlib(\"/tmp/cannotlah-webpath.ABC123/worker-filter.so\""
        ));
        assert!(rendered.contains("install(\"/tmp/cannotlah-webpath.ABC123/config\")"));
        assert!(!rendered.contains("__CANNOTLAH_"));
        assert_eq!(
            format!("{:x}", Sha256::digest(rendered.as_bytes())),
            "5cc7f5c21424b6ea653ab9b57973f821d64d65b6271f65ab7597d1e08e8cf481"
        );
        assert!(render_worker_init("-- __CANNOTLAH_WORK__", runtime).is_err());
        assert!(render_worker_init(WORKER_INIT_TEMPLATE, Path::new("/tmp/unsafe;path")).is_err());
    }

    #[test]
    fn boot_nginx_template_has_only_confined_panel_routes() {
        let rendered = render_nginx_config(
            NGINX_BOOT_TEMPLATE,
            Path::new("/tmp/cannotlah-webpath.ABC123"),
        )
        .unwrap();
        assert_eq!(rendered.matches("worker_processes 2;").count(), 1);
        assert_eq!(rendered.matches("init_worker_by_lua_file ").count(), 1);
        assert_eq!(rendered.matches("location = /cgi-bin/glc {").count(), 1);
        assert_eq!(
            rendered
                .matches("location ^~ /cgi-bin/ { return 403; }")
                .count(),
            1
        );
        assert!(!rendered.contains("/cannotlah_probe"));
        assert!(!rendered.contains("18086"));
        assert!(!rendered.contains("18087"));
        assert!(render_nginx_config(NGINX_BOOT_TEMPLATE, Path::new("/tmp/bad;path")).is_err());
    }

    #[test]
    fn runtime_path_matches_broker_and_stage_contract() {
        assert!(valid_runtime_path(Path::new(
            "/tmp/cannotlah-webpath.ABC123"
        )));
        assert!(!valid_runtime_path(Path::new("/tmp/cannotlah-webboot")));
        assert!(!valid_runtime_path(Path::new(
            "/tmp/cannotlah-webpath.ABC12"
        )));
        assert!(!valid_runtime_path(Path::new(
            "/tmp/cannotlah-webpath.ABC12/../other"
        )));
    }
}
