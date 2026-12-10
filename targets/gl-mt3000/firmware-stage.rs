//! Disposable, fixed-destination firmware upload stage for the Beryl AX.
//! The root acceptor checks peer credentials and opens one private scratch
//! file before input. A child is confined before it reads metadata or image
//! bytes. Only that inherited scratch descriptor can receive the image.
use panel_network::bus::{self, Role};
use serde_json::{Value, json};
use std::{
    env, fs,
    fs::{File, OpenOptions},
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Path, PathBuf},
    time::Duration,
};

#[cfg(target_os = "linux")]
use panel_network::isolation as request_isolation;
#[cfg(not(target_os = "linux"))]
mod request_isolation {
    pub fn confine() -> std::io::Result<()> {
        Err(std::io::Error::other("request isolation requires Linux"))
    }
}

unsafe extern "C" {
    fn fork() -> i32;
    fn _exit(status: i32) -> !;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, option: i32, value: *mut u32, size: *mut u32) -> i32;
    fn alarm(seconds: u32) -> u32;
    #[cfg(target_os = "linux")]
    fn syscall(number: isize, ...) -> isize;
    #[cfg(target_os = "linux")]
    fn setrlimit(resource: i32, limit: *const Limit) -> i32;
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Limit {
    soft: u64,
    hard: u64,
}

const MAGIC: &[u8; 7] = b"BPFWUP1";
const MAX_IMAGE: u32 = 128 * 1024 * 1024;

fn valid_sid(sid: &[u8]) -> bool {
    (16..=128).contains(&sid.len())
        && sid
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
}

fn read_header(stream: &mut UnixStream) -> io::Result<(Vec<u8>, u32)> {
    let mut magic = [0; 7];
    stream.read_exact(&mut magic)?;
    if &magic != MAGIC {
        return Err(io::Error::other("invalid upload protocol"));
    }
    let mut sid_len = [0];
    stream.read_exact(&mut sid_len)?;
    if !(16..=128).contains(&sid_len[0]) {
        return Err(io::Error::other("invalid session length"));
    }
    let mut sid = vec![0; sid_len[0] as usize];
    stream.read_exact(&mut sid)?;
    let mut size = [0; 4];
    stream.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size);
    if !valid_sid(&sid) || size == 0 || size > MAX_IMAGE {
        return Err(io::Error::other("invalid upload metadata"));
    }
    Ok((sid, size))
}

fn write_header(stream: &mut UnixStream, sid: &[u8], size: u32) -> io::Result<()> {
    stream.write_all(MAGIC)?;
    stream.write_all(&[sid.len() as u8])?;
    stream.write_all(sid)?;
    stream.write_all(&size.to_be_bytes())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut credentials = [0u32; 3];
    let mut size = 12u32;
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            credentials.as_mut_ptr(),
            &mut size,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if size != 12 {
        return Err(io::Error::other("invalid peer credentials"));
    }
    Ok(credentials[1])
}

fn work_dir(socket: &Path) -> Option<&Path> {
    if socket.file_name()?.to_str()? != "stage.sock" {
        return None;
    }
    let dir = socket.parent()?;
    if dir.parent()? != Path::new("/tmp") {
        return None;
    }
    let name = dir.file_name()?.to_str()?;
    let suffix = name.strip_prefix("cannotlah-webpath.")?;
    (suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric())).then_some(dir)
}

fn root_owned_dir(path: &Path) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(io::Error::other("upload work directory is not root-owned"));
    }
    Ok(())
}

fn session_verdict(sid: &[u8]) -> io::Result<bool> {
    if !valid_sid(sid) {
        return Ok(false);
    }
    let sid = std::str::from_utf8(sid).map_err(io::Error::other)?;
    let request = serde_json::to_vec(&json!({
        "object":"gl-session","method":"session","params":{"sid":sid}
    }))?;
    let response = bus::proxy(bus::PROXY, &request, 8192)?;
    let value: Value = serde_json::from_slice(&response)?;
    Ok(value.pointer("/res/aclgroup").and_then(Value::as_str) == Some("root"))
}

#[cfg(target_os = "linux")]
fn probe_child() {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for key in [
        "Uid:",
        "Gid:",
        "Groups:",
        "CapEff:",
        "NoNewPrivs:",
        "Seccomp:",
    ] {
        if let Some(line) = status.lines().find(|line| line.starts_with(key)) {
            eprintln!("stage_parser_{line}");
        }
    }
    for (name, number, arg) in [
        ("setuid", 146isize, 0usize),
        ("execve", 221, c"/bin/true".as_ptr() as usize),
        ("socket4", 198, 2),
    ] {
        let result = unsafe { syscall(number, arg, 0usize, 0usize) };
        eprintln!(
            "stage_probe_{name}={result}:{}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
    }
    let result = unsafe {
        syscall(
            56,
            -100isize,
            c"/etc/config/network".as_ptr(),
            1usize,
            0usize,
        )
    };
    eprintln!(
        "stage_probe_config_write={result}:{}",
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    );
}

#[cfg(not(target_os = "linux"))]
fn probe_child() {}

fn child(mut worker: UnixStream, mut parent: UnixStream, mut pending: File) -> io::Result<()> {
    request_isolation::confine()?;
    #[cfg(target_os = "linux")]
    {
        let limit = Limit {
            soft: MAX_IMAGE as u64,
            hard: MAX_IMAGE as u64,
        };
        if unsafe { setrlimit(1, &limit) } != 0 {
            return Err(io::Error::last_os_error());
        }
    }
    unsafe {
        alarm(180);
    }
    probe_child();
    worker.set_read_timeout(Some(Duration::from_secs(30)))?;
    parent.set_read_timeout(Some(Duration::from_secs(30)))?;
    let (sid, size) = read_header(&mut worker)?;
    write_header(&mut parent, &sid, size)?;
    let mut approval = [0];
    parent.read_exact(&mut approval)?;
    if approval[0] != 1 {
        return Ok(());
    }
    let mut remaining = size as usize;
    let mut chunk = [0u8; 40_960];
    while remaining > 0 {
        let count = remaining.min(chunk.len());
        worker.read_exact(&mut chunk[..count])?;
        pending.write_all(&chunk[..count])?;
        remaining -= count;
    }
    let mut commit = [0];
    worker.read_exact(&mut commit)?;
    if commit[0] != b'C' {
        return Err(io::Error::other("upload was not committed"));
    }
    pending.sync_all()?;
    parent.write_all(b"\x01")
}

fn pending_path(work: &Path) -> PathBuf {
    work.join("firmware.img.pending")
}

fn parent(mut worker: UnixStream, mut child: UnixStream, pid: i32, work: &Path) -> io::Result<()> {
    child.set_read_timeout(Some(Duration::from_secs(190)))?;
    worker.set_write_timeout(Some(Duration::from_secs(5)))?;
    let pending = pending_path(work);
    let result = (|| -> io::Result<()> {
        let (sid, size) = read_header(&mut child)?;
        if bus::call(Role::Stage, &sid)? != [1] {
            child.write_all(b"\x00")?;
            worker.write_all(b"\x00")?;
            return Ok(());
        }
        child.write_all(b"\x01")?;
        worker.write_all(b"\x01")?;
        let mut completed = [0];
        child.read_exact(&mut completed)?;
        if completed[0] != 1 {
            return Err(io::Error::other("upload child did not complete"));
        }
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid || status != 0 {
            return Err(io::Error::other("upload parser child failed"));
        }
        let metadata = fs::symlink_metadata(&pending)?;
        if !metadata.file_type().is_file()
            || metadata.uid() != 0
            || metadata.mode() & 0o077 != 0
            || metadata.len() != size as u64
        {
            return Err(io::Error::other("staged image metadata mismatch"));
        }
        fs::rename(&pending, work.join("firmware.img"))?;
        eprintln!("stage_complete_bytes={size}");
        worker.write_all(b"\x01")
    })();
    if result.is_err() {
        let _ = worker.write_all(b"\x00");
    }
    // waitpid above reaps the success path; ECHILD is harmless here.
    let mut status = 0;
    let _ = unsafe { waitpid(pid, &mut status, 0) };
    let _ = fs::remove_file(&pending);
    result
}

fn run() -> io::Result<()> {
    panel_network::check_local()?;
    let socket = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing socket"))?;
    if env::args_os().count() != 2 {
        return Err(io::Error::other("unexpected argument"));
    }
    let socket = Path::new(&socket);
    let work = work_dir(socket).ok_or_else(|| io::Error::other("invalid trial socket"))?;
    root_owned_dir(work)?;
    if socket.exists() {
        return Err(io::Error::other("stage socket already exists"));
    }
    bus::start(Role::Stage, |sid| Ok(vec![session_verdict(sid)? as u8]))?;
    bus::hide_bus(false)?;
    if bus::call(Role::Stage, b"{}")? != [0] {
        return Err(io::Error::other("unexpected stage authority"));
    }
    let listener = UnixListener::bind(socket)?;
    let cpath = std::ffi::CString::new(socket.as_os_str().as_bytes()).map_err(io::Error::other)?;
    if unsafe { chown(cpath.as_ptr(), 0, 60001) } != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(socket, fs::Permissions::from_mode(0o660))?;
    for incoming in listener.incoming() {
        let worker = incoming?;
        if peer_uid(&worker)? != 60001 {
            eprintln!("stage_peer=denied");
            continue;
        }
        let pending = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(0x20000)
            .open(pending_path(work))?;
        let (parent_side, child_side) = UnixStream::pair()?;
        let pid = unsafe { fork() };
        if pid < 0 {
            let _ = fs::remove_file(pending_path(work));
            return Err(io::Error::last_os_error());
        }
        if pid == 0 {
            bus::close_links();
            drop(listener);
            drop(parent_side);
            let result = child(worker, child_side, pending);
            if let Err(error) = result {
                eprintln!("stage_child_error={error}");
                unsafe { _exit(1) };
            }
            unsafe { _exit(0) };
        }
        drop(child_side);
        drop(pending);
        if let Err(error) = parent(worker, parent_side, pid, work) {
            eprintln!("stage_request_error={error}");
        }
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("firmware stage: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn metadata_is_bounded_and_path_is_fixed() {
        assert!(valid_sid(b"0123456789abcdef"));
        assert!(!valid_sid(b"../../etc/passwd"));
        assert!(work_dir(Path::new("/tmp/cannotlah-webpath.A1b2C3/stage.sock")).is_some());
        assert!(work_dir(Path::new("/tmp/cannotlah-webpath.A1b2C3/../stage.sock")).is_none());
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        write_header(&mut sender, b"0123456789abcdef", 4096).unwrap();
        assert_eq!(
            read_header(&mut receiver).unwrap(),
            (b"0123456789abcdef".to_vec(), 4096)
        );
        let (mut sender, mut receiver) = UnixStream::pair().unwrap();
        write_header(&mut sender, b"0123456789abcdef", MAX_IMAGE + 1).unwrap();
        assert!(read_header(&mut receiver).is_err());
    }
}
