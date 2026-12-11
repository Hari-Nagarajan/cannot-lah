//! Disposable rpcd login verifier: read the root hash once, then drop privileges.
use std::ffi::{CStr, CString, c_char, c_int, c_void};
use std::io::{self, Read, Write};
use std::os::unix::fs::PermissionsExt;
use std::os::unix::net::{UnixListener, UnixStream};
use std::time::{Duration, Instant};

unsafe extern "C" {
    fn crypt(key: *const c_char, salt: *const c_char) -> *mut c_char;
    fn getsockopt(fd: c_int, level: c_int, name: c_int, value: *mut c_void, len: *mut u32)
    -> c_int;
    fn setgroups(count: usize, groups: *const c_void) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn prctl(option: c_int, ...) -> c_int;
    fn chown(path: *const c_char, owner: u32, group: u32) -> c_int;
}

#[repr(C)]
struct Ucred {
    pid: i32,
    uid: u32,
    gid: u32,
}

fn root_hash() -> io::Result<Vec<u8>> {
    let shadow = std::fs::read_to_string("/etc/shadow")?;
    let line = shadow
        .lines()
        .find(|line| line.starts_with("root:"))
        .ok_or_else(|| io::Error::other("root shadow entry missing"))?;
    let hash = line
        .split(':')
        .nth(1)
        .ok_or_else(|| io::Error::other("root hash missing"))?;
    if hash.is_empty() || hash.len() > 512 || hash.as_bytes().contains(&0) {
        return Err(io::Error::other("invalid root hash"));
    }
    let mut value = hash.as_bytes().to_vec();
    value.push(0);
    Ok(value)
}

fn peer_is_confined_rpcd(stream: &UnixStream) -> io::Result<bool> {
    use std::os::fd::AsRawFd;
    let mut cred = Ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut len = std::mem::size_of::<Ucred>() as u32;
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,  // SOL_SOCKET
            17, // SO_PEERCRED
            &mut cred as *mut _ as *mut c_void,
            &mut len,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if len as usize != std::mem::size_of::<Ucred>()
        || cred.pid <= 0
        || cred.uid != 65534
        || cred.gid != 65534
    {
        return Ok(false);
    }
    let status = std::fs::read_to_string(format!("/proc/{}/status", cred.pid))?;
    let exe = std::fs::read_link(format!("/proc/{}/exe", cred.pid))?;
    Ok(exe == std::path::Path::new("/sbin/rpcd")
        && status.lines().any(|line| line == "NoNewPrivs:\t1")
        && status.lines().any(|line| line == "Seccomp:\t2")
        && status
            .lines()
            .any(|line| line == "CapEff:\t0000000000000000"))
}

fn verify(hash: &[u8], password: &mut Vec<u8>) -> bool {
    if password.is_empty() || password.len() > 129 || password.contains(&0) {
        return false;
    }
    password.push(0);
    let result = unsafe { crypt(password.as_ptr().cast(), hash.as_ptr().cast()) };
    if result.is_null() {
        return false;
    }
    let actual = unsafe { CStr::from_ptr(result) }.to_bytes();
    let expected = &hash[..hash.len() - 1];
    let mut diff = actual.len() ^ expected.len();
    for (a, b) in actual.iter().zip(expected) {
        diff |= usize::from(a ^ b);
    }
    diff == 0
}

fn handle(mut stream: UnixStream, hash: &[u8], allowed: bool) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    if !peer_is_confined_rpcd(&stream)? {
        stream.write_all(&[0])?;
        return Ok(());
    }
    let mut len = [0u8; 2];
    stream.read_exact(&mut len)?;
    let len = usize::from(u16::from_be_bytes(len));
    if len == 0 || len > 128 {
        stream.write_all(&[0])?;
        return Ok(());
    }
    let mut password = vec![0u8; len];
    stream.read_exact(&mut password)?;
    let accepted = allowed && verify(hash, &mut password);
    password.fill(0);
    stream.write_all(&[u8::from(accepted)])?;
    Ok(())
}

fn main() -> io::Result<()> {
    let path = std::env::args()
        .nth(1)
        .ok_or_else(|| io::Error::other("socket required"))?;
    if !path.starts_with("/tmp/cannotlah-rpcd.") || !path.ends_with("/auth.sock") {
        return Err(io::Error::other("unexpected socket path"));
    }
    let hash = root_hash()?;
    let listener = UnixListener::bind(&path)?;
    std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o660))?;
    let c_path = CString::new(path).map_err(|_| io::Error::other("invalid socket path"))?;
    if unsafe { chown(c_path.as_ptr(), u32::MAX, 65534) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if unsafe { setgroups(0, std::ptr::null()) } != 0
        || unsafe { setgid(65534) } != 0
        || unsafe { setuid(65534) } != 0
        || unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        || unsafe { prctl(4, 0usize, 0usize, 0usize, 0usize) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    let mut window_start = Instant::now();
    let mut attempts = 0usize;
    for stream in listener.incoming() {
        let stream = stream?;
        if window_start.elapsed() >= Duration::from_secs(60) {
            window_start = Instant::now();
            attempts = 0;
        }
        attempts += 1;
        let _ = handle(stream, &hash, attempts <= 30);
    }
    Ok(())
}
