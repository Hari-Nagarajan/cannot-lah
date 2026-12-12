//! Disposable uHTTPd accept hook: install the pre-input parser boundary
//! before the first accepted HTTP connection is returned to uHTTPd.
use std::{
    ffi::c_void,
    fs, io,
    sync::atomic::{AtomicU8, Ordering},
};

#[cfg(target_os = "linux")]
#[path = "request-isolation.rs"]
pub mod request_isolation;

unsafe extern "C" {
    fn syscall(number: isize, ...) -> isize;
    fn _exit(code: i32) -> !;
    fn getsockopt(fd: i32, level: i32, option: i32, value: *mut i32, size: *mut u32) -> i32;
    fn getsockname(fd: i32, address: *mut u8, size: *mut u32) -> i32;
    fn getpeername(fd: i32, address: *mut u8, size: *mut u32) -> i32;
    fn close(fd: i32) -> i32;
    fn prctl(option: i32, ...) -> i32;
}

// 0: not installed, 1: installing, 2: installed. Competing callers may
// not enter accept while the first caller is still setting up isolation.
static INSTALLED: AtomicU8 = AtomicU8::new(0);

#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}
#[repr(C)]
struct Program {
    len: u16,
    filter: *const Instruction,
}
const fn ins(code: u16, jt: u8, jf: u8, value: u32) -> Instruction {
    Instruction {
        code,
        jt,
        jf,
        value,
    }
}

fn private_bus_path() -> io::Result<Option<Vec<u8>>> {
    let Some(path) = std::env::var_os("CANNOTLAH_PRIVATE_UBUS") else {
        return Ok(None);
    };
    let Some(path) = path.to_str() else {
        return Err(io::Error::other("invalid private ubus path"));
    };
    if !path.starts_with("/tmp/cannotlah-rpcd.") || !path.ends_with("/ubus.sock") {
        return Err(io::Error::other("unexpected private ubus path"));
    }
    Ok(Some(path.as_bytes().to_vec()))
}

fn socket_peer_matches(fd: i32, path: &[u8]) -> bool {
    let mut address = [0u8; 128];
    let mut length = address.len() as u32;
    if unsafe { getpeername(fd, address.as_mut_ptr(), &mut length) } != 0
        || length < 3
        || length as usize > address.len()
        || address[..2] != [1, 0]
    {
        return false;
    }
    let name = &address[2..length as usize];
    name.strip_suffix(&[0]).unwrap_or(name) == path
}

fn close_nonlistener_sockets() -> io::Result<(usize, bool)> {
    let mut closed = 0;
    let private_bus = private_bus_path()?;
    let mut kept_bus = false;
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|s| s.parse::<i32>().ok())
        else {
            continue;
        };
        if fd <= 2 {
            continue;
        }
        let mut listening = 0;
        let mut size = 4u32;
        if unsafe { getsockopt(fd, 1, 30, &mut listening, &mut size) } == 0 {
            if size != 4 {
                return Err(io::Error::other("invalid socket option length"));
            }
            if listening == 1 {
                let mut address = [0u8; 128];
                let mut length = address.len() as u32;
                if unsafe { getsockname(fd, address.as_mut_ptr(), &mut length) } != 0 {
                    return Err(io::Error::last_os_error());
                }
                // Trial-only endpoint: AF_INET 127.0.0.1:18088.
                if length != 16 || address[..8] != [2, 0, 0x46, 0xa8, 127, 0, 0, 1] {
                    return Err(io::Error::other("unexpected inherited listener"));
                }
            } else {
                if private_bus
                    .as_deref()
                    .is_some_and(|path| socket_peer_matches(fd, path))
                {
                    if kept_bus {
                        return Err(io::Error::other("multiple private ubus sockets"));
                    }
                    kept_bus = true;
                } else {
                    if unsafe { close(fd) } != 0 {
                        return Err(io::Error::last_os_error());
                    }
                    closed += 1;
                }
            }
        } else {
            let error = io::Error::last_os_error();
            if error.raw_os_error() != Some(88) {
                return Err(error);
            }
        }
    }
    if private_bus.is_some() && !kept_bus {
        return Err(io::Error::other("private ubus socket not preopened"));
    }
    Ok((closed, kept_bus))
}

fn deny_new_outbound(private_bus: bool) -> io::Result<()> {
    let denied: &[u32] = if private_bus {
        &[198, 199, 203, 206]
    } else {
        &[198, 199, 203, 206, 211]
    };
    let mut rules = vec![ins(6, 0, 0, 0x7fff0000); 4 + denied.len() * 2 + 1];
    rules[0] = ins(0x20, 0, 0, 4);
    rules[1] = ins(0x15, 1, 0, 0xc00000b7);
    rules[2] = ins(6, 0, 0, 0x80000000);
    rules[3] = ins(0x20, 0, 0, 0);
    for (index, number) in denied.iter().enumerate() {
        rules[4 + index * 2] = ins(0x15, 0, 1, *number);
        rules[5 + index * 2] = ins(6, 0, 0, 0x00050001);
    }
    let program = Program {
        len: rules.len() as u16,
        filter: rules.as_ptr(),
    };
    if unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn before_accept() {
    if INSTALLED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        let (closed, private_bus) =
            close_nonlistener_sockets().unwrap_or_else(|_| unsafe { _exit(111) });
        if request_isolation::confine().is_err() {
            unsafe { _exit(111) };
        }
        if deny_new_outbound(private_bus).is_err() {
            unsafe { _exit(111) };
        }
        eprintln!("uhttpd_closed_nonlistener_sockets={closed}");
        eprintln!("uhttpd_private_bus_preserved={private_bus}");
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
                eprintln!("uhttpd_filter_{line}");
            }
        }
        for (name, number, arg) in [
            ("setuid", 146isize, 0usize),
            ("execve", 221, c"/bin/true".as_ptr() as usize),
            ("socket4", 198, 2),
            ("socket_unix", 198, 1),
            ("connect", 203, usize::MAX),
            ("sendmsg", 211, usize::MAX),
            ("io_uring_setup", 425, 1),
            ("io_uring_enter", 426, usize::MAX),
            ("io_uring_register", 427, usize::MAX),
            ("pidfd_getfd", 438, usize::MAX),
        ] {
            let result = unsafe { syscall(number, arg, 0usize, 0usize) };
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("uhttpd_probe_{name}={result}:{errno}");
        }
        for (name, path) in [
            ("config_write", c"/etc/config/network".as_ptr()),
            (
                "overlay_write",
                c"/overlay/upper/etc/config/network".as_ptr(),
            ),
            ("persistence_write", c"/etc/rc.local".as_ptr()),
            ("keys_write", c"/etc/dropbear/authorized_keys".as_ptr()),
        ] {
            let result = unsafe { syscall(56, -100isize, path, 1usize, 0usize) };
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("uhttpd_probe_{name}={result}:{errno}");
        }
        INSTALLED.store(2, Ordering::Release);
    } else {
        while INSTALLED.load(Ordering::Acquire) == 1 {
            std::hint::spin_loop();
        }
        if INSTALLED.load(Ordering::Acquire) != 2 {
            unsafe { _exit(111) };
        }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn accept(fd: i32, address: *mut c_void, length: *mut u32) -> i32 {
    before_accept();
    unsafe { syscall(202, fd, address, length) as i32 }
}

#[unsafe(no_mangle)]
pub extern "C" fn accept4(fd: i32, address: *mut c_void, length: *mut u32, flags: i32) -> i32 {
    before_accept();
    unsafe { syscall(242, fd, address, length, flags) as i32 }
}
