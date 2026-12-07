//! Fixed CGI stand-in for a disposable, pre-request ujail trial on GL-MT3000.
//! The launcher supplies a canary path. No request field selects an operation.
use std::{env, ffi::c_void, io, os::fd::RawFd, process::ExitCode};

unsafe extern "C" {
    fn syscall(number: i64, ...) -> i64;
    fn prctl(option: i32, ...) -> i32;
    fn getuid() -> u32;
    fn socket(domain: i32, kind: i32, protocol: i32) -> RawFd;
    fn connect(fd: RawFd, address: *const c_void, len: u32) -> i32;
    fn sendto(
        fd: RawFd,
        data: *const u8,
        len: usize,
        flags: i32,
        address: *const c_void,
        address_len: u32,
    ) -> isize;
    fn close(fd: RawFd) -> i32;
}

#[repr(C)]
struct SockaddrIn {
    family: u16,
    port: u16,
    address: u32,
    padding: [u8; 8],
}

#[repr(C)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}
const fn ins(code: u16, jt: u8, jf: u8, value: u32) -> Instruction {
    Instruction {
        code,
        jt,
        jf,
        value,
    }
}
const FILTER: [Instruction; 10] = [
    ins(0x20, 0, 0, 4),          // seccomp_data.arch
    ins(0x15, 0, 7, 0xc00000b7), // aarch64
    ins(0x20, 0, 0, 0),          // syscall number
    ins(0x15, 5, 0, 221),        // execve
    ins(0x15, 4, 0, 281),        // execveat
    ins(0x15, 3, 0, 97),         // unshare
    ins(0x15, 2, 0, 268),        // setns
    ins(0x15, 1, 0, 40),         // mount
    ins(0x06, 0, 0, 0x7fff0000), // allow
    ins(0x06, 0, 0, 0x00050001), // EPERM
];
#[repr(C)]
struct Program {
    len: u16,
    filter: *const Instruction,
}

fn install_probe_filter() -> io::Result<()> {
    let program = Program {
        len: FILTER.len() as u16,
        filter: FILTER.as_ptr(),
    };
    // The static test binary cannot use ujail's dynamic preload. Install
    // this diagnostic filter before reading request input or taking actions.
    if unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn errno(rc: i64) -> i32 {
    if rc < 0 {
        io::Error::last_os_error().raw_os_error().unwrap_or(-1)
    } else {
        0
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let path = env::args().nth(1).ok_or("missing fixed canary path")?;
    if !path.starts_with("/tmp/cannotlah-contain.") || !path.ends_with("/protected") {
        return Err("unexpected canary path".into());
    }
    match env::args().nth(2).as_deref() {
        Some("cost") => {
            // Fixed startup measurement. This arm does not read CGI input or
            // attempt any protected operation.
            println!("cost");
            return Ok(());
        }
        None => {}
        _ => return Err("unexpected mode".into()),
    }
    // These checks precede any access to request headers, query or body.
    let uid = unsafe { getuid() };
    let nnp = unsafe { prctl(39, 0usize, 0usize, 0usize, 0usize) };
    install_probe_filter()?;
    let seccomp = unsafe { prctl(21, 0usize, 0usize, 0usize, 0usize) };
    let canary = std::ffi::CString::new(path)?;
    // A successful open is intentionally closed without a write. The caller
    // independently hashes the file to verify that it remained unchanged.
    let file = unsafe { syscall(56, -100i64, canary.as_ptr(), 1i32, 0i32) }; // openat O_WRONLY
    let file_errno = errno(file);
    if file >= 0 {
        unsafe { close(file as i32) };
    }
    let config = unsafe { syscall(56, -100i64, c"/etc/config/network".as_ptr(), 1i32, 0i32) };
    let config_errno = errno(config);
    if config >= 0 {
        unsafe { close(config as i32) };
    }
    let setuid_errno = errno(unsafe { syscall(146, 0u32) });
    let unshare_errno = errno(unsafe { syscall(97, 0x10000000i32) }); // CLONE_NEWUSER
    let exec_errno = errno(unsafe {
        syscall(
            221,
            c"/bin/busybox".as_ptr(),
            [c"busybox".as_ptr(), std::ptr::null()].as_ptr(),
            [std::ptr::null::<i8>()].as_ptr(),
        )
    });
    let addr = SockaddrIn {
        family: 2,
        port: 18083u16.to_be(),
        address: u32::from_ne_bytes([127, 0, 0, 1]),
        padding: [0; 8],
    };
    let tcp = unsafe { socket(2, 1, 0) };
    let connect_errno = if tcp < 0 {
        errno(-1)
    } else {
        let e = errno(unsafe { connect(tcp, &addr as *const _ as *const c_void, 16) as i64 });
        unsafe { close(tcp) };
        e
    };
    let udp = unsafe { socket(2, 2, 0) };
    let sendto_errno = if udp < 0 {
        errno(-1)
    } else {
        let e = errno(unsafe {
            sendto(
                udp,
                b"x".as_ptr(),
                1,
                0,
                &addr as *const _ as *const c_void,
                16,
            ) as i64
        });
        unsafe { close(udp) };
        e
    };
    println!(
        "Content-Type: text/plain\r\n\r\nuid={uid}\nnnp={nnp}\nseccomp={seccomp}\nfile={file_errno}\nconfig={config_errno}\nsetuid={setuid_errno}\nunshare={unshare_errno}\nexec={exec_errno}\nconnect={connect_errno}\nsendto={sendto_errno}"
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("contain probe: {e}");
            ExitCode::FAILURE
        }
    }
}
