//! Disposable rpcd login interposer: ask a narrow verifier instead of reading shadow.
use std::cell::UnsafeCell;
use std::ffi::{CStr, CString, c_char, c_long, c_ulong};
use std::io::{Read, Write};
use std::os::unix::net::UnixStream;
use std::time::Duration;

unsafe extern "C" {
    fn prctl(option: i32, ...) -> i32;
    fn getuid() -> u32;
    fn syscall(number: i64, ...) -> i64;
    fn write(fd: i32, buffer: *const u8, size: usize) -> isize;
}

#[repr(C)]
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

fn ins(code: u16, jt: u8, jf: u8, value: u32) -> Instruction {
    Instruction {
        code,
        jt,
        jf,
        value,
    }
}

fn install_filter() {
    // Fixed aarch64 deny list. AF_INET/AF_INET6 sockets are also denied;
    // AF_UNIX remains available for the private ubus and verifier sockets.
    let deny = [
        221, 281, 146, 145, 147, 151, 144, 143, 149, 152, 116, 91, 97, 268, 40, 39, 41, 117, 270,
        271, 280, 105, 273, 106, 142, 104, 265, 129, 130, 131, 424, 435, 425, 426, 427,
        438, // pidfd_getfd: no descriptor import from another process
    ];
    let mut filter = Vec::with_capacity(4 + deny.len() * 2 + 13);
    filter.push(ins(0x20, 0, 0, 4)); // arch
    filter.push(ins(0x15, 1, 0, 0xc00000b7)); // aarch64
    filter.push(ins(0x06, 0, 0, 0x80000000)); // kill on wrong arch
    filter.push(ins(0x20, 0, 0, 0)); // syscall number
    for number in deny {
        filter.push(ins(0x15, 0, 1, number));
        filter.push(ins(0x06, 0, 0, 0x00050001)); // EPERM
    }
    filter.push(ins(0x15, 0, 4, 220)); // clone
    filter.push(ins(0x20, 0, 0, 16)); // low 32 bits of clone flags
    filter.push(ins(0x54, 0, 0, 0x7e020080)); // CLONE_NEW* namespaces
    filter.push(ins(0x15, 1, 0, 0)); // allow a clone without namespace flags
    filter.push(ins(0x06, 0, 0, 0x00050001));
    filter.push(ins(0x15, 0, 5, 198)); // socket
    filter.push(ins(0x20, 0, 0, 16)); // low 32 bits of first arg (domain)
    filter.push(ins(0x15, 0, 1, 2)); // AF_INET
    filter.push(ins(0x06, 0, 0, 0x00050001));
    filter.push(ins(0x15, 0, 1, 10)); // AF_INET6
    filter.push(ins(0x06, 0, 0, 0x00050001));
    filter.push(ins(0x06, 0, 0, 0x7fff0000)); // allow
    let program = Program {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        || unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0
    {
        // The jail must fail closed if the filter cannot be installed.
        std::process::abort();
    }
}

fn direct_syscall_selftest() {
    let Some(path) = std::env::var_os("CANNOTLAH_PROTECTED") else {
        std::process::abort();
    };
    let Some(path) = path.to_str() else {
        std::process::abort();
    };
    if !path.starts_with("/tmp/cannotlah-rpcd.") || !path.ends_with("/protected") {
        std::process::abort();
    }
    let Ok(path) = CString::new(path) else {
        std::process::abort();
    };
    let write_fd = unsafe { syscall(56, -100i64, path.as_ptr(), 1i32, 0i32) }; // openat O_WRONLY
    let write_denied = write_fd == -1;
    let setuid_denied = unsafe { syscall(146, 0u32) } == -1;
    let ip_socket_denied = unsafe { syscall(198, 2i32, 1i32, 0i32) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(1);
    let ip6_socket_denied = unsafe { syscall(198, 10i32, 1i32, 0i32) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(1);
    let argv = [c"busybox".as_ptr(), c"true".as_ptr(), std::ptr::null()];
    let envp = [std::ptr::null::<c_char>()];
    let exec_denied =
        unsafe { syscall(221, c"/bin/busybox".as_ptr(), argv.as_ptr(), envp.as_ptr()) } == -1
            && std::io::Error::last_os_error().raw_os_error() == Some(1);
    let pidfd_getfd_denied = unsafe { syscall(438, -1i32, 0i32, 0i32) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(1);
    let io_uring_denied = unsafe { syscall(425, 1i32, std::ptr::null::<u8>()) } == -1
        && std::io::Error::last_os_error().raw_os_error() == Some(1);
    if !(write_denied
        && setuid_denied
        && ip_socket_denied
        && ip6_socket_denied
        && exec_denied
        && pidfd_getfd_denied
        && io_uring_denied)
    {
        std::process::abort();
    }
    let message = b"auth_shim_direct_syscalls=passed pidfd_getfd=denied io_uring_setup=denied\n";
    unsafe {
        write(2, message.as_ptr(), message.len());
    }
}

extern "C" fn initialize() {
    if unsafe { getuid() } == 65534 {
        install_filter();
        if std::env::var_os("CANNOTLAH_PROTECTED").is_some() {
            direct_syscall_selftest();
        }
    }
}

#[used]
#[unsafe(link_section = ".init_array")]
static INIT: extern "C" fn() = initialize;

const ROOT: &[u8] = b"root\0";
const MAGIC: &[u8] = b"$cannotlah$\0";
const REJECTED: &[u8] = b"!\0";

#[repr(C)]
struct Spwd {
    sp_namp: *mut c_char,
    sp_pwdp: *mut c_char,
    sp_lstchg: c_long,
    sp_min: c_long,
    sp_max: c_long,
    sp_warn: c_long,
    sp_inact: c_long,
    sp_expire: c_long,
    sp_flag: c_ulong,
}

thread_local! {
    static ENTRY: UnsafeCell<Spwd> = UnsafeCell::new(Spwd {
        sp_namp: ROOT.as_ptr() as *mut c_char,
        sp_pwdp: MAGIC.as_ptr() as *mut c_char,
        sp_lstchg: 0,
        sp_min: 0,
        sp_max: 99999,
        sp_warn: 7,
        sp_inact: -1,
        sp_expire: -1,
        sp_flag: 0,
    });
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn getspnam(name: *const c_char) -> *mut std::ffi::c_void {
    if name.is_null() || unsafe { CStr::from_ptr(name) }.to_bytes() != b"root" {
        return std::ptr::null_mut();
    }
    ENTRY.with(|entry| entry.get().cast())
}

fn authorize(password: &[u8]) -> bool {
    if password.is_empty() || password.len() > 128 || password.contains(&0) {
        return false;
    }
    let Some(path) = std::env::var_os("CANNOTLAH_AUTH_SOCKET") else {
        return false;
    };
    let Some(path) = path.to_str() else {
        return false;
    };
    if !path.starts_with("/tmp/cannotlah-rpcd.") || !path.ends_with("/auth.sock") {
        return false;
    }
    let Ok(mut stream) = UnixStream::connect(path) else {
        return false;
    };
    if stream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .and_then(|_| stream.set_write_timeout(Some(Duration::from_secs(2))))
        .is_err()
    {
        return false;
    }
    let len = (password.len() as u16).to_be_bytes();
    if stream.write_all(&len).is_err() || stream.write_all(password).is_err() {
        return false;
    }
    let mut response = [0u8; 1];
    stream.read_exact(&mut response).is_ok() && response[0] == 1
}

#[unsafe(no_mangle)]
pub unsafe extern "C" fn crypt(key: *const c_char, salt: *const c_char) -> *mut c_char {
    if key.is_null() || salt.is_null() {
        return REJECTED.as_ptr() as *mut c_char;
    }
    if unsafe { CStr::from_ptr(salt) }.to_bytes() != &MAGIC[..MAGIC.len() - 1] {
        return REJECTED.as_ptr() as *mut c_char;
    }
    let password = unsafe { CStr::from_ptr(key) }.to_bytes();
    if authorize(password) {
        MAGIC.as_ptr() as *mut c_char
    } else {
        REJECTED.as_ptr() as *mut c_char
    }
}
