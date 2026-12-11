//! Bounded trial: let factory logread connect to ubus, then confine it before
//! the first log reply can be received or formatted.
use std::{
    ffi::c_void,
    fs, io,
    sync::atomic::{AtomicI32, AtomicU8, AtomicU32, Ordering},
};

#[cfg(target_os = "linux")]
#[path = "request-isolation.rs"]
pub mod request_isolation;

unsafe extern "C" {
    fn syscall(number: isize, ...) -> isize;
    fn _exit(code: i32) -> !;
    fn prctl(option: i32, ...) -> i32;
    fn getsockopt(fd: i32, level: i32, option: i32, value: *mut i32, size: *mut u32) -> i32;
}

static INSTALLED: AtomicU8 = AtomicU8::new(0);
static BUS_FD: AtomicI32 = AtomicI32::new(-1);
static SEND_COUNT: AtomicU32 = AtomicU32::new(0);
const BUS_PATH: &[u8] = b"/var/run/ubus/ubus.sock\0";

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

fn fixed_bus(address: *const c_void, len: u32) -> bool {
    if address.is_null() || (len as usize) < BUS_PATH.len() + 2 || len > 110 {
        return false;
    }
    let bytes = unsafe { std::slice::from_raw_parts(address.cast::<u8>(), len as usize) };
    bytes[..2] == [1, 0]
        && bytes[2..2 + BUS_PATH.len()] == *BUS_PATH
        && bytes[2 + BUS_PATH.len()..].iter().all(|byte| *byte == 0)
}

fn verify_descriptors(bus_fd: i32) -> io::Result<()> {
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let Some(fd) = entry
            .file_name()
            .to_str()
            .and_then(|name| name.parse::<i32>().ok())
        else {
            continue;
        };
        if fd <= 2 || fd == bus_fd {
            continue;
        }
        let mut kind = 0;
        let mut size = 4u32;
        if unsafe { getsockopt(fd, 1, 3, &mut kind, &mut size) } == 0 {
            return Err(io::Error::other("unexpected inherited socket"));
        }
        let error = io::Error::last_os_error();
        if !matches!(error.raw_os_error(), Some(9 | 88)) {
            return Err(error);
        }
        let target = match fs::read_link(entry.path()) {
            Ok(path) => path,
            Err(error) if error.raw_os_error() == Some(2) => continue,
            Err(error) => return Err(error),
        };
        let target = target.to_string_lossy();
        if [
            "/etc/config/",
            "/overlay/upper/etc/",
            "/etc/rc.local",
            "/etc/dropbear/",
            "/dev/mtd",
            "/tmp/firmware.img",
        ]
        .iter()
        .any(|prefix| target.starts_with(prefix))
        {
            return Err(io::Error::other("protected inherited descriptor"));
        }
    }
    Ok(())
}

fn deny_new_sockets() -> io::Result<()> {
    let denied = [198u32, 199, 203, 206, 269]; // socket, socketpair, connect, sendto, sendmmsg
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

fn seal_bus_writes(fd: i32) -> io::Result<()> {
    // These calls can duplicate the already connected root-credential bus
    // socket or move data to it without using sendmsg().
    let global = [23u32, 24, 25, 71, 75, 76, 77, 438];
    let guarded = [64u32, 66, 68, 70, 206, 211, 269, 287];
    let mut rules = vec![ins(6, 0, 0, 0x7fff0000); 4 + global.len() * 2 + guarded.len() * 4 + 1];
    rules[0] = ins(0x20, 0, 0, 4);
    rules[1] = ins(0x15, 1, 0, 0xc00000b7);
    rules[2] = ins(6, 0, 0, 0x80000000);
    rules[3] = ins(0x20, 0, 0, 0);
    let mut offset = 4;
    for number in global {
        rules[offset] = ins(0x15, 0, 1, number);
        rules[offset + 1] = ins(6, 0, 0, 0x00050001);
        offset += 2;
    }
    for number in guarded {
        rules[offset] = ins(0x15, 0, 3, number);
        rules[offset + 1] = ins(0x20, 0, 0, 16); // seccomp_data.args[0]
        rules[offset + 2] = ins(0x15, 0, 1, fd as u32);
        rules[offset + 3] = ins(6, 0, 0, 0x00050001);
        offset += 4;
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

fn install(bus_fd: i32) {
    if let Err(error) = verify_descriptors(bus_fd) {
        eprintln!("logread_descriptor_error={error}");
        unsafe { _exit(111) };
    }
    if let Err(error) = request_isolation::confine() {
        eprintln!("logread_confinement_error={error}");
        unsafe { _exit(111) };
    }
    if let Err(error) = deny_new_sockets() {
        eprintln!("logread_socket_filter_error={error}");
        unsafe { _exit(111) };
    }
    eprintln!("logread_fd_inventory=single_bus_no_protected");
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for key in ["Uid:", "Gid:", "CapEff:", "NoNewPrivs:", "Seccomp:"] {
        if let Some(line) = status.lines().find(|line| line.starts_with(key)) {
            eprintln!("logread_filter_{line}");
        }
    }
    for (name, number, arg) in [
        ("setuid", 146isize, 0usize),
        ("execve", 221, c"/bin/true".as_ptr() as usize),
        ("socket4", 198, 2),
        ("connect", 203, usize::MAX),
        ("io_uring_setup", 425, 1),
        ("pidfd_getfd", 438, usize::MAX),
    ] {
        let result = unsafe { syscall(number, arg, 0usize, 0usize) };
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("logread_probe_{name}={result}:{errno}");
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
    let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    eprintln!("logread_probe_config_write={result}:{errno}");
}

#[unsafe(no_mangle)]
pub extern "C" fn connect(fd: i32, address: *const c_void, len: u32) -> i32 {
    if INSTALLED
        .compare_exchange(0, 1, Ordering::AcqRel, Ordering::Acquire)
        .is_ok()
    {
        if !fixed_bus(address, len) {
            let family = if address.is_null() || len < 2 {
                0
            } else {
                u16::from_ne_bytes(unsafe { *(address.cast::<[u8; 2]>()) })
            };
            eprintln!("logread_unexpected_connection_family={family} length={len}");
            unsafe { _exit(111) };
        }
        let result = unsafe { syscall(203, fd, address, len) as i32 };
        if result != 0 {
            eprintln!("logread_bus_connect_error={}", io::Error::last_os_error());
            unsafe { _exit(111) };
        }
        BUS_FD.store(fd, Ordering::Release);
        install(fd);
        INSTALLED.store(2, Ordering::Release);
        eprintln!("logread_preinput_boundary=installed");
        0
    } else if INSTALLED.load(Ordering::Acquire) == 2 {
        unsafe { syscall(203, fd, address, len) as i32 }
    } else {
        unsafe { _exit(111) }
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn sendmsg(fd: i32, message: *const c_void, flags: i32) -> isize {
    let bus = fd == BUS_FD.load(Ordering::Acquire);
    let number = if bus {
        let number = SEND_COUNT.fetch_add(1, Ordering::AcqRel) + 1;
        eprintln!("logread_bus_sendmsg={number}");
        number
    } else {
        0
    };
    let result = unsafe { syscall(211, fd, message, flags) };
    if bus && number == 2 && result >= 0 {
        if let Err(error) = verify_descriptors(fd) {
            eprintln!("logread_descriptor_error={error}");
            unsafe { _exit(111) };
        }
        if let Err(error) = seal_bus_writes(fd) {
            eprintln!("logread_bus_write_seal_error={error}");
            unsafe { _exit(111) };
        }
        let probe = unsafe { syscall(211, fd, message, flags) };
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        eprintln!("logread_bus_sendmsg_sealed={probe}:{errno}");
        for (name, syscall_number) in [("write", 64isize), ("writev", 66), ("dup", 23)] {
            let attempt = unsafe { syscall(syscall_number, fd, 0usize, 0usize) };
            let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            eprintln!("logread_bus_{name}_sealed={attempt}:{errno}");
        }
    }
    result
}
