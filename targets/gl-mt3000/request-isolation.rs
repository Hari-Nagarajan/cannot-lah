//! Pre-input boundary for disposable broker request parsers on aarch64 Linux.
use std::{
    ffi::{c_char, c_int, c_void},
    io,
};

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn setgroups(count: usize, groups: *const u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn unshare(flags: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystem: *const c_char,
        flags: usize,
        data: *const c_void,
    ) -> c_int;
}

#[path = "request_filter.rs"]
mod request_filter;
use request_filter::Instruction;
pub use request_filter::Profile;
#[repr(C)]
struct Program {
    len: u16,
    filter: *const Instruction,
}
pub fn confine() -> io::Result<()> {
    confined_parser(Profile::Parser)
}
pub fn gate() -> io::Result<()> {
    confined_parser(Profile::Gate)
}
fn confined_parser(profile: Profile) -> io::Result<()> {
    let (namespaces, paths) = match profile {
        Profile::Parser => (0x0002_0000 | 0x4000_0000, [c"/var/run", c"/tmp", c"/dev"]),
        Profile::Gate => (0x0002_0000, [c"/var/run", c"/tmp/run", c"/tmp/lock"]),
        _ => return Err(io::Error::other("invalid parser profile")),
    };
    let failed = || io::Error::last_os_error();
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(failed());
    }
    if unsafe { unshare(namespaces) } != 0 {
        return Err(failed());
    }
    if unsafe {
        mount(
            std::ptr::null(),
            c"/".as_ptr(),
            std::ptr::null(),
            0x44000,
            std::ptr::null(),
        )
    } != 0
    {
        return Err(failed());
    }
    for path in paths {
        if unsafe {
            mount(
                c"tmpfs".as_ptr(),
                path.as_ptr(),
                c"tmpfs".as_ptr(),
                15,
                c"size=4k,mode=0555".as_ptr().cast(),
            )
        } != 0
        {
            return Err(failed());
        }
    }
    restrict(profile)
}

pub fn restrict(profile: Profile) -> io::Result<()> {
    let (uid, proxy) = profile.identity();
    let failed = || io::Error::last_os_error();
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(failed());
    }
    if unsafe { setgroups(0, std::ptr::null()) } != 0 {
        return Err(failed());
    }
    if unsafe { setgid(uid) } != 0 {
        return Err(failed());
    }
    if proxy && unsafe { prctl(8, 1usize, 0usize, 0usize, 0usize) } != 0 {
        return Err(failed());
    }
    if unsafe { setuid(uid) } != 0 {
        return Err(failed());
    }
    if proxy {
        // ARM64 capset, version 3. Only DAC_OVERRIDE for the sole
        // root-owned socket in the private filesystem. No inherited caps.
        unsafe extern "C" {
            fn syscall(n: isize, ...) -> isize;
        }
        let header = [0x20080522u32, 0];
        let caps = [2u32, 2, 0, 0, 0, 0];
        if unsafe { syscall(91, header.as_ptr(), caps.as_ptr()) } != 0 {
            return Err(failed());
        }
    }
    let rules = profile.filter();
    let program = Program {
        len: rules.len() as u16,
        filter: rules.as_ptr(),
    };
    if unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0 {
        return Err(failed());
    }
    Ok(())
}
