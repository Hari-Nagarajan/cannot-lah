//! Launch a disposable rpcd jail with a config copy visible only in its mount namespace.
use std::ffi::{CString, c_char, c_int, c_ulong, c_void};
use std::os::unix::process::CommandExt;
use std::process::Command;

unsafe extern "C" {
    fn unshare(flags: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystemtype: *const c_char,
        mountflags: c_ulong,
        data: *const c_void,
    ) -> c_int;
}

const CLONE_NEWNS: c_int = 0x0002_0000;
const MS_BIND: c_ulong = 4096;
const MS_PRIVATE: c_ulong = 1 << 18;
const MS_REC: c_ulong = 16_384;

fn main() {
    let mut args = std::env::args_os();
    let _program = args.next();
    let source = args.next().expect("config copy path required");
    let program = args.next().expect("program required");
    let source = CString::new(std::os::unix::ffi::OsStringExt::into_vec(source))
        .expect("config copy contains NUL");
    let target = CString::new("/etc/config/rpcd").unwrap();
    let root = CString::new("/").unwrap();
    // These operations occur before the exec and before rpcd handles any request.
    if unsafe { unshare(CLONE_NEWNS) } != 0 {
        panic!(
            "unshare mount namespace: {}",
            std::io::Error::last_os_error()
        );
    }
    if unsafe {
        mount(
            root.as_ptr(),
            root.as_ptr(),
            std::ptr::null(),
            MS_REC | MS_PRIVATE,
            std::ptr::null(),
        )
    } != 0
    {
        panic!("make mounts private: {}", std::io::Error::last_os_error());
    }
    if unsafe {
        mount(
            source.as_ptr(),
            target.as_ptr(),
            std::ptr::null(),
            MS_BIND,
            std::ptr::null(),
        )
    } != 0
    {
        panic!("bind private config: {}", std::io::Error::last_os_error());
    }
    let err = Command::new(program).args(args).exec();
    panic!("exec jail: {err}");
}
