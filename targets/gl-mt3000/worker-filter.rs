//! Namespaces, identity and seccomp installed before the nginx worker request loop.
//! The disposable trial masks runtime sockets and grants no new IP sockets.
#![cfg_attr(not(test), no_std)]
use core::ffi::{c_char, c_int, c_void};

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
    fn setgroups(count: usize, groups: *const u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn getuid() -> u32;
    fn getgid() -> u32;
    fn unshare(flags: c_int) -> c_int;
    fn mount(
        source: *const c_char,
        target: *const c_char,
        filesystem: *const c_char,
        flags: usize,
        data: *const c_void,
    ) -> c_int;
    fn umount2(target: *const c_char, flags: c_int) -> c_int;
    fn mkdir(path: *const c_char, mode: u32) -> c_int;
    fn chmod(path: *const c_char, mode: u32) -> c_int;
    fn access(path: *const c_char, mode: c_int) -> c_int;
    fn lua_tolstring(state: *mut c_void, index: c_int, len: *mut usize) -> *const c_char;
    fn _exit(status: c_int) -> !;
}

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

const AUDIT_ARCH_AARCH64: u32 = 0xc00000b7;
const WORKER_ID: u32 = 60001;
const RET_ALLOW: u32 = 0x7fff0000;
const RET_EPERM: u32 = 0x00050001;
const RET_KILL_PROCESS: u32 = 0x80000000;
const MS_PRIVATE_RECURSIVE: usize = 0x44000;
const TMPFS_FLAGS: usize = 1 | 2 | 4 | 8; // RDONLY | NOSUID | NODEV | NOEXEC
const PRIVATE_TMP_FLAGS: usize = 2 | 4; // NOSUID | NODEV; worker execve is denied
const BIND: usize = 4096;
const REMOUNT: usize = 32;
// AArch64 syscall numbers. This library is built only for that target.
const DENY: &[u32] = &[
    221, // execve
    281, // execveat
    146, // setuid
    145, // setreuid
    147, // setresuid
    151, // setfsuid
    144, // setgid
    143, // setregid
    149, // setresgid
    152, // setfsgid
    159, // setgroups
    91,  // capset
    97,  // unshare
    268, // setns
    40,  // mount
    39,  // umount2
    41,  // pivot_root
    117, // ptrace
    280, // bpf
    105, // init_module
    273, // finit_module
    106, // delete_module
    142, // reboot
    104, // kexec_load
    265, // open_by_handle_at
    425, // io_uring_setup
    426, // io_uring_enter
    427, // io_uring_register
    438, // pidfd_getfd
];

const RULE_COUNT: usize = 4 + DENY.len() * 2 + 7;

fn program() -> [Instruction; RULE_COUNT] {
    let mut rules = [ins(0x06, 0, 0, RET_ALLOW); RULE_COUNT];
    rules[0] = ins(0x20, 0, 0, 4); // seccomp_data.arch
    rules[1] = ins(0x15, 1, 0, AUDIT_ARCH_AARCH64);
    rules[2] = ins(0x06, 0, 0, RET_KILL_PROCESS);
    rules[3] = ins(0x20, 0, 0, 0); // seccomp_data.nr
    for (index, number) in DENY.iter().enumerate() {
        rules[4 + index * 2] = ins(0x15, 0, 1, *number);
        rules[5 + index * 2] = ins(0x06, 0, 0, RET_EPERM);
    }
    let start = 4 + DENY.len() * 2;
    rules[start] = ins(0x15, 0, 5, 198); // socket()
    rules[start + 1] = ins(0x20, 0, 0, 16); // seccomp_data.args[0], address family
    rules[start + 2] = ins(0x15, 0, 1, 2); // AF_INET
    rules[start + 3] = ins(0x06, 0, 0, RET_EPERM);
    rules[start + 4] = ins(0x15, 0, 1, 10); // AF_INET6
    rules[start + 5] = ins(0x06, 0, 0, RET_EPERM);
    rules[start + 6] = ins(0x06, 0, 0, RET_ALLOW);
    rules
}

fn valid_config_source(source: *const c_char, len: usize) -> bool {
    if source.is_null() {
        return false;
    }
    let bytes = unsafe { core::slice::from_raw_parts(source.cast::<u8>(), len) };
    let prefix = b"/tmp/cannotlah-webpath.";
    let suffix = b"/config";
    bytes.len() == prefix.len() + 6 + suffix.len()
        && bytes.starts_with(prefix)
        && bytes.ends_with(suffix)
        && bytes[prefix.len()..prefix.len() + 6]
            .iter()
            .all(u8::is_ascii_alphanumeric)
}

fn mask_runtime_sockets(config_source: *const c_char, config_len: usize) -> c_int {
    // An isolated network namespace hides the host's abstract Unix sockets.
    // nginx's inherited IP listeners remain attached to the host namespace.
    if unsafe { unshare(0x4000_0000 | 0x0002_0000) } != 0 {
        return -10;
    }
    // The recursive private remount must succeed before masking any path.
    // Otherwise a shared mount could affect the host mount namespace.
    if unsafe {
        mount(
            core::ptr::null(),
            c"/".as_ptr(),
            core::ptr::null(),
            MS_PRIVATE_RECURSIVE,
            core::ptr::null(),
        )
    } != 0
    {
        return -11;
    }
    if unsafe {
        mount(
            c"tmpfs".as_ptr(),
            c"/var/run".as_ptr(),
            c"tmpfs".as_ptr(),
            TMPFS_FLAGS,
            c"size=4k,mode=0555".as_ptr().cast(),
        )
    } != 0
    {
        return -12;
    }
    // The factory NAT status method tests the existence of ppe0. Expose
    // only that boolean as an empty marker, never the root-only debugfs.
    let ppe0_present = unsafe { access(c"/sys/kernel/debug/ppe0".as_ptr(), 0) } == 0;
    if unsafe {
        mount(
            c"tmpfs".as_ptr(),
            c"/sys/kernel/debug".as_ptr(),
            c"tmpfs".as_ptr(),
            2 | 4 | 8,
            c"size=4k,mode=0755".as_ptr().cast(),
        )
    } != 0
    {
        return -24;
    }
    if ppe0_present && unsafe { mkdir(c"/sys/kernel/debug/ppe0".as_ptr(), 0o555) } != 0 {
        return -25;
    }
    // nginx starts with umask 077, so mkdir's requested mode is masked.
    if ppe0_present && unsafe { chmod(c"/sys/kernel/debug/ppe0".as_ptr(), 0o555) } != 0 {
        return -27;
    }
    if unsafe {
        mount(
            core::ptr::null(),
            c"/sys/kernel/debug".as_ptr(),
            core::ptr::null(),
            REMOUNT | TMPFS_FLAGS,
            core::ptr::null(),
        )
    } != 0
    {
        return -26;
    }
    // The path was validated before this call; preserve only its parent
    // directory while replacing the rest of /tmp with a private tmpfs.
    let work_len = config_len - b"/config".len();
    let mut work = [0u8; 64];
    unsafe {
        core::ptr::copy_nonoverlapping(config_source.cast::<u8>(), work.as_mut_ptr(), work_len)
    };
    if unsafe {
        mount(
            work.as_ptr().cast(),
            c"/mnt".as_ptr(),
            core::ptr::null(),
            BIND,
            core::ptr::null(),
        )
    } != 0
    {
        return -16;
    }
    if unsafe {
        mount(
            c"tmpfs".as_ptr(),
            c"/tmp".as_ptr(),
            c"tmpfs".as_ptr(),
            PRIVATE_TMP_FLAGS,
            c"size=32m,mode=1777".as_ptr().cast(),
        )
    } != 0
    {
        return -17;
    }
    if unsafe { mkdir(work.as_ptr().cast(), 0o755) } != 0 {
        return -18;
    }
    if unsafe {
        mount(
            c"/mnt".as_ptr(),
            work.as_ptr().cast(),
            core::ptr::null(),
            BIND,
            core::ptr::null(),
        )
    } != 0
    {
        return -19;
    }
    if unsafe { umount2(c"/mnt".as_ptr(), 0) } != 0 {
        return -20;
    }
    if unsafe {
        mount(
            core::ptr::null(),
            work.as_ptr().cast(),
            core::ptr::null(),
            REMOUNT | BIND | 1 | 2 | 4,
            core::ptr::null(),
        )
    } != 0
    {
        return -21;
    }
    for path in [c"/tmp/run".as_ptr(), c"/tmp/lock".as_ptr()] {
        if unsafe { mkdir(path, 0o555) } != 0 {
            return -22;
        }
    }
    // /dev/log is outside the new /tmp. Bind-masking affects only this worker.
    if unsafe {
        mount(
            c"/dev/null".as_ptr(),
            c"/dev/log".as_ptr(),
            core::ptr::null(),
            BIND,
            core::ptr::null(),
        )
    } != 0
    {
        return -23;
    }
    if unsafe {
        mount(
            config_source,
            c"/etc/config".as_ptr(),
            core::ptr::null(),
            BIND,
            core::ptr::null(),
        )
    } != 0
    {
        return -13;
    }
    if unsafe {
        mount(
            core::ptr::null(),
            c"/etc/config".as_ptr(),
            core::ptr::null(),
            REMOUNT | BIND | TMPFS_FLAGS,
            core::ptr::null(),
        )
    } != 0
    {
        return -14;
    }
    0
}

/// Returns zero after the worker is confined, or a negative setup step.
/// Called from a fixed, private Lua init file before nginx accepts a request.
#[unsafe(no_mangle)]
pub extern "C" fn cannotlah_install(config_source: *const c_char, config_len: usize) -> c_int {
    let rules = program();
    let filter = Program {
        len: RULE_COUNT as u16,
        filter: rules.as_ptr(),
    };
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0 {
        return -2;
    }
    if unsafe { getuid() } != 0 {
        return -3;
    }
    if !valid_config_source(config_source, config_len) {
        return -15;
    }
    let mount_result = mask_runtime_sockets(config_source, config_len);
    if mount_result != 0 {
        return mount_result;
    }
    if unsafe { setgroups(0, core::ptr::null()) } != 0 {
        return -4;
    }
    if unsafe { setgid(WORKER_ID) } != 0 {
        return -5;
    }
    if unsafe { setuid(WORKER_ID) } != 0 {
        return -6;
    }
    if unsafe { getuid() } != WORKER_ID || unsafe { getgid() } != WORKER_ID {
        return -7;
    }
    if unsafe { prctl(22, 2usize, &filter as *const _ as usize, 0usize, 0usize) } != 0 {
        return -8;
    }
    0
}

/// Lua 5.1 package.loadlib entrypoint. Exit the worker if installation fails.
#[unsafe(no_mangle)]
pub extern "C" fn luaopen_cannotlah(state: *mut c_void) -> c_int {
    let mut len = 0usize;
    let source = unsafe { lua_tolstring(state, 1, &mut len) };
    if cannotlah_install(source, len) != 0 {
        unsafe { _exit(111) };
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn socket_branch_and_denied_syscalls() {
        let rules = program();
        assert_eq!(rules.len(), RULE_COUNT);
        assert_eq!(rules[1].value, AUDIT_ARCH_AARCH64);
        assert_eq!(rules[1].jt, 1);
        assert_eq!(rules[2].value, RET_KILL_PROCESS);
        assert_eq!(rules.last().unwrap().value, RET_ALLOW);
        assert!(DENY.contains(&221) && DENY.contains(&146) && DENY.contains(&280));
    }

    #[test]
    fn accepts_only_disposable_config_source() {
        assert!(valid_config_source(
            c"/tmp/cannotlah-webpath.A1b2C3/config".as_ptr(),
            b"/tmp/cannotlah-webpath.A1b2C3/config".len(),
        ));
        assert!(!valid_config_source(
            c"/tmp/cannotlah-webpath.A1b2C3/../config".as_ptr(),
            b"/tmp/cannotlah-webpath.A1b2C3/../config".len(),
        ));
    }
}
