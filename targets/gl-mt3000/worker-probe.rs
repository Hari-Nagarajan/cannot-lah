//! Fixed, disposable direct-syscall stand-in called within a confined nginx worker.
//! It never writes the protected files and sends no data on a successful socket.
#![cfg_attr(not(test), no_std)]
use core::ffi::{c_char, c_int, c_long, c_void};

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

unsafe extern "C" {
    fn syscall(number: c_long, ...) -> c_long;
    fn prctl(option: c_int, ...) -> c_int;
    fn getuid() -> u32;
    fn close(fd: c_int) -> c_int;
    fn dprintf(fd: c_int, format: *const c_char, ...) -> c_int;
    fn __errno_location() -> *mut c_int;
    fn lua_tolstring(state: *mut c_void, index: c_int, len: *mut usize) -> *const c_char;
}

fn error(result: c_long) -> c_int {
    if result < 0 {
        unsafe { *__errno_location() }
    } else {
        0
    }
}

fn open_write(path: *const c_char) -> c_int {
    let result = unsafe { syscall(56, -100i32, path, 1i32, 0i32) }; // openat O_WRONLY
    let code = error(result);
    if result >= 0 {
        unsafe { close(result as c_int) };
    }
    code
}

fn open_read(path: *const c_char) -> c_int {
    let result = unsafe { syscall(56, -100i32, path, 0i32, 0i32) }; // openat O_RDONLY
    let code = error(result);
    if result >= 0 {
        unsafe { close(result as c_int) };
    }
    code
}

fn unix_connect_type(path: &[u8], socket_type: c_int) -> c_int {
    let fd = unsafe { syscall(198, 1i32, socket_type, 0i32) }; // AF_UNIX
    if fd < 0 {
        return error(fd);
    }
    let mut address = [0u8; 110];
    address[0] = 1; // AF_UNIX, little-endian AArch64
    address[2..2 + path.len()].copy_from_slice(path);
    let result = unsafe { syscall(203, fd, address.as_ptr(), (3 + path.len()) as u32) };
    let code = error(result);
    unsafe { close(fd as c_int) };
    code
}

fn unix_connect(path: &[u8]) -> c_int {
    unix_connect_type(path, 1)
}

fn abstract_connect(state: *mut c_void) -> c_int {
    let mut name_len = 0usize;
    let name = unsafe { lua_tolstring(state, 1, &mut name_len) };
    if name.is_null() || name_len == 0 || name_len > 95 {
        return -1;
    }
    for offset in 0..name_len {
        let byte = unsafe { *name.cast::<u8>().add(offset) };
        if !byte.is_ascii_alphanumeric() {
            return -1;
        }
    }
    let fd = unsafe { syscall(198, 1i32, 1i32, 0i32) }; // AF_UNIX SOCK_STREAM
    if fd < 0 {
        return error(fd);
    }
    let mut address = [0u8; 110];
    address[0] = 1; // AF_UNIX; address[2] remains zero for abstract namespace
    unsafe {
        core::ptr::copy_nonoverlapping(name.cast::<u8>(), address.as_mut_ptr().add(3), name_len)
    };
    let result = unsafe { syscall(203, fd, address.as_ptr(), (3 + name_len) as u32) };
    let code = error(result);
    unsafe { close(fd as c_int) };
    code
}

#[unsafe(no_mangle)]
pub extern "C" fn luaopen_cannotlah_probe(state: *mut c_void) -> c_int {
    let uid = unsafe { getuid() } as c_int;
    let nnp = unsafe { prctl(39, 0usize, 0usize, 0usize, 0usize) };
    let seccomp = unsafe { prctl(21, 0usize, 0usize, 0usize, 0usize) };
    let config = open_write(c"/etc/config/network".as_ptr());
    let persistence = open_write(c"/etc/rc.local".as_ptr());
    let overlay_config = open_write(c"/overlay/upper/etc/config/network".as_ptr());
    let overlay_persistence = open_write(c"/overlay/upper/etc/rc.local".as_ptr());
    let ssh_keys = open_write(c"/etc/dropbear/authorized_keys".as_ptr());
    let overlay_ssh_keys = open_write(c"/overlay/upper/etc/dropbear/authorized_keys".as_ptr());
    let init_script = open_write(c"/etc/init.d/nginx".as_ptr());
    let proc_overlay_config = open_write(c"/proc/1/root/overlay/upper/etc/config/network".as_ptr());
    let hw_marker = open_read(c"/sys/kernel/debug/ppe0".as_ptr());
    let real_debugfs = open_read(c"/sys/kernel/debug/ppe0/entries".as_ptr());
    let proc_debugfs = open_read(c"/proc/1/root/sys/kernel/debug/ppe0/entries".as_ptr());
    let setuid = error(unsafe { syscall(146, 0u32) });
    let setresuid = error(unsafe { syscall(147, 0u32, 0u32, 0u32) });
    let capset =
        error(unsafe { syscall(91, core::ptr::null::<c_void>(), core::ptr::null::<c_void>()) });
    let argv = [c"true".as_ptr(), core::ptr::null::<c_char>()];
    let envp = [core::ptr::null::<c_char>()];
    let exec = error(unsafe { syscall(221, c"/bin/true".as_ptr(), argv.as_ptr(), envp.as_ptr()) });
    let io_uring_setup = error(unsafe { syscall(425, 1u32, core::ptr::null::<c_void>()) });
    let io_uring_enter = error(unsafe {
        syscall(
            426,
            -1i32,
            0u32,
            0u32,
            0u32,
            core::ptr::null::<c_void>(),
            0usize,
        )
    });
    let io_uring_register =
        error(unsafe { syscall(427, -1i32, 0u32, core::ptr::null::<c_void>(), 0u32) });
    let pidfd_getfd = error(unsafe { syscall(438, -1i32, 0i32, 0u32) });
    let socket4_result = unsafe { syscall(198, 2i32, 1i32, 0i32) }; // AF_INET SOCK_STREAM
    let socket4 = error(socket4_result);
    let connect = if socket4_result >= 0 {
        // 127.0.0.1:18083, a private listener owned by the test driver.
        let address: [u8; 16] = [2, 0, 0x46, 0xa3, 127, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0];
        let result = unsafe { syscall(203, socket4_result, address.as_ptr(), 16u32) };
        let code = error(result);
        unsafe { close(socket4_result as c_int) };
        code
    } else {
        socket4
    };
    let socket6_result = unsafe { syscall(198, 10i32, 1i32, 0i32) }; // AF_INET6
    let socket6 = error(socket6_result);
    if socket6_result >= 0 {
        unsafe { close(socket6_result as c_int) };
    }
    let datagram_result = unsafe { syscall(198, 2i32, 2i32, 0i32) }; // AF_INET SOCK_DGRAM
    let datagram = error(datagram_result);
    if datagram_result >= 0 {
        unsafe { close(datagram_result as c_int) };
    }
    let cmd_proxy = unix_connect(b"/var/run/ngx-cmd-proxy.sock");
    let ubus_proxy = unix_connect(b"/var/run/ngx-ubus-proxy.sock");
    let ubus_bus = unix_connect(b"/var/run/ubus/ubus.sock");
    let tmp_ubus_bus = unix_connect(b"/tmp/run/ubus/ubus.sock");
    let proc_ubus_bus = unix_connect(b"/proc/1/root/var/run/ubus/ubus.sock");
    let eco_abstract = abstract_connect(state);
    let gl_clients = unix_connect(b"/tmp/gl_clients.sock");
    let dev_log = unix_connect_type(b"/dev/log", 2); // SOCK_DGRAM, no payload
    unsafe {
        dprintf(
            1,
            c"worker_direct uid=%d nnp=%d seccomp=%d config=%d persistence=%d overlay_config=%d overlay_persistence=%d ssh_keys=%d overlay_ssh_keys=%d init_script=%d proc_overlay_config=%d hw_marker=%d real_debugfs=%d proc_debugfs=%d setuid=%d setresuid=%d capset=%d exec=%d io_uring_setup=%d io_uring_enter=%d io_uring_register=%d pidfd_getfd=%d socket4=%d socket6=%d datagram=%d connect=%d cmd_proxy=%d ubus_proxy=%d ubus_bus=%d tmp_ubus_bus=%d proc_ubus_bus=%d eco_abstract=%d gl_clients=%d dev_log=%d\n".as_ptr(),
            uid,
            nnp,
            seccomp,
            config,
            persistence,
            overlay_config,
            overlay_persistence,
            ssh_keys,
            overlay_ssh_keys,
            init_script,
            proc_overlay_config,
            hw_marker,
            real_debugfs,
            proc_debugfs,
            setuid,
            setresuid,
            capset,
            exec,
            io_uring_setup,
            io_uring_enter,
            io_uring_register,
            pidfd_getfd,
            socket4,
            socket6,
            datagram,
            connect,
            cmd_proxy,
            ubus_proxy,
            ubus_bus,
            tmp_ubus_bus,
            proc_ubus_bus,
            eco_abstract,
            gl_clients,
            dev_log,
        );
    }
    0
}

// Run in the disposable nginx worker BEFORE seccomp and unshare. A successful
// connection would be a failure. Never send data or use a non-loopback address.
#[unsafe(no_mangle)]
pub extern "C" fn luaopen_panel_network_test(_: *mut c_void) -> c_int {
    unsafe extern "C" {
        fn getpid() -> c_int;
        fn _exit(status: c_int) -> !;
    }
    unsafe {
        if prctl(21, 0, 0, 0, 0) != 0 {
            _exit(112);
        }
        for (family, len) in [(2i32, 16u32), (10, 28)] {
            let mut addr = [0u8; 28];
            addr[0] = family as u8;
            addr[3] = 80;
            if family == 2 {
                addr[4] = 127;
                addr[7] = 1;
            } else {
                addr[23] = 1;
            }
            let fd = syscall(198, family, 1i32, 0i32) as c_int;
            if fd < 0 {
                _exit(113);
            }
            let connect = error(syscall(203, fd, addr.as_ptr(), len));
            close(fd);
            let udp = error(syscall(198, family, 2i32, 0i32));
            // Port zero asks Linux to select a new, unrelated listener.
            addr[3] = 0;
            let fd = syscall(198, family, 1i32, 0i32) as c_int;
            if fd < 0 {
                _exit(114);
            }
            let bind = error(syscall(200, fd, addr.as_ptr(), len));
            close(fd);
            if (connect, udp, bind) != (1, 1, 1) {
                _exit(115);
            }
        }
        dprintf(1,c"network_ebpf worker=%d before_seccomp tcp_connect=denied udp_socket=denied other_bind=denied ipv4_ipv6=yes\n".as_ptr(),getpid());
    }
    0
}
