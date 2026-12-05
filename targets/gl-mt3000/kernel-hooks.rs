//! Read-only kernel feature probe on the factory Beryl AX.
use std::{ffi::c_void, fs, io, path::Path};

unsafe extern "C" {
    fn syscall(number: isize, ...) -> isize;
}

fn main() {
    // landlock_create_ruleset(NULL, 0, LANDLOCK_CREATE_RULESET_VERSION)
    let version = unsafe { syscall(444, std::ptr::null::<c_void>(), 0usize, 1u32) };
    if version >= 0 {
        println!("landlock_abi={version}");
    } else {
        println!(
            "landlock_error={}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
    }
    for (name, path) in [
        ("vmlinux_btf", "/sys/kernel/btf/vmlinux"),
        ("bpffs", "/sys/fs/bpf"),
    ] {
        println!("{name}_readable={}", fs::File::open(path).is_ok());
    }
    let security_lsm = Path::new("/sys/kernel/security/lsm");
    match fs::read_to_string(security_lsm) {
        Ok(value) => println!("lsm_list={}", value.trim()),
        Err(error) => println!("lsm_list_error={}", error.raw_os_error().unwrap_or(0)),
    }
}
