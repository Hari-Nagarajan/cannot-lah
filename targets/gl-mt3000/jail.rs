//! Process restriction diagnostic for the little-endian AArch64 Beryl only.
#[repr(C)]
#[derive(Clone, Copy)]
struct Insn {
    op: u16,
    yes: u8,
    no: u8,
    k: u32,
}
const fn ins(op: u16, no: u8, k: u32) -> Insn {
    Insn { op, yes: 0, no, k }
}
const ARCH: u32 = 0xc00000b7;
const FIFO: u32 = 0o010000;
const ALLOW: u32 = 0x7fff0000;
const EPERM: u32 = 0x00050001;
// Classic BPF. False branches skip the specified number of instructions.
const FILTER: [Insn; 9] = [
    ins(0x20, 0, 4), // seccomp_data.arch
    ins(0x15, 6, ARCH),
    ins(0x20, 0, 0),  // nr
    ins(0x15, 3, 33), // mknodat
    ins(0x20, 0, 32), // low word of args[2] (mode)
    ins(0x54, 0, 0o170000),
    Insn {
        op: 0x15,
        yes: 1,
        no: 0,
        k: FIFO,
    }, // FIFO -> EPERM
    ins(0x06, 0, ALLOW),
    ins(0x06, 0, EPERM),
];

#[cfg(not(test))]
fn run() -> std::io::Result<()> {
    use std::{
        fs::File,
        io::{self, Write},
        os::unix::process::CommandExt,
        process::Command,
    };
    #[repr(C)]
    struct Program {
        len: u16,
        filter: *const Insn,
    }
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn mknodat(fd: i32, path: *const std::ffi::c_char, mode: u32, dev: u64) -> i32;
    }
    let program = Program {
        len: FILTER.len() as u16,
        filter: FILTER.as_ptr(),
    };
    // SAFETY: Linux prctl takes unsigned long arguments. The filter and
    // sock_fprog live throughout the synchronous kernel copy.
    unsafe {
        if prctl(38, 1usize, 0usize, 0usize, 0usize) != 0
            || prctl(
                22,
                2usize,
                std::ptr::from_ref(&program) as usize,
                0usize,
                0usize,
            ) != 0
        {
            return Err(io::Error::last_os_error());
        }
    }
    File::create_new("allowed")?.write_all(b"ok")?;
    // SAFETY: valid NUL-terminated relative name, AT_FDCWD and no device.
    if unsafe { mknodat(-100, c"cannotlah-canary".as_ptr(), FIFO | 0o600, 0) } != -1
        || io::Error::last_os_error().raw_os_error() != Some(1)
    {
        return Err(io::Error::other("expected EPERM"));
    }
    println!("filter=active regular=allowed fifo=EPERM");
    io::stdout().flush()?;
    Err(Command::new("/bin/busybox")
        .args(["mkfifo", "cannotlah-canary"])
        .exec())
}
#[cfg(not(test))]
fn main() {
    let Err(e) = run() else {
        std::process::exit(125)
    };
    eprintln!("diagnostic failed {e}");
    std::process::exit(125)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn verdict(arch: u32, nr: u32, mode: u32) -> u32 {
        let mut pc = 0;
        let mut a = 0;
        loop {
            let i = FILTER[pc];
            pc += 1;
            match i.op {
                0x20 => {
                    a = match i.k {
                        0 => nr,
                        4 => arch,
                        32 => mode,
                        _ => panic!(),
                    }
                }
                0x54 => a &= i.k,
                0x15 => pc += usize::from(if a == i.k { i.yes } else { i.no }),
                0x06 => return i.k,
                _ => panic!(),
            }
        }
    }
    #[test]
    fn fifo_only() {
        for mode in 0..=0o177777 {
            assert_eq!(
                verdict(ARCH, 33, mode),
                if mode >> 12 == 1 { EPERM } else { ALLOW }
            );
        }
    }
    #[test]
    fn boundaries() {
        assert_eq!(verdict(ARCH, 56, FIFO), ALLOW);
        assert_eq!(verdict(ARCH, 221, 0), ALLOW);
        assert_eq!(verdict(0, 56, 0), EPERM);
    }
}
