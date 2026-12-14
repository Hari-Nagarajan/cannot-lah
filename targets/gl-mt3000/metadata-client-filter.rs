//! Seccomp constructor for the fixed HTTPS metadata client's dynamic loader.
//! Installs before curl parses its command line or receives vendor bytes.
#![no_std]
use core::ffi::c_int;

#[panic_handler]
fn panic(_: &core::panic::PanicInfo<'_>) -> ! {
    loop {
        core::hint::spin_loop();
    }
}

#[unsafe(no_mangle)]
pub extern "C" fn rust_eh_personality() {}

unsafe extern "C" {
    fn prctl(option: c_int, ...) -> c_int;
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
const ALLOW: u32 = 0x7fff0000;
const EPERM: u32 = 0x00050001;
const KILL: u32 = 0x80000000;
const DENY: &[u32] = &[
    221, 281, // execve, execveat
    146, 145, 147, 151, 144, 143, 149, 152, 159, 91, // identity, capabilities
    97, 268, 40, 39, 41, 117, 280, // namespace, mount, ptrace, BPF
    105, 273, 106, 142, 104, 265, // modules, reboot, file handles
];
const COUNT: usize = 4 + DENY.len() * 2 + 7;

unsafe extern "C" fn install() {
    let mut rules = [ins(6, 0, 0, ALLOW); COUNT];
    rules[0] = ins(0x20, 0, 0, 4); // seccomp_data.arch
    rules[1] = ins(0x15, 1, 0, 0xc00000b7);
    rules[2] = ins(6, 0, 0, KILL);
    rules[3] = ins(0x20, 0, 0, 0); // seccomp_data.nr
    for (index, number) in DENY.iter().enumerate() {
        rules[4 + index * 2] = ins(0x15, 0, 1, *number);
        rules[5 + index * 2] = ins(6, 0, 0, EPERM);
    }
    let offset = 4 + DENY.len() * 2;
    rules[offset] = ins(0x15, 0, 5, 198); // socket
    rules[offset + 1] = ins(0x20, 0, 0, 16); // family
    rules[offset + 2] = ins(0x15, 0, 1, 2); // AF_INET
    rules[offset + 3] = ins(6, 0, 0, EPERM);
    rules[offset + 4] = ins(0x15, 0, 1, 10); // AF_INET6
    rules[offset + 5] = ins(6, 0, 0, EPERM);
    rules[offset + 6] = ins(6, 0, 0, ALLOW);
    let program = Program {
        len: COUNT as u16,
        filter: rules.as_ptr(),
    };
    if unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        || unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0
    {
        unsafe { _exit(125) }
    }
}

#[used]
#[unsafe(link_section = ".init_array")]
static START: unsafe extern "C" fn() = install;
