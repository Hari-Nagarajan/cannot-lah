//! Disposable CGI that tests a process-local seccomp BPF exec barrier.
use std::{
    env,
    io::{self, Write},
    process::{Command, ExitCode},
};
#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}
const fn i(code: u16, jt: u8, jf: u8, value: u32) -> Instruction {
    Instruction {
        code,
        jt,
        jf,
        value,
    }
}
const FILTER: [Instruction; 7] = [
    i(0x20, 0, 0, 4),
    i(0x15, 0, 4, 0xc00000b7),
    i(0x20, 0, 0, 0),
    i(0x15, 2, 0, 221), // execve
    i(0x15, 1, 0, 281), // execveat
    i(0x06, 0, 0, 0x7fff0000),
    i(0x06, 0, 0, 0x00050001),
];
fn run() -> io::Result<()> {
    #[repr(C)]
    struct Program {
        len: u16,
        filter: *const Instruction,
    }
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
        fn geteuid() -> u32;
    }
    let query = env::var("QUERY_STRING").unwrap_or_default();
    if !matches!(query.as_str(), "control" | "filtered") {
        return Err(io::Error::other("unexpected test query"));
    }
    let exe = env::current_exe()?;
    let root = exe
        .parent()
        .and_then(|p| p.parent())
        .and_then(|p| p.parent())
        .ok_or_else(|| io::Error::other("missing test directory"))?;
    let marker = root.join("marker");
    if query == "filtered" {
        let p = Program {
            len: FILTER.len() as u16,
            filter: FILTER.as_ptr(),
        };
        // SAFETY: these prctl calls copy the fixed program before this stack frame ends.
        unsafe {
            if prctl(38, 1usize, 0usize, 0usize, 0usize) != 0
                || prctl(22, 2usize, std::ptr::from_ref(&p) as usize, 0usize, 0usize) != 0
            {
                return Err(io::Error::last_os_error());
            }
        }
    }
    let result = Command::new("/bin/busybox")
        .arg("touch")
        .arg(&marker)
        .status();
    let uid = unsafe { geteuid() };
    let outcome = match result {
        Ok(status) if status.success() => "executed",
        Err(e) if e.raw_os_error() == Some(1) => "denied",
        _ => "unexpected",
    };
    print!("Content-Type: text/plain\r\n\r\nuid={uid}\noutcome={outcome}\n");
    io::stdout().flush()?;
    if uid != 0 || outcome == "unexpected" || (query == "filtered") != (outcome == "denied") {
        return Err(io::Error::other("failed canary"));
    }
    Ok(())
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("web test failed: {e}");
            ExitCode::FAILURE
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    fn decision(arch: u32, syscall: u32) -> u32 {
        let mut pc = 0;
        let mut acc = 0;
        loop {
            let f = FILTER[pc];
            pc += 1;
            match f.code {
                0x20 => acc = if f.value == 4 { arch } else { syscall },
                0x15 => pc += usize::from(if acc == f.value { f.jt } else { f.jf }),
                0x06 => return f.value,
                _ => panic!(),
            }
        }
    }
    #[test]
    fn only_exec_is_denied() {
        for nr in 0..512 {
            assert_eq!(
                decision(0xc00000b7, nr),
                if nr == 221 || nr == 281 {
                    0x50001
                } else {
                    0x7fff0000
                }
            );
        }
        assert_eq!(decision(0, 221), 0x50001);
    }
}
