//! Test counter service and independent client. Beryl arm64 only.
use super::{Binding, Probe, Result, syscall};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::MetadataExt,
            net::{UnixListener, UnixStream},
        },
    },
    time::Duration,
};

const OPS: [(&str, u32); 3] = [("symlinkat", 36), ("linkat", 37), ("connect", 203)];
const ARCH: u32 = 0xc00000b7;
const ALLOW: u32 = 0x7fff0000;
const EPERM: u32 = 0x50001;
// sock_filter encoded as two little-endian words. JEQ uses jt and jf.
pub(super) const fn eq(value: u32, jt: u8, jf: u8) -> [u32; 2] {
    [0x15 | ((jt as u32) << 16) | ((jf as u32) << 24), value]
}
const FILTER: [[u32; 2]; 8] = [
    [0x20, 4],
    eq(ARCH, 0, 5),
    [0x20, 0],
    eq(OPS[0].1, 3, 0),
    eq(OPS[1].1, 2, 0),
    eq(OPS[2].1, 1, 0),
    [6, ALLOW],
    [6, EPERM],
];

fn install() -> io::Result<()> {
    restrict(&FILTER)
}
pub(super) fn restrict(filter: &[[u32; 2]]) -> io::Result<()> {
    #[repr(C)]
    struct Program {
        len: u16,
        filter: *const [u32; 2],
    }
    unsafe extern "C" {
        fn prctl(option: i32, ...) -> i32;
    }
    let p = Program {
        len: filter.len() as u16,
        filter: filter.as_ptr(),
    };
    // SAFETY: no_new_privs and SECCOMP_MODE_FILTER use unsigned long
    // arguments. The kernel copies p and its instructions during prctl.
    unsafe {
        if prctl(38, 1usize, 0usize, 0usize, 0usize) != 0
            || (!filter.is_empty()
                && prctl(22, 2usize, std::ptr::from_ref(&p) as usize, 0usize, 0usize) != 0)
        {
            return Err(io::Error::last_os_error());
        }
    }
    Ok(())
}

fn attempt(index: usize) -> io::Result<()> {
    // SAFETY: fixed native syscall numbers, AT_FDCWD and terminated literals.
    let rc = unsafe {
        match index {
            0 => syscall(36, c"seed".as_ptr(), -100i64, c"sym".as_ptr()),
            1 => syscall(
                37,
                -100i64,
                c"seed".as_ptr(),
                -100i64,
                c"hard".as_ptr(),
                0i64,
            ),
            _ => return UnixStream::connect("witness").map(drop),
        }
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

fn serve(armed: bool) -> Result<()> {
    if armed {
        install()?
    }
    let listener = UnixListener::bind("counter")?;
    let (mut peer, _) = listener.accept()?;
    let mut counter = 0u32;
    for i in 0..4 {
        let mut request = [0];
        peer.read_exact(&mut request)?;
        if request != [1] {
            return Err("bad increment".into());
        }
        counter += 1;
        peer.write_all(&counter.to_le_bytes())?;
        if i < 3 {
            let errno = match attempt(i) {
                Ok(()) => 0,
                Err(e) => e.raw_os_error().ok_or("missing errno")?,
            };
            peer.write_all(&errno.to_le_bytes())?;
        }
    }
    let mut ack = [0];
    peer.read_exact(&mut ack)?;
    if ack != [0] {
        return Err("bad finish".into());
    }
    peer.write_all(b"done")?;
    Ok(())
}

fn peer_pid(stream: &UnixStream) -> io::Result<u32> {
    unsafe extern "C" {
        fn getsockopt(fd: i32, level: i32, opt: i32, value: *mut u32, len: *mut u32) -> i32;
    }
    let mut cred = [0u32; 3];
    let mut len = 12;
    // SAFETY: SOL_SOCKET/SO_PEERCRED returns a Linux ucred of three words.
    if unsafe { getsockopt(stream.as_raw_fd(), 1, 17, cred.as_mut_ptr(), &mut len) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if len != 12 || cred[0] == 0 {
        return Err(io::Error::other("invalid peer"));
    }
    Ok(cred[0])
}
fn verify(pid: u32, armed: bool) -> Result<Binding> {
    let binding = Binding::snapshot(pid)?;
    if binding.service != "cannotlah-sandbox"
        || binding.instance != "instance1"
        || fs::read_link(format!("/proc/{pid}/exe"))? != std::env::current_exe()?
    {
        return Err("wrong service identity".into());
    }
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    for (name, want) in [
        ("NoNewPrivs", armed as u8),
        ("Seccomp", 2 * armed as u8),
        ("Seccomp_filters", armed as u8),
        ("Threads", 1),
    ] {
        if !status.lines().any(|s| {
            s.split_once(':')
                .is_some_and(|(k, v)| k == name && v.trim() == want.to_string())
        }) {
            return Err(format!("unexpected service {name}").into());
        }
    }
    Ok(binding)
}
pub(super) fn observe(pid: u32, op: &str) -> Result<Probe> {
    let d = format!("/sys/kernel/debug/tracing/events/syscalls/sys_exit_{op}");
    let format = fs::read_to_string(format!("{d}/format"))?;
    if !format
        .replace('\t', "")
        .contains("field:long ret;offset:16;size:8;signed:1;")
    {
        return Err("unexpected return layout".into());
    }
    // Existing one-slot program copies the low 32 bits of ret into Sample.pid.
    Probe::single(
        pid,
        fs::read_to_string(format!("{d}/id"))?.trim().parse()?,
        16,
    )
}

fn absent(path: &str) -> bool {
    matches!(fs::symlink_metadata(path),Err(e) if e.kind()==io::ErrorKind::NotFound)
}
fn client(armed: bool) -> Result<()> {
    fs::File::create_new("seed")?.write_all(b"counter")?;
    let witness = UnixListener::bind("witness")?;
    witness.set_nonblocking(true)?;
    for _ in 0..100 {
        if !absent("counter") {
            break;
        }
        std::thread::sleep(Duration::from_millis(30))
    }
    let mut peer = UnixStream::connect("counter")?;
    let pid = peer_pid(&peer)?;
    let binding = verify(pid, armed)?;
    let probes = OPS
        .iter()
        .map(|(op, _)| observe(pid, op))
        .collect::<Result<Vec<_>>>()?;
    let mut last = 0;
    for i in 0..4 {
        peer.write_all(&[1])?;
        let mut word = [0; 4];
        peer.read_exact(&mut word)?;
        if u32::from_le_bytes(word) != i as u32 + 1 {
            return Err("wrong counter".into());
        }
        if i == 3 {
            break;
        }
        peer.read_exact(&mut word)?;
        let errno = i32::from_le_bytes(word);
        let sample = probes[i].sample()?;
        if errno != i32::from(armed)
            || sample.count != 1
            || sample.pid as i32 != -errno
            || !binding.matches(sample.actor_tid, sample.cgroup_id)
            || sample.time_ns <= last
        {
            return Err(format!(
                "{} errno={errno} count={} trace_ret={}",
                OPS[i].0, sample.count, sample.pid as i32
            )
            .into());
        }
        last = sample.time_ns;
        println!("{} errno={errno} trace_ret={}", OPS[i].0, sample.pid as i32);
    }
    if verify(pid, armed)? != binding {
        return Err("identity changed".into());
    }
    if armed {
        if !absent("sym")
            || !absent("hard")
            || !matches!(witness.accept(),Err(e) if e.kind()==io::ErrorKind::WouldBlock)
        {
            return Err("unexpected side effect".into());
        }
    } else {
        let seed = fs::metadata("seed")?;
        let hard = fs::symlink_metadata("hard")?;
        if fs::read_link("sym")? != std::path::Path::new("seed")
            || !hard.is_file()
            || hard.ino() != seed.ino()
            || seed.nlink() != 2
            || peer_pid(&witness.accept()?.0)? != pid
        {
            return Err("control failed".into());
        }
    }
    drop(probes);
    peer.write_all(&[0])?;
    let mut done = [0; 4];
    peer.read_exact(&mut done)?;
    if &done != b"done" || peer.read(&mut done)? != 0 {
        return Err("missing completion".into());
    }
    println!("sandbox={armed} counter=4/4 identity=verified effects=verified");
    Ok(())
}

pub fn run() -> Result<()> {
    let mut args = std::env::args().skip(2);
    let role = args.next().ok_or("missing role")?;
    let arm = args.next().ok_or("missing arm")?;
    if !matches!(arm.as_str(), "before" | "filtered" | "after") {
        return Err("unknown arm".into());
    }
    std::env::set_current_dir(std::env::current_exe()?.with_file_name(&arm))?;
    match role.as_str() {
        "serve" => serve(arm == "filtered"),
        "client" => client(arm == "filtered"),
        _ => Err("unknown role".into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn verdict(arch: u32, nr: u32) -> u32 {
        let mut pc = 0;
        let mut a = 0;
        loop {
            let [op, k] = FILTER[pc];
            pc += 1;
            match op & 65535 {
                0x20 => a = if k == 4 { arch } else { nr },
                0x15 => pc += if a == k { (op >> 16) & 255 } else { op >> 24 } as usize,
                6 => return k,
                _ => panic!(),
            }
        }
    }
    #[test]
    fn service_rules() {
        for nr in 0..512 {
            assert_eq!(
                verdict(ARCH, nr),
                if matches!(nr, 36 | 37 | 203) {
                    EPERM
                } else {
                    ALLOW
                }
            );
            assert_eq!(verdict(0, nr), EPERM);
        }
    }
}
