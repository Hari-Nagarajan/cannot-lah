//! One-shot GL-MT3000 diagnostic. Linux 6.6 arm64 UAPI only.
mod batch;
mod bus_audit;
mod bus_cases;
mod bus_traffic;
mod identity;
mod pilot;
mod sandbox;
use identity::Binding;
use std::fs;
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
use std::os::unix::fs::MetadataExt;
use std::os::unix::process::CommandExt;
use std::process::{self, Command, Stdio};

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

unsafe extern "C" {
    fn syscall(n: i64, ...) -> i64;
    fn ioctl(fd: i32, req: u64, ...) -> i32;
}

fn checked(rc: i64, stage: &str) -> Result<i32> {
    if rc < 0 {
        return Err(format!("{stage}: {}", io::Error::last_os_error()).into());
    }
    Ok(rc as i32)
}

// All argument buffers are zero-filled aligned words. Pointers are valid
// for the synchronous call only. No descriptors or user buffers are pinned.
fn bpf(cmd: i64, attr: &[u64], label: &str) -> Result<i32> {
    // SAFETY: all callers construct Linux bpf_attr prefixes below.
    checked(
        unsafe { syscall(280, cmd, attr.as_ptr(), size_of_val(attr)) },
        label,
    )
}
fn pair(lo: u32, hi: u32) -> u64 {
    u64::from(lo) | (u64::from(hi) << 32)
}

#[derive(Debug, Default, PartialEq)]
#[repr(C)]
struct Sample {
    time_ns: u64,
    pid: u32,
    count: u32,
    cgroup_id: u64,
    actor_tid: u32,
    reserved: u32,
}

struct Probe {
    // Drop attachment before the map. The kernel holds a program reference.
    attachment: Option<OwnedFd>,
    map: OwnedFd,
}

// Linux bpf_insn in little-endian wire order.
fn ins(code: u8, dst: u8, src: u8, off: i16, imm: i32) -> u64 {
    pair(
        u32::from(code)
            | (u32::from(dst) << 8)
            | (u32::from(src) << 12)
            | (u32::from(off as u16) << 16),
        imm as u32,
    )
}

fn program(target: i32, offset: i16, map: i32) -> [u64; 25] {
    [
        ins(0xbf, 6, 1, 0, 0),       // save tracepoint context
        ins(0x85, 0, 0, 0, 14),      // get_current_pid_tgid
        ins(0xbc, 0, 0, 0, 0),       // low 32 bits = current thread ID
        ins(0x55, 0, 0, 19, target), // unrelated task -> return 1
        ins(0xbf, 8, 0, 0, 0),       // save filtered actor TID
        ins(0x61, 7, 6, offset, 0),  // tracepoint PID (child PID for fork)
        ins(0x62, 10, 0, -4, 0),     // array index zero
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
        ins(0x18, 1, 1, 0, map), // BPF_PSEUDO_MAP_FD
        0,
        ins(0x85, 0, 0, 0, 1),  // map_lookup_elem
        ins(0x15, 0, 0, 10, 0), // missing slot -> return 1
        ins(0xbf, 6, 0, 0, 0),
        ins(0x85, 0, 0, 0, 5), // ktime_get_ns
        ins(0x7b, 6, 0, 0, 0),
        ins(0x63, 6, 7, 8, 0),
        ins(0x85, 0, 0, 0, 80), // bpf_get_current_cgroup_id
        ins(0x7b, 6, 0, 16, 0),
        ins(0x63, 6, 8, 24, 0),
        ins(0x61, 1, 6, 12, 0), // single writer per probe
        ins(0x07, 1, 0, 0, 1),
        ins(0x63, 6, 1, 12, 0),
        ins(0xb7, 0, 0, 0, 1),
        ins(0x95, 0, 0, 0, 0),
    ]
}

impl Probe {
    fn event_id(event: &str, field: &str, offset: i16) -> Result<u64> {
        let dir = format!("/sys/kernel/debug/tracing/events/sched/sched_process_{event}");
        let id: u64 = fs::read_to_string(format!("{dir}/id"))?.trim().parse()?;
        let format = fs::read_to_string(format!("{dir}/format"))?;
        let expected = format!("field:pid_t {field};offset:{offset};size:4;");
        if !format.replace('\t', "").contains(&expected) {
            return Err("unexpected event format".into());
        }
        Ok(id)
    }
    fn open(event: &str, tid: u32, field: &str, offset: i16) -> Result<Self> {
        let id = Self::event_id(event, field, offset)?;
        Self::single(tid, id, offset)
    }
    fn single(tid: u32, id: u64, offset: i16) -> Result<Self> {
        // BPF_MAP_CREATE: ARRAY, u32 key, Sample value, one entry.
        let fd = bpf(
            0,
            &[pair(2, 4), pair(size_of::<Sample>() as u32, 1), 0],
            "map create",
        )?;
        // SAFETY: successful MAP_CREATE returned a fresh descriptor.
        let map = unsafe { OwnedFd::from_raw_fd(fd) };
        let code = program(tid as i32, offset, map.as_raw_fd());
        Self::attach(tid, id, map, &code)
    }

    fn attach(tid: u32, id: u64, map: OwnedFd, code: &[u64]) -> Result<Self> {
        let mut log = [0u8; 4096];
        let attr = [
            pair(5, code.len() as u32),
            code.as_ptr() as u64,
            c"GPL".as_ptr() as u64,
            pair(1, log.len() as u32),
            log.as_mut_ptr() as u64,
            0,
            0,
            0,
            0,
        ];
        let fd = bpf(5, &attr, "BPF_PROG_LOAD tracepoint").inspect_err(|_| {
            let n = log
                .iter()
                .position(|b| *b == 0)
                .unwrap_or(log.len())
                .min(512);
            eprintln!("{}", String::from_utf8_lossy(&log[..n]));
        })?;
        // SAFETY: successful PROG_LOAD returned a fresh descriptor.
        let prog = unsafe { OwnedFd::from_raw_fd(fd) };

        // perf_event_attr v0: TRACEPOINT, period 1, SAMPLE_RAW, disabled.
        let perf = [pair(2, 64), id, 1, 1 << 10, 0, 1, 1, 0];
        // SAFETY: 64-byte perf_event_attr, task-specific, any CPU, CLOEXEC.
        let fd = checked(
            unsafe { syscall(241, perf.as_ptr(), tid as i64, -1i64, -1i64, 8i64) },
            "perf_event_open",
        )?;
        // SAFETY: successful perf_event_open returned a fresh descriptor.
        let attachment = unsafe { OwnedFd::from_raw_fd(fd) };
        // SAFETY: PERF_EVENT_IOC_SET_BPF and ENABLE take scalar arguments.
        checked(
            unsafe { ioctl(fd, 0x40042408, prog.as_raw_fd()) } as i64,
            "SET_BPF",
        )?;
        checked(unsafe { ioctl(fd, 0x2400, 0) } as i64, "ENABLE")?;

        Ok(Self {
            attachment: Some(attachment),
            map,
        })
    }
    fn sample(&self) -> Result<Sample> {
        let key = 0u32;
        let mut value = Sample::default();
        let attr = [
            self.map.as_raw_fd() as u64,
            (&key as *const u32) as u64,
            (&mut value as *mut Sample) as u64,
            0,
        ];
        bpf(1, &attr, "map lookup")?;
        Ok(value)
    }
}

fn main() -> Result<()> {
    if std::env::args().nth(1).as_deref() == Some("child") {
        if std::env::args().nth(2).as_deref() == Some("ready") {
            println!("ready");
        }
        let mut gate = [0u8];
        io::stdin().read_exact(&mut gate)?;
        if gate != [1] {
            return Err("gate closed".into());
        }
        return Err(Command::new("/bin/busybox").arg("true").exec().into());
    }
    match std::env::args().nth(1).as_deref() {
        Some("bus") => return bus_audit::run(),
        Some("sandbox") => return sandbox::run(),
        Some("batch") => return batch::run(),
        Some("sync") => return batch::sync(),
        _ => {}
    }
    if std::env::args().nth(1).as_deref() == Some("pilot") {
        return pilot::run();
    }
    let parent = Binding::snapshot(process::id())?;
    if parent.service != "dropbear" {
        return Err("expected Dropbear lab session".into());
    }
    // A real, distinct service directory is the negative control. Never
    // attach to it or send traffic to it.
    let other = fs::metadata("/sys/fs/cgroup/services/uhttpd/instance1")?.ino();
    if other == parent.id {
        return Err("ambiguous control".into());
    }
    let fork = Probe::open("fork", process::id(), "child_pid", 44)?;
    let mut child = Command::new(std::env::current_exe()?)
        .arg("child")
        .stdin(Stdio::piped())
        .spawn()?;
    let pid = child.id();
    // The child is blocked on its pipe. Capture its binding now. Waiting
    // until after exit to look up this PID risks attributing a reused PID.
    let binding = Binding::snapshot(pid)?;
    if binding.id != parent.id
        || binding.service != parent.service
        || binding.instance != parent.instance
    {
        return Err("child did not inherit controller service scope".into());
    }
    println!(
        "scope={}/{} id={} child={}:{} control=uhttpd:{}",
        binding.service, binding.instance, binding.id, pid, binding.start_ticks, other
    );
    let exec = Probe::open("exec", pid, "pid", 12)?;
    let exit = Probe::open("exit", pid, "pid", 24)?;
    let mut probes = [fork, exec, exit];
    child.stdin.take().unwrap().write_all(&[1])?;
    if !child.wait()?.success() {
        return Err("child failed".into());
    }
    for p in &mut probes {
        p.attachment.take();
    }
    if Binding::snapshot(process::id())? != parent {
        return Err("parent binding changed".into());
    }
    let mut last = 0;
    for (name, p) in ["fork", "exec", "exit"].into_iter().zip(&probes) {
        let s = p.sample()?;
        println!("{name}: {s:?}");
        if s.pid != pid || s.count != 1 || s.time_ns <= last {
            return Err(format!("unexpected {name} for child {pid}").into());
        }
        // At fork, s.pid is the new child but the helper runs on the parent.
        let actor = if name == "fork" { &parent } else { &binding };
        if !actor.matches(s.actor_tid, s.cgroup_id) || actor.matches(s.actor_tid, other) {
            return Err(format!("indeterminate {name} service attribution").into());
        }
        println!(
            "{name}: {}/{} ({})",
            actor.service,
            actor.instance,
            if name == "fork" { "parent" } else { "child" }
        );
        last = s.time_ns;
    }
    if !Command::new("/bin/busybox").arg("true").status()?.success() {
        return Err("control failed".into());
    }
    for p in probes {
        if p.sample()?.count != 1 {
            return Err("unexpected control event".into());
        }
    }
    println!("PASS: child {pid}, 3/3 events in order, detached control unchanged");
    Ok(())
}
