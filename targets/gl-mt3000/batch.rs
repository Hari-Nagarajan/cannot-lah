//! Reuse one set of probes for each test. Limit which tasks can send records.
use super::{
    Binding, Probe, Result, Sample, bpf, ins, pair,
    pilot::{cpu_ns, key, peak_kib},
};
use std::{
    fs,
    io::{self, Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    process::{self, Command, Stdio},
    sync::mpsc::{TrySendError, sync_channel},
    thread,
    time::{Duration, Instant},
};

const BATCH: usize = 4;
const COUNT: usize = 12;
const KINDS: [&str; 3] = ["fork", "exec", "exit"];

pub fn sync() -> Result<()> {
    unsafe extern "C" {
        fn clock_gettime(clock: i32, t: *mut [i64; 2]) -> i32;
    }
    for _ in 0..12 {
        let mut line = String::new();
        io::stdin().read_line(&mut line)?;
        if line != "tick\n" {
            return Err("bad clock request".into());
        }
        let mut ts = [0i64; 2];
        // SAFETY: CLOCK_MONOTONIC uses the same time base as bpf_ktime_get_ns.
        if unsafe { clock_gettime(1, &mut ts) } != 0 {
            return Err(io::Error::last_os_error().into());
        }
        println!("{}", ts[0] * 1_000_000_000 + ts[1]);
    }
    Ok(())
}

// A lookup must succeed before any tracepoint field is read. Each task has
// a dedicated value. A single writer updates a slot until wait completes.
fn code(map: i32, offset: i16) -> [u64; 23] {
    [
        ins(0xbf, 6, 1, 0, 0), // context
        ins(0x85, 0, 0, 0, 14),
        ins(0xbc, 8, 0, 0, 0), // actor TID
        ins(0x63, 10, 8, -4, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
        ins(0x18, 1, 1, 0, map),
        0,
        ins(0x85, 0, 0, 0, 1),      // lookup by TID
        ins(0x15, 0, 0, 11, 0),     // miss -> return 1
        ins(0x61, 7, 6, offset, 0), // subject PID
        ins(0xbf, 6, 0, 0, 0),
        ins(0x85, 0, 0, 0, 5),
        ins(0x7b, 6, 0, 0, 0),
        ins(0x63, 6, 7, 8, 0),
        ins(0x85, 0, 0, 0, 80),
        ins(0x7b, 6, 0, 16, 0),
        ins(0x63, 6, 8, 24, 0),
        ins(0x61, 1, 6, 12, 0),
        ins(0x07, 1, 0, 0, 1),
        ins(0x63, 6, 1, 12, 0),
        ins(0xb7, 0, 0, 0, 1),
        ins(0x95, 0, 0, 0, 0),
    ]
}

impl Probe {
    fn reusable(event: &str, field: &str, offset: i16) -> Result<Self> {
        let id = Self::event_id(event, field, offset)?;
        let fd = bpf(
            0,
            &[
                pair(1, 4),
                pair(size_of::<Sample>() as u32, BATCH as u32),
                0,
            ],
            "hash create",
        )?;
        // SAFETY: successful MAP_CREATE gives a new owned fd.
        let map = unsafe { OwnedFd::from_raw_fd(fd) };
        Self::attach(process::id(), id, map, &code(fd, offset))
    }
    fn admit(&self, tid: u32) -> Result<()> {
        let blank = Sample::default();
        let attr = [
            self.map.as_raw_fd() as u64,
            std::ptr::from_ref(&tid) as u64,
            std::ptr::from_ref(&blank) as u64,
            1,
        ];
        bpf(2, &attr, "admit new test TID")?;
        Ok(())
    }
    fn take(&self, tid: u32) -> Result<Sample> {
        let mut sample = Sample::default();
        let attr = [
            self.map.as_raw_fd() as u64,
            std::ptr::from_ref(&tid) as u64,
            std::ptr::from_mut(&mut sample) as u64,
            0,
        ];
        bpf(21, &attr, "lookup and delete test TID")?;
        Ok(sample)
    }
}

fn attach() -> Result<[Probe; 3]> {
    Ok([
        Probe::reusable("fork", "child_pid", 44)?,
        Probe::reusable("exec", "pid", 12)?,
        Probe::reusable("exit", "pid", 24)?,
    ])
}

struct Record {
    index: usize,
    kind: &'static str,
    actor: String,
    subject: String,
    role: &'static str,
    time: u64,
}

impl Record {
    fn send(self, session: &str) -> io::Result<()> {
        let coverage = if self.role == "unknown" {
            "partial"
        } else {
            "observed"
        };
        writeln!(
            io::stdout(),
            r#"{{"schema_version":3,"device_id":"beryl-lab","session_id":"{session}","event_id":"{}-{}","monotonic_ns":{},"category":"process_lifecycle","process":"{}","subject_process":"{}","source":"sched_tracepoint","firmware":"4.9.0-op24","role_id":"{}","resource_class":"{}","outcome":"completed","coverage":"{coverage}"}}"#,
            self.index,
            self.kind,
            self.time,
            self.actor,
            self.subject,
            self.role,
            self.kind
        )
    }
}

fn trial(work: &str, armed: bool, round: u8, expected: &str) -> Result<()> {
    let parent = Binding::snapshot(process::id())?;
    if parent.service != expected || parent.instance != "instance1" {
        return Err("unexpected parent scope".into());
    }
    let ino = |service: &str| {
        fs::metadata(format!("/sys/fs/cgroup/services/{service}/instance1")).map(|m| m.ino())
    };
    let ssh = ino("dropbear")?;
    let lab = if expected == "cannotlah-lab" {
        Some(ino("cannotlah-lab")?)
    } else {
        None
    };
    if lab == Some(ssh) {
        return Err("ambiguous scopes".into());
    }
    let session = format!(
        "r{}-{}-{}-{}-{}-{}",
        parent.pid, parent.start_ticks, work, round, armed as u8, expected
    );
    let pressure = work == "pressure";
    let width = if matches!(work, "parallel" | "pressure") {
        BATCH
    } else {
        1
    };
    let (tx, rx) = sync_channel::<Record>(if pressure { 2 } else { 32 });
    let (release, gate) = sync_channel::<()>(1);
    let writer_session = session.clone();
    let writer =
        thread::Builder::new()
            .stack_size(128 * 1024)
            .spawn(move || -> io::Result<usize> {
                if pressure && gate.recv().is_err() {
                    return Ok(0);
                }
                let mut sent = 0;
                for record in rx {
                    record.send(&writer_session)?;
                    sent += 1;
                }
                Ok(sent)
            })?;
    let setup = Instant::now();
    let probes = armed.then(attach).transpose()?;
    let setup_ns = setup.elapsed().as_nanos();
    let mut witnesses = Vec::with_capacity(COUNT);
    let (mut hits, mut invalid, mut dropped) = (0u64, 0usize, 0usize);
    let cpu = cpu_ns()?;
    let start = Instant::now();
    if work == "idle" {
        thread::sleep(Duration::from_secs(3))
    } else {
        for first in (0..COUNT).step_by(width) {
            let mut group = Vec::with_capacity(width);
            for i in first..first + width {
                if let Some(p) = &probes {
                    p[0].admit(parent.pid)?;
                }
                let mut child = Command::new(std::env::current_exe()?)
                    .args(["child", "ready"])
                    .stdout(Stdio::piped())
                    .stdin(Stdio::piped())
                    .spawn()?;
                // spawn may return before the initial exec tracepoint fires.
                let mut ready = [0; 6];
                child
                    .stdout
                    .take()
                    .ok_or("missing acknowledgement")?
                    .read_exact(&mut ready)?;
                if &ready != b"ready\n" {
                    return Err("bad acknowledgement".into());
                }
                let pid = child.id();
                let fork = if let Some(p) = &probes {
                    let fork = p[0].take(parent.pid)?;
                    p[1].admit(pid)?;
                    p[2].admit(pid)?;
                    Some(fork)
                } else {
                    None
                };
                let binding = Binding::snapshot(pid)?;
                if binding.service != parent.service
                    || binding.id != parent.id
                    || binding.instance != parent.instance
                {
                    return Err("unconfirmed child scope".into());
                }
                group.push((i, child, binding, fork));
            }
            for (_, child, _, _) in &mut group {
                child.stdin.take().ok_or("missing gate")?.write_all(&[1])?;
            }
            for (i, mut child, binding, fork) in group {
                if !child.wait()?.success() {
                    return Err("child failed".into());
                }
                witnesses.push(format!(r#""{}""#, key(&binding)));
                if let (Some(p), Some(fork)) = (&probes, fork) {
                    let mut last = 0;
                    for (kind, s) in KINDS.into_iter().zip([
                        fork,
                        p[1].take(binding.pid)?,
                        p[2].take(binding.pid)?,
                    ]) {
                        hits += u64::from(s.count);
                        if s.count == 0 {
                            continue;
                        }
                        let actor = if kind == "fork" { &parent } else { &binding };
                        if s.count != 1
                            || s.pid != binding.pid
                            || s.actor_tid != actor.pid
                            || s.time_ns <= last
                        {
                            invalid += 1;
                            continue;
                        }
                        last = s.time_ns;
                        let role = if s.cgroup_id == ssh {
                            "dropbear"
                        } else if Some(s.cgroup_id) == lab {
                            // Preserve the published event v3 role across service renames.
                            "cannotlah-lab"
                        } else {
                            "unknown"
                        };
                        let record = Record {
                            index: i,
                            kind,
                            actor: key(actor),
                            subject: key(&binding),
                            role,
                            time: s.time_ns,
                        };
                        match tx.try_send(record) {
                            Ok(()) => {}
                            Err(TrySendError::Full(_)) => dropped += 1,
                            Err(TrySendError::Disconnected(_)) => {
                                return Err("writer disconnected".into());
                            }
                        }
                    }
                }
            }
            if work == "paced" {
                thread::sleep(Duration::from_millis(200))
            }
        }
    }
    drop(tx);
    if pressure {
        release.send(())?
    }
    let sent = writer.join().map_err(|_| "writer panic")??;
    let elapsed = start.elapsed().as_nanos();
    let cpu_time = cpu_ns()? - cpu;
    let peak = peak_kib()?;
    let stop = Instant::now();
    drop(probes);
    let detach_ns = stop.elapsed().as_nanos();
    if Binding::snapshot(parent.pid)? != parent
        || ino("dropbear")? != ssh
        || (lab.is_some() && lab != Some(ino("cannotlah-lab")?))
    {
        return Err("scope changed".into());
    }
    println!(
        r#"#{{"session":"{session}","workload":"{work}","armed":{armed},"round":{round},"role":"{expected}","parent":"{}","children":[{}],"wall_ns":{elapsed},"cpu_ns":{cpu_time},"setup_ns":{setup_ns},"detach_ns":{detach_ns},"peak_kib":{peak},"hits":{hits},"invalid":{invalid},"dropped":{dropped},"sent":{sent}}}"#,
        key(&parent),
        witnesses.join(",")
    );
    Ok(())
}

pub fn run() -> Result<()> {
    let mode = std::env::args().nth(2).ok_or("missing arm")?;
    match mode.as_str() {
        "forward" => {
            for round in 1..=3 {
                for armed in [round == 2, round != 2] {
                    let held = armed.then(attach).transpose()?;
                    println!("{round} {}", if armed { "on" } else { "off" });
                    let mut ack = String::new();
                    io::stdin().read_line(&mut ack)?;
                    if ack != "done\n" {
                        return Err("throughput test interrupted".into());
                    }
                    drop(held);
                }
            }
            Ok(())
        }
        "lab" => {
            let sink = std::env::current_exe()?.with_file_name("sink");
            let file = fs::OpenOptions::new().write(true).open(sink)?;
            unsafe extern "C" {
                fn dup2(old: i32, new: i32) -> i32;
            }
            // SAFETY: the lab FIFO replaces stdout only in the temporary worker.
            if unsafe { dup2(file.as_raw_fd(), 1) } < 0 {
                return Err(io::Error::last_os_error().into());
            }
            for r in 1..=3 {
                trial("parallel", true, r, "cannotlah-lab")?;
            }
            Ok(())
        }
        "main" => {
            for r in 1..=3 {
                for work in ["idle", "paced", "burst", "parallel"] {
                    for armed in [r == 2, r != 2] {
                        trial(work, armed, r, "dropbear")?;
                    }
                }
                trial("pressure", true, r, "dropbear")?;
            }
            Ok(())
        }
        _ => Err("unexpected mode".into()),
    }
}
