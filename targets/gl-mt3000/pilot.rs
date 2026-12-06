//! Fixed, serialized workloads. Stdout is exclusively the event stream.
//! Stderr carries a separate bounded reference and measurement record.
use super::{Binding, Probe, Result};
use std::{
    fs,
    io::Write,
    os::unix::fs::MetadataExt,
    process::{self, Command, Stdio},
    time::{Duration, Instant},
};

unsafe extern "C" {
    fn clock_gettime(clock: i32, time: *mut [i64; 2]) -> i32;
}

pub(super) fn cpu_ns() -> Result<u64> {
    let mut t = [0i64; 2];
    // SAFETY: Linux aarch64 timespec is two signed 64-bit words. Clock 2
    // measures this process across threads, excluding children.
    if unsafe { clock_gettime(2, &mut t) } != 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(t[0] as u64 * 1_000_000_000 + t[1] as u64)
}

struct Meter {
    wall: Instant,
    cpu: u64,
    busy: u64,
    total: u64,
}
impl Meter {
    fn read() -> Result<Self> {
        let stat = fs::read_to_string("/proc/stat")?;
        let ticks = stat
            .lines()
            .next()
            .ok_or("no cpu stats")?
            .split_whitespace()
            .skip(1)
            .take(8)
            .map(str::parse::<u64>)
            .collect::<std::result::Result<Vec<_>, _>>()?;
        if ticks.len() != 8 {
            return Err("incomplete cpu stats".into());
        }
        let total = ticks.iter().sum::<u64>();
        Ok(Self {
            wall: Instant::now(),
            cpu: cpu_ns()?,
            busy: total - ticks[3] - ticks[4],
            total,
        })
    }
}
pub(super) fn peak_kib() -> Result<u64> {
    let status = fs::read_to_string("/proc/self/status")?;
    let peak = status
        .lines()
        .find_map(|s| s.strip_prefix("VmHWM:"))
        .ok_or("missing VmHWM")?;
    Ok(peak
        .split_whitespace()
        .next()
        .ok_or("empty VmHWM")?
        .parse()?)
}

pub(super) fn key(b: &Binding) -> String {
    format!("{}:{}", b.pid, b.start_ticks)
}

pub fn run() -> Result<()> {
    let mut args = std::env::args().skip(2);
    let mode = args.next().ok_or("missing workload")?;
    let n = match mode.as_str() {
        "idle" => 1,
        "paced" | "burst" => 12,
        _ => return Err("invalid workload".into()),
    };
    let armed = match args.next().as_deref() {
        Some("on") => true,
        Some("off") => false,
        _ => return Err("invalid arm".into()),
    };
    let round: u8 = args.next().ok_or("missing trial")?.parse()?;
    if !(1..=3).contains(&round) {
        return Err("invalid trial".into());
    }
    let parent = Binding::snapshot(process::id())?;
    if parent.service != "dropbear" || parent.instance != "instance1" {
        return Err("unexpected scope".into());
    }
    // Resolve the BPF ID through directory metadata independently from the
    // reference binding read from /proc and cgroup.procs.
    let ino = |role: &str| -> Result<u64> {
        Ok(fs::metadata(format!("/sys/fs/cgroup/services/{role}/instance1"))?.ino())
    };
    let ssh = ino("dropbear")?;
    let http = ino("uhttpd")?;
    if ssh == http || ssh == 0 || http == 0 {
        return Err("ambiguous service IDs".into());
    }
    let session = format!(
        "pilot-{}-{}-{}",
        parent.pid,
        parent.start_ticks,
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)?
            .as_nanos()
    );
    let mut children = Vec::with_capacity(n);
    let mut hits = 0u64;
    let mut sent = 0usize;
    let mut invalid = 0usize;
    let mut start = Meter::read()?;
    let mut idle = None;
    for i in 0..n {
        let fork = armed
            .then(|| Probe::open("fork", parent.pid, "child_pid", 44))
            .transpose()?;
        let mut child = Command::new(std::env::current_exe()?)
            .arg("child")
            .stdin(Stdio::piped())
            .spawn()?;
        let pid = child.id();
        let binding = Binding::snapshot(pid)?;
        if binding.id != parent.id
            || binding.service != parent.service
            || binding.instance != parent.instance
        {
            return Err("workload reference changed".into());
        }
        let mut probes = if let Some(fork) = fork {
            Some([
                fork,
                Probe::open("exec", pid, "pid", 12)?,
                Probe::open("exit", pid, "pid", 24)?,
            ])
        } else {
            None
        };
        if mode == "idle" {
            start = Meter::read()?;
            std::thread::sleep(Duration::from_secs(3));
            idle = Some(Meter::read()?);
            // No deliberate events during this window. Detach before releasing.
            drop(probes.take());
        }
        child.stdin.take().ok_or("no gate")?.write_all(&[1])?;
        if !child.wait()?.success() {
            return Err("workload failed".into());
        }
        if mode != "idle" {
            children.push(format!(r#""{}""#, key(&binding)))
        }
        if let Some(mut probes) = probes {
            for p in &mut probes {
                p.attachment.take();
            }
            let mut last = 0;
            for (kind, probe) in ["fork", "exec", "exit"].into_iter().zip(probes) {
                let s = probe.sample()?;
                hits += u64::from(s.count);
                if s.count == 0 {
                    continue;
                }
                let actor = if kind == "fork" { &parent } else { &binding };
                if s.pid != pid || s.actor_tid != actor.pid || s.time_ns <= last || s.count != 1 {
                    invalid += 1;
                    continue;
                }
                last = s.time_ns;
                let (role, coverage) = if s.cgroup_id == ssh {
                    ("dropbear", "observed")
                } else if s.cgroup_id == http {
                    ("uhttpd", "observed")
                } else {
                    ("unknown", "partial")
                };
                // All interpolations are integers, numeric identities or fixed labels.
                println!(
                    r#"{{"schema_version":3,"device_id":"beryl-lab","session_id":"{session}","event_id":"{i}-{kind}","monotonic_ns":{},"category":"process_lifecycle","process":"{}","subject_process":"{}","source":"sched_tracepoint","firmware":"4.9.0-op24","role_id":"{role}","resource_class":"{kind}","outcome":"completed","coverage":"{coverage}"}}"#,
                    s.time_ns,
                    key(actor),
                    key(&binding)
                );
                sent += 1;
            }
        }
        if mode == "paced" {
            std::thread::sleep(Duration::from_millis(200))
        }
    }
    let end = match idle {
        Some(m) => m,
        None => Meter::read()?,
    };
    let peak = peak_kib()?;
    if Binding::snapshot(process::id())? != parent
        || ino("dropbear")? != ssh
        || ino("uhttpd")? != http
    {
        return Err("unstable scope".into());
    }
    let elapsed = end.wall.duration_since(start.wall).as_nanos();
    eprintln!(
        r#"{{"session":"{session}","workload":"{mode}","armed":{armed},"round":{round},"parent":"{}","children":[{}],"wall_ns":{elapsed},"cpu_ns":{},"busy_ticks":{},"total_ticks":{},"peak_kib":{peak},"hits":{hits},"invalid":{invalid},"sent":{sent}}}"#,
        key(&parent),
        children.join(","),
        end.cpu - start.cpu,
        end.busy.checked_sub(start.busy).ok_or("counter reset")?,
        end.total - start.total
    );
    Ok(())
}
