//! Short, task-scoped observation windows for the temporary panel only.
//! No message payloads, credentials, paths or destination addresses are logged.
use super::{Probe, Result, Sample, bpf, ins, pair};
use std::{
    fs,
    net::{TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::fs::MetadataExt,
    },
    path::Path,
    process::Command,
    thread,
    time::{Duration, Instant},
};

fn event(name: &str, field: &str) -> Result<u64> {
    let path = format!("/sys/kernel/debug/tracing/events/syscalls/sys_enter_{name}");
    if !fs::read_to_string(format!("{path}/format"))?
        .replace('\t', "")
        .contains(field)
    {
        return Err("unexpected bus tracepoint layout".into());
    }
    Ok(fs::read_to_string(format!("{path}/id"))?.trim().parse()?)
}

// One task per attachment. Read the family first and sample only INET
// addresses. Store the count followed by the last sockaddr on that task.
fn address_code(tid: i32, offset: i16, map: i32, message: bool) -> Vec<u64> {
    let mut code = vec![
        ins(0xbf, 6, 1, 0, 0),
        ins(0x85, 0, 0, 0, 14),
        ins(0xbc, 0, 0, 0, 0),
        ins(0x55, 0, 0, -1, tid),
        ins(0x79, 7, 6, offset, 0),
        ins(0x15, 7, 0, -1, 0),
    ];
    if message {
        // ARM64 msghdr begins with msg_name and msg_namelen. No iovecs.
        code.extend([
            ins(0xbf, 1, 10, 0, 0),
            ins(0x07, 1, 0, 0, -16),
            ins(0xb7, 2, 0, 0, 12),
            ins(0xbf, 3, 7, 0, 0),
            ins(0x85, 0, 0, 0, 112),
            ins(0x55, 0, 0, -1, 0),
            ins(0x79, 7, 10, -16, 0),
            ins(0x15, 7, 0, -1, 0),
            ins(0x61, 8, 10, -8, 0),
        ]);
    } else {
        code.push(ins(0x61, 8, 6, offset + 8, 0));
    }
    code.extend([
        ins(0xa5, 8, 0, -1, 16),
        ins(0xbf, 1, 10, 0, 0),
        ins(0x07, 1, 0, 0, -8),
        ins(0xb7, 2, 0, 0, 2),
        ins(0xbf, 3, 7, 0, 0),
        ins(0x85, 0, 0, 0, 112),
        ins(0x55, 0, 0, -1, 0),
        ins(0x69, 9, 10, -8, 0),
        ins(0x15, 9, 0, 2, 2),
        ins(0x55, 9, 0, -1, 10),
        ins(0xa5, 8, 0, -1, 28),
        ins(0x62, 10, 0, -4, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
        ins(0x18, 1, 1, 0, map),
        0,
        ins(0x85, 0, 0, 0, 1),
        ins(0x15, 0, 0, -1, 0),
        ins(0xbf, 6, 0, 0, 0),
        ins(0xbf, 1, 6, 0, 0),
        ins(0x07, 1, 0, 0, 4),
        ins(0xb7, 2, 0, 0, 16),
        ins(0x15, 9, 0, 1, 2),
        ins(0xb7, 2, 0, 0, 28),
        ins(0xbf, 3, 7, 0, 0),
        ins(0x85, 0, 0, 0, 112),
        ins(0x55, 0, 0, -1, 0),
        ins(0x61, 1, 6, 0, 0),
        ins(0x07, 1, 0, 0, 1),
        ins(0x63, 6, 1, 0, 0),
        ins(0xb7, 0, 0, 0, 1),
        ins(0x95, 0, 0, 0, 0),
    ]);
    let done = code.len() - 2;
    for (i, word) in code.iter_mut().enumerate() {
        if (*word >> 16) as u16 == u16::MAX {
            *word = (*word & !0xffff0000) | (((done - i - 1) as u64) << 16)
        }
    }
    code
}
fn addresses(tid: u32, name: &str, field: &str, offset: i16) -> Result<Probe> {
    let fd = bpf(0, &[pair(2, 4), pair(32, 1), 0], "bus map")?;
    let map = unsafe { OwnedFd::from_raw_fd(fd) };
    let code = address_code(tid as i32, offset, map.as_raw_fd(), name == "sendmsg");
    Probe::attach(tid, event(name, field)?, map, &code)
}
fn connect(tid: u32) -> Result<Probe> {
    addresses(tid, "connect", "uservaddr;offset:24;size:8;", 24)
}
fn sendto(tid: u32) -> Result<Probe> {
    addresses(tid, "sendto", "addr;offset:48;size:8;", 48)
}
fn sendmsg(tid: u32) -> Result<Probe> {
    addresses(tid, "sendmsg", "msg;offset:24;size:8;", 24)
}
fn tcp_syn(tid: u32) -> Result<Probe> {
    let path = "/sys/kernel/debug/tracing/events/sock/inet_sock_set_state";
    let format = fs::read_to_string(format!("{path}/format"))?.replace('\t', "");
    if !format.contains("newstate;offset:20;size:4;")
        || !format.contains("protocol;offset:30;size:2;")
    {
        return Err("unexpected TCP tracepoint layout".into());
    }
    let id = fs::read_to_string(format!("{path}/id"))?.trim().parse()?;
    let fd = bpf(0, &[pair(2, 4), pair(32, 1), 0], "TCP counter")?;
    let map = unsafe { OwnedFd::from_raw_fd(fd) };
    let mut code = super::program(tid as i32, 20, map.as_raw_fd()).to_vec();
    // Only TCP (6) entering SYN_SENT (2). Leave perf delivery enabled.
    let skip = code.len() as i16 - 2;
    let mut filter = vec![
        ins(0x69, 2, 1, 30, 0),
        ins(0x55, 2, 0, skip + 2, 6),
        ins(0x61, 2, 1, 20, 0),
        ins(0x55, 2, 0, skip, 2),
    ];
    filter.append(&mut code);
    Probe::attach(tid, id, map, &filter)
}

fn destination(p: &Probe) -> Result<(u32, u16, u16)> {
    let Sample { time_ns, .. } = p.sample()?;
    Ok((
        time_ns as u32,
        (time_ns >> 32) as u16,
        u16::from_be((time_ns >> 48) as u16),
    ))
}
struct Watch {
    traffic: super::bus_traffic::Traffic,
    name: String,
    connect: Probe,
    send: Probe,
    message: Probe,
    syn: Probe,
    fork: Probe,
    tx: Probe,
    rx: Probe,
}
impl Watch {
    fn open(tid: u32, name: String) -> Result<Self> {
        Ok(Self {
            name,
            traffic: super::bus_traffic::Traffic::open(tid)?,
            connect: connect(tid)?,
            send: sendto(tid)?,
            message: sendmsg(tid)?,
            syn: tcp_syn(tid)?,
            fork: Probe::open("fork", tid, "child_pid", 44)?,
            tx: Probe::single(tid, event("sendmsg", "fd;offset:16;size:8;")?, 16)?,
            rx: Probe::single(tid, event("recvmsg", "fd;offset:16;size:8;")?, 16)?,
        })
    }
    fn sample_window(&self) -> Result<Counters> {
        let destinations = [
            destination(&self.connect)?,
            destination(&self.send)?,
            destination(&self.message)?,
        ];
        Ok(Counters {
            calls: [
                destinations[0].0,
                destinations[1].0,
                destinations[2].0,
                self.syn.sample()?.count,
                self.fork.sample()?.count,
                self.tx.sample()?.count,
                self.rx.sample()?.count,
            ],
            destinations: destinations.map(|(_, family, port)| (family, port)),
            bytes: self.traffic.counts()?,
        })
    }
}
fn control() -> Result<()> {
    let tid = std::process::id();
    let c = connect(tid)?;
    let s = sendto(tid)?;
    let msg = sendmsg(tid)?;
    let syn = tcp_syn(tid)?;
    let tcp = TcpListener::bind("127.0.0.1:0")?;
    let udp = UdpSocket::bind("[::1]:0")?;
    let _client = TcpStream::connect(tcp.local_addr()?)?;
    udp.send_to(b"x", udp.local_addr()?)?;
    // Empty addressed UDP message to a private IPv6 loopback receiver.
    let mut address = [0u8; 28];
    address[..2].copy_from_slice(&10u16.to_ne_bytes());
    address[2..4].copy_from_slice(&udp.local_addr()?.port().to_be_bytes());
    address[23] = 1;
    let header = [address.as_ptr() as usize, 28, 0, 0, 0, 0, 0];
    if unsafe { super::syscall(211, udp.as_raw_fd(), header.as_ptr(), 0usize) } != 0
        || destination(&msg)? != (1, 10, udp.local_addr()?.port())
        || syn.sample()?.count != 1
        || destination(&c)? != (1, 2, tcp.local_addr()?.port())
        || destination(&s)? != (1, 10, udp.local_addr()?.port())
    {
        return Err("bus trace control failed".into());
    }
    println!("bus_trace_control=tcp4_udp6_passed");
    Ok(())
}
pub fn run() -> Result<()> {
    let args: Vec<_> = std::env::args().collect();
    if args.len() != 3
        || fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
        || fs::read_to_string("/proc/sys/kernel/osrelease")?.trim() != "6.6.110"
    {
        return Err("unexpected bus trial".into());
    }
    let work = Path::new(&args[2]);
    let suffix = args[2]
        .strip_prefix("/tmp/cannotlah-webpath.")
        .ok_or("invalid trial path")?;
    let client = work.join("broker-probe");
    if suffix.len() != 6
        || !suffix.bytes().all(|b| b.is_ascii_alphanumeric())
        || !fs::symlink_metadata(work)?.is_dir()
        || !fs::symlink_metadata(&client)?.is_file()
    {
        return Err("invalid trial directory".into());
    }
    for path in [work, client.as_path()] {
        let meta = fs::symlink_metadata(path)?;
        if meta.uid() != 0 || meta.mode() & 0o022 != 0 {
            return Err("untrusted trial files".into());
        }
    }
    control()?;
    super::bus_traffic::control()?;
    let mut watches = Vec::new();
    for item in fs::read_dir("/proc")? {
        let item = item?;
        let Ok(pid) = item.file_name().to_string_lossy().parse::<u32>() else {
            continue;
        };
        let Ok(name) = fs::read_to_string(item.path().join("comm")) else {
            continue;
        };
        let service = match name.trim() {
            "netifd" | "ubusd" | "logd" | "rpcd" => name.trim(),
            "eco" => {
                let cmd = fs::read(item.path().join("cmdline"))?;
                match cmd.split(|&b| b == 0).nth(1) {
                    Some(b"/usr/sbin/gl-ngx-session") => "session",
                    Some(b"/usr/sbin/gl-repeater") => "repeater",
                    Some(b"/usr/bin/gl-dpi") => "dpi",
                    _ => continue,
                }
            }
            _ => continue,
        };
        if service == "ubusd"
            && fs::read_to_string(item.path().join("cgroup"))?.contains("cannotlah-webpath.")
        {
            continue;
        }
        watches.push(Watch::open(pid, service.into())?);
    }
    for name in ["session", "ubusd", "netifd"] {
        if !watches.iter().any(|w| w.name == name) {
            return Err("missing target service".into());
        }
    }
    let mut linux = Linux {
        watches: &watches,
        client: &client,
        work: &work,
        epoch: Instant::now(),
    };
    observe(
        &mut linux,
        super::bus_cases::CASES.iter().map(|case| case.0),
    )
}

#[derive(Default)]
struct Counters {
    calls: [u32; 7],
    destinations: [(u16, u16); 3],
    bytes: [u64; 6],
}
impl Counters {
    fn since(&self, old: &Self) -> Self {
        Self {
            calls: std::array::from_fn(|i| self.calls[i].wrapping_sub(old.calls[i])),
            bytes: std::array::from_fn(|i| self.bytes[i].wrapping_sub(old.bytes[i])),
            destinations: self.destinations,
        }
    }
}

trait Source {
    type Request;
    fn now(&self) -> Duration;
    fn sleep(&mut self, duration: Duration);
    fn start(&mut self, operation: &str) -> Result<Self::Request>;
    fn finish(&mut self, request: Self::Request, cancel: bool) -> Result<()>;
    fn snapshot(&mut self) -> Result<Vec<Counters>>;
    fn report(&mut self, op: &str, phase: &str, elapsed: Duration, delta: Vec<Counters>);
}

fn observe<'a>(source: &mut impl Source, operations: impl Iterator<Item = &'a str>) -> Result<()> {
    let mut previous = source.snapshot()?;
    let mut record = |source: &mut _, op: &str, phase: &str, elapsed: Duration| -> Result<()> {
        let current = Source::snapshot(source)?;
        let delta = current
            .iter()
            .zip(&previous)
            .map(|(now, old)| now.since(old))
            .collect();
        Source::report(source, op, phase, elapsed, delta);
        previous = current;
        Ok(())
    };
    for op in std::iter::once("idle").chain(operations) {
        println!("bus_request={op}");
        let start = source.now();
        let request = if op == "idle" {
            None
        } else {
            Some(source.start(op)?)
        };
        source.sleep(Duration::from_millis(200).saturating_sub(source.now() - start));
        let first = record(source, op, "immediate", source.now() - start);
        if let Some(request) = request {
            let result = source.finish(request, first.is_err());
            first?;
            result?;
        } else {
            first?;
        }
        source.sleep(Duration::from_millis(1800));
        record(source, op, "delayed", source.now() - start)?;
    }
    let tail = source.now();
    source.sleep(Duration::from_secs(5));
    record(source, "tail", "delayed", source.now() - tail)
}

struct Linux<'a> {
    watches: &'a [Watch],
    client: &'a Path,
    work: &'a Path,
    epoch: Instant,
}
impl Source for Linux<'_> {
    type Request = std::process::Child;
    fn now(&self) -> Duration {
        self.epoch.elapsed()
    }
    fn sleep(&mut self, duration: Duration) {
        thread::sleep(duration)
    }
    fn start(&mut self, operation: &str) -> Result<Self::Request> {
        Ok(Command::new(self.client)
            .arg(self.work.join("broker.sock"))
            .args(["60001", operation])
            .env_clear()
            .spawn()?)
    }
    fn finish(&mut self, mut child: Self::Request, cancel: bool) -> Result<()> {
        if cancel {
            let _ = child.kill();
        }
        if !child.wait()?.success() {
            return Err("bus audit request failed".into());
        }
        Ok(())
    }
    fn snapshot(&mut self) -> Result<Vec<Counters>> {
        self.watches.iter().map(Watch::sample_window).collect()
    }
    fn report(&mut self, operation: &str, phase: &str, elapsed: Duration, deltas: Vec<Counters>) {
        println!(
            "bus_window={operation} phase={phase} elapsed_ms={}",
            elapsed.as_millis()
        );
        for (watch, change) in self.watches.iter().zip(deltas) {
            let Counters {
                calls: delta,
                bytes,
                destinations,
            } = change;
            if bytes != [0; 6] {
                let [a, b, c, d, e, f] = bytes;
                println!(
                    "traffic={} tcp_tx={a} udp_tx={b} other_tx={c} tcp_rx={d} udp_rx={e} other_rx={f}",
                    watch.name
                );
            }
            let [ip, datagram, message, syn, forks, tx, rx] = delta;
            if delta != [0; 7] {
                println!(
                    "service={} ip_connect={ip} ip_sendto={datagram} ip_sendmsg={message} tcp_syn={syn} fork={forks} sendmsg={tx} recvmsg={rx}",
                    watch.name
                );
                for ((count, (family, port)), kind) in [ip, datagram, message]
                    .into_iter()
                    .zip(destinations)
                    .zip(["connect", "sendto", "sendmsg"])
                {
                    if count > 0 {
                        println!("last_{kind}_family={family} port={port}");
                    }
                }
            }
        }
    }
}

#[cfg(test)]
mod timeline {
    use super::*;
    #[derive(Default)]
    struct Script {
        ms: u64,
        rows: Vec<(String, String, u64, u64)>,
        fail_sample: bool,
        fail_client: bool,
        finished: Vec<bool>,
    }
    impl Source for Script {
        type Request = u64;
        fn now(&self) -> Duration {
            Duration::from_millis(self.ms)
        }
        fn sleep(&mut self, d: Duration) {
            self.ms += d.as_millis() as u64;
        }
        fn start(&mut self, op: &str) -> Result<u64> {
            Ok(self.ms + if op == "slow" { 3000 } else { 10 })
        }
        fn finish(&mut self, end: u64, cancel: bool) -> Result<()> {
            self.finished.push(cancel);
            if self.fail_client {
                return Err("failed".into());
            }
            self.ms = self.ms.max(end);
            Ok(())
        }
        fn snapshot(&mut self) -> Result<Vec<Counters>> {
            if self.fail_sample && self.ms == 2200 {
                return Err("counter".into());
            }
            Ok(vec![Counters {
                bytes: [u64::MAX.wrapping_add(self.ms); 6],
                ..Default::default()
            }])
        }
        fn report(&mut self, op: &str, phase: &str, d: Duration, delta: Vec<Counters>) {
            self.rows.push((
                op.into(),
                phase.into(),
                d.as_millis() as u64,
                delta[0].bytes[0],
            ))
        }
    }
    #[test]
    fn timeline_covers_idle_slow_fast_and_tail() {
        let mut s = Script::default();
        observe(&mut s, ["slow", "fast"].into_iter()).unwrap();
        assert_eq!(
            s.rows,
            [
                ("idle", "immediate", 200, 200),
                ("idle", "delayed", 2000, 1800),
                ("slow", "immediate", 200, 200),
                ("slow", "delayed", 4800, 4600),
                ("fast", "immediate", 200, 200),
                ("fast", "delayed", 2000, 1800),
                ("tail", "delayed", 5000, 5000)
            ]
            .map(|(a, b, c, d)| (a.to_owned(), b.to_owned(), c, d))
        );
        assert_eq!(s.finished, [false, false]);
    }
    #[test]
    fn failed_sample_cancels_and_failed_client_stops() {
        for fail_sample in [true, false] {
            let mut s = Script {
                fail_sample,
                fail_client: !fail_sample,
                ..Default::default()
            };
            assert!(observe(&mut s, ["fast", "slow"].into_iter()).is_err());
            assert_eq!(s.finished, [fail_sample]);
            assert_eq!(s.ms, 2200);
        }
    }
}
