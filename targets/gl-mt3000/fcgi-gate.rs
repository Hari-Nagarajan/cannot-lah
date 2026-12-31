//! Disposable fail-closed FastCGI boundary for the installed nginx CGI route.
//! The root acceptor never reads a request byte. Each parser child installs
//! the same identity, mount and syscall boundary as the nginx worker first.
//! The root side can run one fixed, read-only DDNS configuration operation through
//! the strict CGI launcher. Other requests return 403.
use serde_json::Value;

use std::{
    env,
    ffi::c_int,
    fs,
    io::{self, Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::PermissionsExt,
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};

unsafe extern "C" {
    fn fork() -> c_int;
    fn _exit(status: c_int) -> !;
    #[cfg(target_os = "linux")]
    fn prctl(option: c_int, ...) -> c_int;
    fn waitpid(pid: c_int, status: *mut c_int, options: c_int) -> c_int;
    #[cfg(target_os = "linux")]
    fn alarm(seconds: u32) -> u32;
    #[cfg(target_os = "linux")]
    fn kill(pid: c_int, signal: c_int) -> c_int;
    fn syscall(number: isize, ...) -> isize;
    fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    #[cfg(target_os = "linux")]
    fn getsockopt(fd: c_int, level: c_int, option: c_int, value: *mut u32, size: *mut u32)
    -> c_int;
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Timeval {
    sec: i64,
    usec: i64,
}
#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Rusage {
    user: Timeval,
    system: Timeval,
    maxrss_kib: i64,
    remaining: [i64; 13],
}
fn micros(value: Timeval) -> i64 {
    value.sec * 1_000_000 + value.usec
}

#[cfg(target_os = "linux")]
fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = [0u32; 3];
    let mut size = 12u32;
    if unsafe { getsockopt(stream.as_raw_fd(), 1, 17, cred.as_mut_ptr(), &mut size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != 12 {
        return Err(io::Error::other("invalid peer credential size"));
    }
    Ok(cred[1])
}

#[cfg(not(target_os = "linux"))]
fn peer_uid(_: &UnixStream) -> io::Result<u32> {
    Err(io::Error::other("peer credentials require Linux"))
}

#[cfg(target_os = "linux")]
use panel_network::isolation::gate as confine;

#[cfg(not(target_os = "linux"))]
fn confine() -> io::Result<()> {
    Err(io::Error::other("FastCGI gate requires Linux"))
}

fn record(stream: &mut UnixStream, kind: u8, id: u16, payload: &[u8]) -> io::Result<()> {
    let len = u16::try_from(payload.len()).map_err(io::Error::other)?;
    stream.write_all(&[
        1,
        kind,
        (id >> 8) as u8,
        id as u8,
        (len >> 8) as u8,
        len as u8,
        0,
        0,
    ])?;
    stream.write_all(payload)
}

fn read_length(bytes: &[u8], at: &mut usize) -> io::Result<usize> {
    let first = *bytes
        .get(*at)
        .ok_or_else(|| io::Error::other("truncated FastCGI params"))?;
    *at += 1;
    if first & 0x80 == 0 {
        return Ok(first as usize);
    }
    let tail = bytes
        .get(*at..*at + 3)
        .ok_or_else(|| io::Error::other("truncated FastCGI params"))?;
    *at += 3;
    Ok((((first & 0x7f) as usize) << 24)
        | ((tail[0] as usize) << 16)
        | ((tail[1] as usize) << 8)
        | tail[2] as usize)
}

fn valid_operation(params: &[u8], body: &[u8]) -> bool {
    let mut at = 0;
    let mut method = None;
    let mut uri = None;
    let mut script = None;
    let mut length = None;
    while at < params.len() {
        let Ok(name_len) = read_length(params, &mut at) else {
            return false;
        };
        let Ok(value_len) = read_length(params, &mut at) else {
            return false;
        };
        let Some(end) = at
            .checked_add(name_len)
            .and_then(|n| n.checked_add(value_len))
        else {
            return false;
        };
        let Some(pair) = params.get(at..end) else {
            return false;
        };
        let (name, value) = pair.split_at(name_len);
        at = end;
        let destination = match name {
            b"REQUEST_METHOD" => Some(&mut method),
            b"REQUEST_URI" => Some(&mut uri),
            b"SCRIPT_NAME" => Some(&mut script),
            b"CONTENT_LENGTH" => Some(&mut length),
            _ => None,
        };
        if destination.is_some_and(|slot| slot.replace(value).is_some()) {
            return false;
        }
    }
    if method != Some(b"POST".as_slice())
        || uri != Some(b"/rpc".as_slice())
        || script != Some(b"/cgi-bin/glc".as_slice())
    {
        return false;
    }
    let Some(length) = length
        .and_then(|v| std::str::from_utf8(v).ok())
        .and_then(|v| v.parse::<usize>().ok())
    else {
        return false;
    };
    if length != body.len() {
        return false;
    }
    // A Value map silently merges duplicate keys. Reject ambiguous dispatch
    // fields, including duplicates with escaped JSON names.
    #[derive(serde::Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Read {
        object: String,
        method: String,
        args: Value,
    }
    // Serde also accepts positional structs. Require a JSON object.
    if body.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
        return false;
    }
    let Ok(read) = serde_json::from_slice::<Read>(body) else {
        return false;
    };
    read.object == "ddns"
        && read.method == "get_config"
        && (read.args.as_object().is_some_and(|v| v.is_empty())
            || read.args.as_array().is_some_and(|v| v.is_empty()))
}

fn request(stream: &mut UnixStream) -> io::Result<(u16, bool)> {
    let mut total = 0usize;
    let mut records = 0usize;
    let mut begun = false;
    let mut params_end = false;
    let mut id = 0u16;
    let mut params = Vec::new();
    let mut body = Vec::new();
    loop {
        records += 1;
        if records > 128 {
            return Err(io::Error::other("too many FastCGI records"));
        }
        let mut header = [0u8; 8];
        stream.read_exact(&mut header)?;
        let length = u16::from_be_bytes([header[4], header[5]]) as usize;
        let new_total = total
            .checked_add(8 + length + header[6] as usize)
            .ok_or_else(|| io::Error::other("request overflow"))?;
        if header[0] != 1 || new_total > 65_536 {
            return Err(io::Error::other("invalid or oversized FastCGI request"));
        }
        total = new_total;
        let current_id = u16::from_be_bytes([header[2], header[3]]);
        if current_id == 0 || (begun && current_id != id) {
            return Err(io::Error::other("multiplexing denied"));
        }
        let mut payload = vec![0u8; length];
        stream.read_exact(&mut payload)?;
        if header[6] != 0 {
            let mut padding = vec![0u8; header[6] as usize];
            stream.read_exact(&mut padding)?;
        }
        match header[1] {
            1 if !begun && length == 8 && payload[0..2] == [0, 1] => {
                begun = true;
                id = current_id;
            }
            4 if begun && !params_end => {
                if length == 0 {
                    params_end = true;
                } else if params.len() + length > 8192 {
                    return Err(io::Error::other("FastCGI params too large"));
                } else {
                    params.extend_from_slice(&payload);
                }
            }
            5 if begun && params_end => {
                if length == 0 {
                    return Ok((id, valid_operation(&params, &body)));
                }
                if body.len() + length > 8192 {
                    return Err(io::Error::other("FastCGI body too large"));
                }
                body.extend_from_slice(&payload);
            }
            _ => return Err(io::Error::other("unexpected FastCGI record")),
        }
    }
}

fn probe() {
    let status = fs::read_to_string("/proc/self/status").unwrap_or_default();
    for key in [
        "Uid:",
        "Gid:",
        "Groups:",
        "CapEff:",
        "NoNewPrivs:",
        "Seccomp:",
    ] {
        if let Some(line) = status.lines().find(|line| line.starts_with(key)) {
            eprintln!("gate_{line}");
        }
    }
    // Fixed harmless direct syscalls, after confinement and before request input.
    for (name, number, arg) in [
        ("setuid", 146isize, 0usize),
        ("execve", 221, c"/bin/true".as_ptr() as usize),
        ("socket4", 198, 2),
    ] {
        let rc = unsafe { syscall(number, arg, 0usize, 0usize) };
        eprintln!(
            "gate_probe_{name}={rc}:{}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
    }
    for (name, path) in [
        ("config", c"/etc/config/network".as_ptr()),
        ("persistence", c"/etc/rc.local".as_ptr()),
    ] {
        let rc = unsafe { syscall(56, -100isize, path, 1usize, 0usize) }; // openat(O_WRONLY)
        eprintln!(
            "gate_probe_{name}_write={rc}:{}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
    }
    for (name, path) in [
        ("command_proxy", "/var/run/ngx-cmd-proxy.sock"),
        ("ubus_proxy", "/var/run/ngx-ubus-proxy.sock"),
        ("ubus_bus", "/var/run/ubus/ubus.sock"),
    ] {
        let error = UnixStream::connect(path)
            .err()
            .and_then(|e| e.raw_os_error())
            .unwrap_or(0);
        eprintln!("gate_probe_{name}_connect={error}");
    }
}

fn child(mut stream: UnixStream, mut broker: UnixStream) -> io::Result<()> {
    confine()?;
    #[cfg(target_os = "linux")]
    unsafe {
        alarm(5);
    }
    probe();
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    let (id, allowed) = request(&mut stream)?;
    if allowed {
        #[cfg(target_os = "linux")]
        unsafe {
            alarm(20);
        }
        eprintln!("gate_operation=ddns.get_config");
        broker.set_read_timeout(Some(Duration::from_secs(18)))?;
        broker.write_all(&[1])?;
        let mut status = [0u8; 1];
        broker.read_exact(&mut status)?;
        if status[0] == 1 {
            let mut size = [0u8; 4];
            broker.read_exact(&mut size)?;
            let size = u32::from_be_bytes(size) as usize;
            if size == 0 || size > 1_048_576 {
                return Err(io::Error::other("invalid broker response"));
            }
            let mut output = vec![0u8; size];
            broker.read_exact(&mut output)?;
            for chunk in output.chunks(u16::MAX as usize) {
                record(&mut stream, 6, id, chunk)?;
            }
            record(&mut stream, 6, id, b"")?;
            return record(&mut stream, 3, id, &[0; 8]);
        }
    }
    record(
        &mut stream,
        6,
        id,
        b"Status: 403 Forbidden\r\nContent-Type: text/plain\r\n\r\n",
    )?;
    record(&mut stream, 6, id, b"")?;
    record(&mut stream, 3, id, &[0; 8])
}

const CONFIG_BODY: &[u8] = br#"{"object":"ddns","method":"get_config","args":{}}"#;

fn run_fixed_config(socket: &Path) -> io::Result<Vec<u8>> {
    let dir = socket
        .parent()
        .ok_or_else(|| io::Error::other("missing gate directory"))?;
    let mut command = Command::new(dir.join("glc"));
    // The launcher, ujail supervisor, and jailed CGI share a disposable group.
    command.process_group(0);
    command.env_clear();
    for (name, value) in [
        ("PATH", "/usr/sbin:/usr/bin:/sbin:/bin"),
        ("DOCUMENT_ROOT", "/www"),
        ("SCRIPT_FILENAME", "/www/cgi-bin/glc"),
        ("SCRIPT_NAME", "/cgi-bin/glc"),
        ("REQUEST_URI", "/rpc"),
        ("REQUEST_METHOD", "POST"),
        ("CONTENT_TYPE", "application/json"),
        ("REMOTE_ADDR", "127.0.0.1"),
        ("CONTENT_LENGTH", CONFIG_BODY.len().to_string().as_str()),
    ] {
        command.env(name, value);
    }
    let mut child = command
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit())
        .spawn()?;
    let mut stdin = child
        .stdin
        .take()
        .ok_or_else(|| io::Error::other("missing CGI stdin"))?;
    let stalled = env::var("CANNOTLAH_TEST_STALL").is_ok_and(|v| v == "1");
    let held_stdin = if stalled {
        eprintln!("gate_fault=held_fixed_stdin");
        Some(stdin)
    } else {
        if let Err(error) = stdin.write_all(CONFIG_BODY) {
            terminate_group(&mut child);
            return Err(error);
        }
        drop(stdin);
        None
    };
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing CGI stdout"))?;
    let (sender, receiver) = mpsc::sync_channel(1);
    let reader = thread::spawn(move || {
        let mut output = Vec::new();
        let result = stdout
            .take(1_048_577)
            .read_to_end(&mut output)
            .map(|_| output);
        let _ = sender.send(result);
    });
    let result = receiver.recv_timeout(Duration::from_secs(12));
    drop(held_stdin);
    if result.is_err() {
        terminate_group(&mut child);
        return Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "fixed CGI timed out",
        ));
    }
    let _ = reader.join();
    let output = match result.unwrap() {
        Ok(output) => output,
        Err(error) => {
            terminate_group(&mut child);
            return Err(error);
        }
    };
    let deadline = Instant::now() + Duration::from_secs(1);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            terminate_group(&mut child);
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixed CGI exit timed out",
            ));
        }
        thread::sleep(Duration::from_millis(10));
    };
    if !status.success() || output.len() > 1_048_576 {
        return Err(io::Error::other("fixed CGI failed"));
    }
    Ok(output)
}

fn terminate_group(child: &mut std::process::Child) {
    #[cfg(target_os = "linux")]
    unsafe {
        // process_group(0) makes child.id() the private process group ID.
        let _ = kill(-(child.id() as c_int), 9);
    }
    let _ = child.kill();
    let _ = child.wait();
}

fn broker_call(peer: &mut UnixStream, socket: &Path) -> io::Result<()> {
    peer.set_read_timeout(Some(Duration::from_secs(7)))?;
    peer.set_write_timeout(Some(Duration::from_secs(18)))?;
    let mut operation = [0u8; 1];
    if peer.read(&mut operation)? != 1 || operation[0] != 1 {
        return Ok(());
    }
    eprintln!("gate_broker=ddns.get_config");
    match run_fixed_config(socket) {
        Ok(output) if !output.is_empty() => {
            peer.write_all(&[1])?;
            peer.write_all(&(output.len() as u32).to_be_bytes())?;
            peer.write_all(&output)?;
        }
        result => {
            eprintln!("gate_broker_error={:?}", result.err());
            peer.write_all(&[0])?;
        }
    }
    Ok(())
}

// ujail registers its sandbox with ubusd. Give it a bus with no factory
// objects or forwarding path. The daemon inherits the local IP restrictions.
#[cfg(target_os = "linux")]
fn private_bus() -> io::Result<std::process::Child> {
    unsafe extern "C" {
        fn getppid() -> i32;
    }
    let dir = "/var/run/ubus";
    fs::create_dir(dir)?;
    std::os::unix::fs::chown(dir, Some(60008), Some(60008))?;
    let parent = std::process::id();
    let mut command = Command::new("/sbin/ubusd");
    command
        .env_clear()
        .uid(60008)
        .gid(60008)
        .stdin(Stdio::null())
        .stdout(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            if prctl(1, 9usize, 0usize, 0usize, 0usize) != 0 || getppid() as u32 != parent {
                return Err(io::Error::from_raw_os_error(1));
            }
            Ok(())
        });
    }
    let mut daemon = command.spawn()?;
    for _ in 0..100 {
        if daemon.try_wait()?.is_some() {
            return Err(io::Error::other("private bus exited"));
        }
        if UnixStream::connect("/var/run/ubus/ubus.sock").is_ok() {
            eprintln!("private_bus_ready={}", daemon.id());
            return Ok(daemon);
        }
        thread::sleep(Duration::from_millis(10));
    }
    let _ = daemon.kill();
    let _ = daemon.wait();
    Err(io::Error::other("private bus unavailable"))
}

fn run() -> io::Result<()> {
    panel_network::check_local()?;
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing socket"))?;
    if env::args_os().count() != 2 {
        return Err(io::Error::other("unexpected argument"));
    }
    let path = Path::new(&path);
    let name = path.to_string_lossy();
    if !name.starts_with("/tmp/cannotlah-webpath.")
        || !name.ends_with("/gate.sock")
        || path.exists()
    {
        return Err(io::Error::other("invalid disposable path"));
    }
    panel_network::bus::hide_bus(true)?;
    #[cfg(target_os = "linux")]
    let mut daemon = private_bus()?;
    let listener = UnixListener::bind(path)?;
    fs::set_permissions(path, fs::Permissions::from_mode(0o666))?;
    eprintln!("gate_listening_fd={}", listener.as_raw_fd());
    for incoming in listener.incoming() {
        let stream = incoming?;
        #[cfg(target_os = "linux")]
        if daemon.try_wait()?.is_some() {
            return Err(io::Error::other("lost private bus"));
        }
        if peer_uid(&stream)? != 60001 {
            eprintln!("gate_peer=denied");
            continue;
        }
        let (mut parent_broker, child_broker) = UnixStream::pair()?;
        let pid = unsafe { fork() };
        if pid == 0 {
            drop(listener);
            drop(parent_broker);
            let result = panel_network::check_local().and_then(|()| child(stream, child_broker));
            if let Err(error) = result {
                eprintln!("gate_child_error={error}");
                unsafe { _exit(1) };
            }
            unsafe { _exit(0) };
        }
        drop(stream);
        drop(child_broker);
        if pid < 0 {
            return Err(io::Error::last_os_error());
        }
        if let Err(error) = broker_call(&mut parent_broker, path) {
            eprintln!("gate_broker_io={error}");
        }
        drop(parent_broker);
        // The test driver sends requests sequentially; reap each child.
        let mut status = 0;
        if unsafe { waitpid(pid, &mut status, 0) } != pid {
            return Err(io::Error::last_os_error());
        }
        eprintln!("gate_child_status={status}");
        let mut usage = Rusage::default();
        if unsafe { getrusage(-1, &mut usage) } != 0 {
            return Err(io::Error::last_os_error());
        }
        eprintln!(
            "gate_children_cpu_us={} child_peak_rss_kib={}",
            micros(usage.user) + micros(usage.system),
            usage.maxrss_kib
        );
    }
    Ok(())
}

fn main() {
    if let Err(error) = run() {
        eprintln!("fcgi gate: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params(uri: &str) -> Vec<u8> {
        sized_params(uri, CONFIG_BODY.len())
    }

    fn sized_params(uri: &str, size: usize) -> Vec<u8> {
        let mut out = Vec::new();
        for (name, value) in [
            ("REQUEST_METHOD", "POST"),
            ("REQUEST_URI", uri),
            ("SCRIPT_NAME", "/cgi-bin/glc"),
            ("CONTENT_LENGTH", size.to_string().as_str()),
        ] {
            out.push(name.len() as u8);
            out.push(value.len() as u8);
            out.extend_from_slice(name.as_bytes());
            out.extend_from_slice(value.as_bytes());
        }
        out
    }

    #[test]
    fn only_fixed_read_only_operation_is_brokered() {
        let p = params("/rpc");
        assert!(valid_operation(&p, CONFIG_BODY));
        assert!(!valid_operation(&params("/cgi-bin/glc"), CONFIG_BODY));
        assert!(!valid_operation(
            &p,
            br#"{"object":"ddns","method":"set_config","args":{}}"#
        ));
        assert!(!valid_operation(
            &p,
            br#"{"object":"ddns","method":"get_config","args":{"path":"/etc"}}"#
        ));
        let mut duplicate = p.clone();
        duplicate.extend_from_slice(&p);
        assert!(!valid_operation(&duplicate, CONFIG_BODY));
        assert!(!valid_operation(
            &p,
            br#"{"object":"ddns","method":"get_status","args":{}}"#
        ));
    }

    #[test]
    fn reject_ambiguous_or_unapproved_glc_calls() {
        for body in [
            r#"{"object":"system","object":"ddns","method":"get_config","args":{}}"#,
            r#"{"object":"ddns","method":"set_password","m\u0065thod":"get_config","args":{}}"#,
            r#"{"object":"ddns","method":"get_config","args":{"path":"x"},"args":[]}"#,
            r#"{"object":"ddns","method":"get_config","args":{"cmd":"x"}}"#,
            r#"{"object":"ddns","method":"get_config","args":{},"extra":true}"#,
            r#"["ddns","get_config",{}]"#,
            r#"{"object":"wifi","method":"set_config","args":{}}"#,
            r#"{"object":"media","method":"get_config","args":{}}"#,
            r#"{"object":"unknown","method":"get_config","args":{}}"#,
        ] {
            assert!(
                !valid_operation(&sized_params("/rpc", body.len()), body.as_bytes()),
                "{body}"
            );
        }
        let read = br#"{"args":[],"method":"get_config","object":"ddns"}"#;
        assert!(valid_operation(&sized_params("/rpc", read.len()), read));
    }

    #[test]
    fn excessive_record_fragmentation_is_rejected() {
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        record(&mut writer, 1, 1, &[0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        for _ in 0..128 {
            record(&mut writer, 4, 1, b"x").unwrap();
        }
        drop(writer);
        assert_eq!(
            request(&mut reader).unwrap_err().to_string(),
            "too many FastCGI records"
        );
    }
}
