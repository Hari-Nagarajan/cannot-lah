//! Disposable FastCGI CGI launcher for the installed GL-MT3000 `glc`.
//! It never reads request input. The child is jailed before it reads stdin.
use std::{
    env,
    ffi::c_void,
    fs::OpenOptions,
    io::{self, Read, Write},
    os::unix::process::ExitStatusExt,
    path::Path,
    process::{Command, ExitCode, Stdio},
    time::Instant,
};

unsafe extern "C" {
    fn setgroups(count: usize, groups: *const c_void) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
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

fn usage(who: i32) -> io::Result<Rusage> {
    let mut value = Rusage::default();
    if unsafe { getrusage(who, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

fn micros(value: Timeval) -> i64 {
    value.sec * 1_000_000 + value.usec
}

const CGI_VARS: &[&str] = &[
    "GATEWAY_INTERFACE",
    "REMOTE_HOST",
    "REMOTE_ADDR",
    "QUERY_STRING",
    "HTTP_USER_AGENT",
    "REMOTE_PORT",
    "HTTP_ACCEPT",
    "HTTP_HOST",
    "REQUEST_URI",
    "SERVER_SOFTWARE",
    "SERVER_PROTOCOL",
    "REDIRECT_STATUS",
    "REQUEST_METHOD",
    "SERVER_ADDR",
    "SERVER_PORT",
    "SERVER_NAME",
    "CONTENT_LENGTH",
    "CONTENT_TYPE",
    "HTTP_COOKIE",
    "HTTP_AUTHORIZATION",
    "HTTPS",
];
const EXEC_LOG: &[u8] = b"jail: exec-ing /www/cgi-bin/glc\n";
const UBUS_LOG: &[u8] = b"jail: ubus request failed\n";
const TAIL_BYTES: usize = 256;

fn exit_log_start(data: &[u8]) -> Option<usize> {
    let prefix = b"jail: jail (";
    let at = data.windows(prefix.len()).rposition(|w| w == prefix)?;
    let rest = &data[at + prefix.len()..];
    let end_pid = rest.iter().position(|b| !b.is_ascii_digit())?;
    if end_pid == 0 {
        return None;
    }
    let rest = rest.get(end_pid..)?;
    let suffix = b") exited with exit: ";
    if !rest.starts_with(suffix) {
        return None;
    }
    let digits = &rest[suffix.len()..];
    if digits.len() < 2
        || *digits.last()? != b'\n'
        || !digits[..digits.len() - 1].iter().all(u8::is_ascii_digit)
    {
        return None;
    }
    Some(at)
}

fn trim_logs(data: &mut Vec<u8>) {
    loop {
        if data.ends_with(UBUS_LOG) {
            data.truncate(data.len() - UBUS_LOG.len());
        } else if let Some(at) = exit_log_start(data) {
            data.truncate(at);
        } else {
            break;
        }
    }
}

fn forward(mut source: impl Read, mut target: impl Write) -> io::Result<()> {
    // ujail prints this one trusted line before the CGI's first header.
    let mut first = Vec::with_capacity(EXEC_LOG.len());
    while first.len() < EXEC_LOG.len() {
        let mut byte = [0];
        if source.read(&mut byte)? == 0 {
            break;
        }
        first.push(byte[0]);
        if byte[0] == b'\n' {
            break;
        }
    }
    let mut pending = if first == EXEC_LOG { Vec::new() } else { first };
    let mut buf = [0u8; 8192];
    loop {
        let read = source.read(&mut buf)?;
        if read == 0 {
            break;
        }
        pending.extend_from_slice(&buf[..read]);
        if pending.len() > TAIL_BYTES {
            let written = pending.len() - TAIL_BYTES;
            target.write_all(&pending[..written])?;
            pending.drain(..written);
        }
    }
    trim_logs(&mut pending);
    target.write_all(&pending)?;
    target.flush()
}

fn drop_privileges() -> io::Result<()> {
    // After spawning the fixed jail, the parent only relays its output.
    if unsafe { setgroups(0, std::ptr::null()) } != 0
        || unsafe { setgid(65534) } != 0
        || unsafe { setuid(65534) } != 0
        || unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn run() -> Result<i32, Box<dyn std::error::Error>> {
    let exe = env::current_exe()?;
    let dir = exe.parent().ok_or("missing launcher directory")?;
    if !dir.to_string_lossy().starts_with("/tmp/cannotlah-webpath.")
        || exe.file_name().and_then(|n| n.to_str()) != Some("glc")
    {
        return Err("launcher outside disposable test directory".into());
    }
    let policy = dir.join("policy.json");
    if !Path::new(&policy).is_file() {
        return Err("missing policy".into());
    }
    // Disposable completion witness, outside the child's mount view.
    let mut witness = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("invoked"))?;
    let mut metrics = OpenOptions::new()
        .create(true)
        .append(true)
        .open(dir.join("metrics"))?;
    let started = Instant::now();
    let mut command = Command::new("/sbin/ujail");
    command.args(["-E", "-n", "cannotlah-webpath", "-c"]);
    command.env_clear();
    command.env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin");
    command.env("DOCUMENT_ROOT", "/www");
    command.env("SCRIPT_FILENAME", "/www/cgi-bin/glc");
    command.env("SCRIPT_NAME", "/cgi-bin/glc");
    for name in CGI_VARS {
        if let Some(value) = env::var_os(name) {
            command.env(name, value);
            command.args(["-e", name]);
        }
    }
    command.args([
        "-e",
        "PATH",
        "-e",
        "DOCUMENT_ROOT",
        "-e",
        "SCRIPT_FILENAME",
        "-e",
        "SCRIPT_NAME",
    ]);
    command.args(["-o", "-U", "nobody", "-G", "nogroup", "-S"]);
    command.arg(policy);
    command.args([
        "-r",
        "/www/cgi-bin/glc",
        "-r",
        "/usr/lib/oui-httpd/rpc/ddns.so",
        "-r",
        "/etc/config/gl_ddns",
        "-r",
        "/proc/gl-hw-info/device_ddns",
        "-r",
        "/lib/libpreload-seccomp.so",
        "--",
        "/www/cgi-bin/glc",
    ]);
    command
        .stdin(Stdio::inherit())
        .stdout(Stdio::piped())
        .stderr(Stdio::inherit());
    let mut child = command.spawn()?;
    if let Err(e) = drop_privileges() {
        child.kill()?;
        child.wait()?;
        return Err(e.into());
    }
    let output = child.stdout.take().ok_or("missing child stdout")?;
    forward(output, io::stdout().lock())?;
    let status = child.wait()?;
    let code = status
        .code()
        .unwrap_or_else(|| 128 + status.signal().unwrap_or(0));
    writeln!(witness, "{code}")?;
    let self_usage = usage(0)?;
    let child_usage = usage(-1)?;
    writeln!(
        metrics,
        "{code},{},{},{},{},{}",
        started.elapsed().as_micros(),
        micros(self_usage.user) + micros(self_usage.system),
        self_usage.maxrss_kib,
        micros(child_usage.user) + micros(child_usage.system),
        child_usage.maxrss_kib,
    )?;
    Ok(code)
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => ExitCode::from(u8::try_from(code).unwrap_or(1)),
        Err(e) => {
            eprintln!("cgi launcher: {e}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn strips_only_fixed_ujail_lines() {
        let input = b"jail: exec-ing /www/cgi-bin/glc\nStatus: 403 Forbidden\r\n\r\nno\njail: jail (123) exited with exit: 0\njail: ubus request failed\n";
        let mut output = Vec::new();
        forward(&input[..], &mut output).unwrap();
        assert_eq!(output, b"Status: 403 Forbidden\r\n\r\nno\n");
    }
    #[test]
    fn preserves_arbitrary_response_bytes() {
        let input = b"Status: 200 OK\r\n\r\nabc\0\xff";
        let mut output = Vec::new();
        forward(&input[..], &mut output).unwrap();
        assert_eq!(output, input);
    }
}
