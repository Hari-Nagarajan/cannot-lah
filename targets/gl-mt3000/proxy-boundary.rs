//! Fixed local stand-in for the firmware nginx command-proxy trust boundary.
use std::{
    env,
    ffi::c_void,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
    time::Duration,
};

unsafe extern "C" {
    fn setgroups(count: usize, groups: *const c_void) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let mut args = env::args().skip(1);
    let marker = args.next().ok_or("missing fixed marker")?;
    let mode = args.next().ok_or("missing mode")?;
    if args.next().is_some()
        || !marker.starts_with("/tmp/cannotlah-proxy.")
        || marker
            .bytes()
            .any(|c| !(c.is_ascii_alphanumeric() || b"/-._".contains(&c)))
        || !marker.ends_with(&format!("/{mode}-marker"))
        || !matches!(mode.as_str(), "root" | "nobody")
    {
        return Err("invalid fixed marker or mode".into());
    }
    if mode == "nobody" {
        if unsafe { setgroups(0, std::ptr::null()) } != 0
            || unsafe { setgid(65534) } != 0
            || unsafe { setuid(65534) } != 0
            || unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
        {
            return Err(io::Error::last_os_error().into());
        }
    }
    let mut stream = match UnixStream::connect("/var/run/ngx-cmd-proxy.sock") {
        Ok(stream) => stream,
        Err(e) => {
            println!(
                "mode={mode} connect_errno={}",
                e.raw_os_error().unwrap_or(-1)
            );
            return Ok(());
        }
    };
    stream.set_read_timeout(Some(Duration::from_secs(3)))?;
    stream.set_write_timeout(Some(Duration::from_secs(3)))?;
    let payload = format!(
        "{{\"args\":[\"/bin/busybox\",\"touch\",\"{marker}\"],\"timeout\":2,\"merge_stderr\":false}}"
    );
    write!(stream, "{}\n", payload.len())?;
    stream.write_all(payload.as_bytes())?;
    let mut response = Vec::new();
    // A bounded response is enough; never print its content.
    stream.take(4096).read_to_end(&mut response)?;
    println!(
        "mode={mode} connect_errno=0 response_bytes={}",
        response.len()
    );
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("proxy boundary: {e}");
            ExitCode::FAILURE
        }
    }
}
