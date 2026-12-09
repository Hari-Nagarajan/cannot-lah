//! Fixed non-root, read-only negative client for the disposable ubus broker.
mod bus_cases;
use std::{
    env,
    ffi::c_void,
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    process::ExitCode,
    time::{Duration, Instant},
};

unsafe extern "C" {
    fn setgroups(count: usize, groups: *const c_void) -> i32;
    fn setgid(gid: u32) -> i32;
    fn setuid(uid: u32) -> i32;
    fn prctl(option: i32, ...) -> i32;
}

fn run() -> io::Result<()> {
    let path = env::args()
        .nth(1)
        .ok_or_else(|| io::Error::other("missing socket"))?;
    let uid: u32 = env::args()
        .nth(2)
        .ok_or_else(|| io::Error::other("missing peer uid"))?
        .parse()
        .map_err(|_| io::Error::other("invalid peer uid"))?;
    let mode = env::args().nth(3);
    let benchmark = mode.as_deref() == Some("bench");
    let audit = bus_cases::CASES
        .iter()
        .find(|case| Some(case.0) == mode.as_deref())
        .copied();
    if !matches!(uid, 65534 | 60001)
        || (!benchmark && audit.is_none() && env::args().count() != 3)
        || ((benchmark || audit.is_some()) && env::args().count() != 4)
        || !path.starts_with("/tmp/cannotlah-webpath.")
        || !path.ends_with("/broker.sock")
    {
        return Err(io::Error::other("unexpected socket"));
    }
    if unsafe { setgroups(0, std::ptr::null()) } != 0
        || unsafe { setgid(uid) } != 0
        || unsafe { setuid(uid) } != 0
        || unsafe { prctl(38, 1usize, 0usize, 0usize, 0usize) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    if let Some((_, object, method, params)) = audit {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let request = format!(r#"{{"object":"{object}","method":"{method}","params":{params}}}"#);
        write!(stream, "{}\n{}", request.len(), request)?;
        let mut response = Vec::new();
        stream.take(1048577).read_to_end(&mut response)?;
        let denied = response == br#"{"err":"denied"}"#;
        if denied != (mode.as_deref() == Some("denied"))
            || response.len() > 1048576
            || !response.starts_with(b"{")
        {
            return Err(io::Error::other("unexpected audit response"));
        }
        if !denied && !response.windows(5).any(|w| w == b"\"res\"") {
            println!("factory_reply=no_result");
        }
    } else if benchmark {
        let request = br#"{"object":"system","method":"info","params":{}}"#;
        let mut total = 0u128;
        let mut maximum = 0u128;
        for _ in 0..10 {
            let start = Instant::now();
            let mut stream = UnixStream::connect(&path)?;
            stream.set_read_timeout(Some(Duration::from_secs(3)))?;
            write!(stream, "{}\n", request.len())?;
            stream.write_all(request)?;
            let mut response = Vec::new();
            stream.take(1_048_577).read_to_end(&mut response)?;
            if response.is_empty() || response.len() > 1_048_576 || !response.starts_with(b"{") {
                return Err(io::Error::other("unexpected benchmark response"));
            }
            let elapsed = start.elapsed().as_micros();
            total += elapsed;
            maximum = maximum.max(elapsed);
        }
        println!("broker_10_info_mean_us={} max_us={maximum}", total / 10);
    } else {
        let mut stream = UnixStream::connect(path)?;
        stream.set_read_timeout(Some(Duration::from_secs(3)))?;
        let request = br#"{"object":"gl-session","method":"status","params":{}}"#;
        write!(stream, "{}\n", request.len())?;
        stream.write_all(request)?;
        let mut response = Vec::new();
        stream.take(256).read_to_end(&mut response)?;
        if response != br#"{"err":"denied"}"# {
            return Err(io::Error::other("unexpected broker decision"));
        }
        println!("nonroot_disallowed_readonly=denied");
    }
    Ok(())
}

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(error) => {
            eprintln!("broker probe: {error}");
            ExitCode::FAILURE
        }
    }
}
