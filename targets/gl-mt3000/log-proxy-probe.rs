//! Read-only, fixed-request probe of the factory nginx ubus proxy's log API.
use std::{
    io::{self, Read, Write},
    os::unix::net::UnixStream,
    time::Duration,
};

fn main() -> io::Result<()> {
    const REQUEST: &[u8] = br#"{"object":"log","method":"read","params":{"lines":3,"oneshot":true}}"#;
    let mut socket = UnixStream::connect("/var/run/ngx-ubus-proxy.sock")?;
    socket.set_read_timeout(Some(Duration::from_secs(8)))?;
    socket.set_write_timeout(Some(Duration::from_secs(8)))?;
    writeln!(socket, "{}", REQUEST.len())?;
    socket.write_all(REQUEST)?;
    let mut response = Vec::new();
    socket.take(1_048_577).read_to_end(&mut response)?;
    if response.len() > 1_048_576 {
        return Err(io::Error::other("response too large"));
    }
    println!(
        "log_proxy_response_bytes={} json_shape={} res_field={} error_field={}",
        response.len(),
        response.starts_with(b"{"),
        response.windows(5).any(|part| part == b"\"res\""),
        response.windows(5).any(|part| part == b"\"err\"")
    );
    Ok(())
}
