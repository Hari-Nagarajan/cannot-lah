//! Authenticated smoke test for the disposable panel and authorized router.
//! Reads a test-device password from stdin and never prints it or the SID.
mod lab;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use std::env;
use std::fs::File;
use std::io::{self, Read, Write};
use std::net::TcpStream;
use std::process::{Command, Stdio};
use std::time::Duration;

const TRIAL: &str = "http://127.0.0.1:18086";
const TLS_TRIAL: &str = "https://127.0.0.1:18087";
fn router() -> io::Result<std::net::Ipv4Addr> {
    lab::setting("CANNOTLAH_ROUTER")
        .ok()
        .and_then(|value| value.parse::<std::net::Ipv4Addr>().ok())
        .filter(|address| address.is_private())
        .ok_or_else(|| invalid("Set CANNOTLAH_ROUTER to a private IPv4 address"))
}

pub fn panel_url() -> io::Result<String> {
    Ok(format!("http://{}", router()?))
}

fn invalid(message: &'static str) -> io::Error {
    io::Error::other(message)
}

fn changed_paths(a: &Value, b: &Value, path: &str, depth: usize, out: &mut Vec<String>) {
    if a == b || out.len() >= 20 {
        return;
    }
    if depth >= 5 {
        out.push(path.to_owned());
        return;
    }
    match (a, b) {
        (Value::Object(left), Value::Object(right)) => {
            for key in left.keys().chain(right.keys()).collect::<BTreeSet<_>>() {
                changed_paths(
                    left.get(key).unwrap_or(&Value::Null),
                    right.get(key).unwrap_or(&Value::Null),
                    &format!("{path}.{key}"),
                    depth + 1,
                    out,
                );
            }
        }
        (Value::Array(left), Value::Array(right)) if left.len() == right.len() => {
            for (index, (x, y)) in left.iter().zip(right).enumerate() {
                changed_paths(x, y, &format!("{path}[{index}]"), depth + 1, out);
            }
        }
        _ => out.push(path.to_owned()),
    }
}

fn value_shape(value: &Value) -> String {
    match value {
        Value::Null => "null".to_owned(),
        Value::Bool(_) => "bool".to_owned(),
        Value::Number(_) => "number".to_owned(),
        Value::String(s) => format!("string:len={}", s.len()),
        Value::Array(a) => format!("array:len={}", a.len()),
        Value::Object(o) => format!("object:len={}", o.len()),
    }
}

pub(crate) fn rpc(base: &str, id: u32, method: &str, params: Value) -> io::Result<Value> {
    let (status, response) = rpc_response(base, id, method, params)?;
    if status >= 400 {
        return Err(invalid("panel RPC failed"));
    }
    if response.get("error").is_some() {
        return Err(invalid("panel rejected RPC"));
    }
    Ok(response.get("result").cloned().unwrap_or(Value::Null))
}

pub(crate) fn rpc_response(
    base: &str,
    id: u32,
    method: &str,
    params: Value,
) -> io::Result<(u16, Value)> {
    let timeout = if matches!(
        params.get(2).and_then(Value::as_str),
        Some("check_firmware_local" | "upgrade_local")
    ) {
        "145"
    } else {
        "10"
    };
    let body = serde_json::to_vec(&json!({
        "jsonrpc": "2.0", "id": id, "method": method, "params": params
    }))?;
    let url = format!("{base}/rpc");
    let mut command = Command::new("curl");
    if base == TLS_TRIAL {
        command.arg("--insecure"); // disposable one-day localhost certificate
    }
    let mut child = command
        .args([
            "--silent",
            "--show-error",
            "--write-out",
            "%{http_code}",
            "--max-time",
            timeout,
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| invalid("curl stdin unavailable"))?
        .write_all(&body)?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(invalid("panel RPC failed"));
    }
    let (body, code) = output.stdout.split_at(
        output
            .stdout
            .len()
            .checked_sub(3)
            .ok_or_else(|| invalid("missing status"))?,
    );
    let status = std::str::from_utf8(code)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| invalid("bad status"))?;
    if status >= 400 {
        return Ok((status, Value::Null));
    }
    Ok((status, serde_json::from_slice(body)?))
}

fn uhttpd_rpc(
    base: &str,
    id: u32,
    sid: &str,
    object: &str,
    method: &str,
    args: Value,
) -> io::Result<Value> {
    let body = serde_json::to_vec(&json!({
        "jsonrpc":"2.0", "id":id, "method":"call",
        "params":[sid, object, method, args]
    }))?;
    let url = format!("{base}/ubus");
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "5",
            "-H",
            "Content-Type: application/json",
            "--data-binary",
            "@-",
            &url,
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| invalid("uHTTPd curl stdin unavailable"))?
        .write_all(&body)?;
    let output = child.wait_with_output()?;
    if !output.status.success() || output.stdout.len() > 16384 {
        return Err(invalid("uHTTPd ubus request failed"));
    }
    let response: Value = serde_json::from_slice(&output.stdout)?;
    let result = response
        .get("result")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("uHTTPd ubus result missing"))?;
    if result.len() != 2 || result[0].as_u64() != Some(0) {
        return Err(invalid("uHTTPd ubus call rejected"));
    }
    Ok(result[1].clone())
}

fn uhttpd_auth_baseline(password: &str) -> io::Result<()> {
    let login = uhttpd_rpc(
        &format!("{}:8080", panel_url()?),
        1,
        "00000000000000000000000000000000",
        "session",
        "login",
        json!({"username":"root","password":password}),
    )?;
    let sid = login
        .get("ubus_rpc_session")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("uHTTPd login did not return a session"))?;
    if sid.len() != 32 || !sid.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(invalid("uHTTPd returned an invalid session"));
    }
    let board = uhttpd_rpc(
        &format!("{}:8080", panel_url()?),
        2,
        sid,
        "system",
        "board",
        json!({}),
    )?;
    if board.get("board_name").and_then(Value::as_str) != Some("glinet,mt3000-snand")
        || board.get("model").and_then(Value::as_str) != Some("GL.iNet GL-MT3000")
    {
        return Err(invalid("uHTTPd board response changed"));
    }
    println!("uhttpd_authenticated_login=passed board_read=passed");
    Ok(())
}

fn required_str<'a>(object: &'a Value, key: &str) -> io::Result<&'a str> {
    object
        .get(key)
        .and_then(Value::as_str)
        .ok_or_else(|| invalid("missing expected RPC field"))
}

pub(crate) fn login(base: &str, password: &str) -> io::Result<String> {
    let challenge = rpc(base, 1, "challenge", json!({"username":"root"}))?;
    let salt = required_str(&challenge, "salt")?;
    let nonce = required_str(&challenge, "nonce")?;
    if challenge.get("alg").and_then(Value::as_u64) != Some(1)
        || required_str(&challenge, "hash-method")? != "sha256"
        || salt.len() != 8
        || !salt
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"./".contains(&b))
        || nonce.len() != 32
        || !nonce.bytes().all(|b| b.is_ascii_alphanumeric())
    {
        return Err(invalid("unexpected login challenge"));
    }
    let mut crypt = Command::new("openssl")
        .args(["passwd", "-1", "-salt", salt, "-stdin"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    crypt
        .stdin
        .take()
        .ok_or_else(|| invalid("openssl stdin unavailable"))?
        .write_all(format!("{password}\n").as_bytes())?;
    let crypt_output = crypt.wait_with_output()?;
    if !crypt_output.status.success() {
        return Err(invalid("MD5-crypt calculation failed"));
    }
    let crypt_value =
        String::from_utf8(crypt_output.stdout).map_err(|_| invalid("invalid MD5-crypt output"))?;
    let digest = Sha256::digest(format!("root:{}:{nonce}", crypt_value.trim()).as_bytes());
    let hash = digest
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let login = rpc(base, 2, "login", json!({"username":"root","hash":hash}))?;
    let sid = required_str(&login, "sid")?;
    if !(16..=128).contains(&sid.len())
        || !sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(invalid("invalid session identifier"));
    }
    Ok(sid.to_owned())
}

fn ws_connect(sid: &str) -> io::Result<TcpStream> {
    let mut stream = TcpStream::connect("127.0.0.1:18086")?;
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    write!(
        stream,
        "GET /ws?sid={sid} HTTP/1.1\r\nHost: 127.0.0.1:18086\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\r\n"
    )?;
    let mut header = Vec::new();
    while !header.ends_with(b"\r\n\r\n") && header.len() < 4096 {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        header.push(byte[0]);
    }
    if !header.starts_with(b"HTTP/1.1 101 ") {
        let status = header
            .split(|byte| *byte == b'\r')
            .next()
            .unwrap_or_default();
        eprintln!("ws_handshake_status={}", String::from_utf8_lossy(status));
        return Err(invalid("WebSocket handshake denied"));
    }
    Ok(stream)
}

fn ws_send(stream: &mut TcpStream, value: Value) -> io::Result<()> {
    let payload = serde_json::to_vec(&value)?;
    if payload.len() >= 126 {
        return Err(invalid("WebSocket test payload too large"));
    }
    let mask = [1u8, 2, 3, 4];
    let mut frame = vec![0x81, 0x80 | payload.len() as u8];
    frame.extend_from_slice(&mask);
    frame.extend(payload.iter().enumerate().map(|(i, b)| b ^ mask[i % 4]));
    stream.write_all(&frame)
}

fn ws_frame(stream: &mut TcpStream) -> io::Result<(u8, Vec<u8>)> {
    let mut header = [0; 2];
    stream.read_exact(&mut header)?;
    if header[1] & 0x80 != 0 {
        return Err(invalid("server WebSocket frame is masked"));
    }
    let length = match header[1] & 0x7f {
        n @ 0..=125 => usize::from(n),
        126 => {
            let mut bytes = [0; 2];
            stream.read_exact(&mut bytes)?;
            usize::from(u16::from_be_bytes(bytes))
        }
        _ => return Err(invalid("unexpected WebSocket frame size")),
    };
    if length > 65535 {
        return Err(invalid("WebSocket response too large"));
    }
    let mut payload = vec![0; length];
    stream.read_exact(&mut payload)?;
    Ok((header[0] & 0x0f, payload))
}

fn ws_smoke(sid: &str) -> io::Result<()> {
    let mut stream = ws_connect(sid)?;
    ws_send(
        &mut stream,
        json!({"cmd":"subscribe","name":"repeater.status"}),
    )?;
    let (kind, body) = ws_frame(&mut stream)?;
    let result: Value = serde_json::from_slice(&body)?;
    if kind != 1
        || result.get("name").and_then(Value::as_str) != Some("repeater.status")
        || !result.get("data").is_some_and(Value::is_object)
    {
        return Err(invalid("repeater WebSocket status missing"));
    }
    let mut denied = ws_connect(sid)?;
    ws_send(
        &mut denied,
        json!({"cmd":"subscribe","name":"cloud.status"}),
    )?;
    let (kind, body) = ws_frame(&mut denied)?;
    if kind != 8 || body.get(0..2) != Some(&1008u16.to_be_bytes()) {
        return Err(invalid("unapproved WebSocket subscription was not denied"));
    }
    println!("ws_repeater_initial_status=yes unapproved_subscription=denied");
    Ok(())
}

fn download(form: &str) -> io::Result<(u16, Vec<u8>)> {
    let mut child = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "10",
            "-H",
            "Content-Type: application/x-www-form-urlencoded",
            "--data-binary",
            "@-",
            "--write-out",
            "\nCANNOTLAH_STATUS:%{http_code}",
            "http://127.0.0.1:18086/download",
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    child
        .stdin
        .take()
        .ok_or_else(|| invalid("download curl stdin unavailable"))?
        .write_all(form.as_bytes())?;
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(invalid("download request failed"));
    }
    let marker = b"\nCANNOTLAH_STATUS:";
    let at = output
        .stdout
        .windows(marker.len())
        .rposition(|window| window == marker)
        .ok_or_else(|| invalid("download status missing"))?;
    let code = std::str::from_utf8(&output.stdout[at + marker.len()..])
        .map_err(io::Error::other)?
        .parse::<u16>()
        .map_err(io::Error::other)?;
    Ok((code, output.stdout[..at].to_vec()))
}

fn download_smoke(sid: &str) -> io::Result<()> {
    let valid = format!("path=%2Ftmp%2Flogread.tar&sid={sid}&filename=logread.tar");
    let (status, body) = download(&valid)?;
    if status != 200 || body != b"cannotlah log bundle stand-in\n" {
        return Err(invalid("fixed log download failed"));
    }
    for (label, form, expected) in [
        (
            "forged_session",
            "path=%2Ftmp%2Flogread.tar&sid=0123456789abcdef".to_owned(),
            401,
        ),
        (
            "other_path",
            format!("path=%2Fetc%2Fconfig%2Fnetwork&sid={sid}"),
            403,
        ),
        (
            "delete",
            format!("path=%2Ftmp%2Flogread.tar&sid={sid}&delete=1"),
            403,
        ),
        (
            "filename_header",
            format!("path=%2Ftmp%2Flogread.tar&sid={sid}&filename=bad%0d%0aX-Test"),
            403,
        ),
    ] {
        let (status, _) = download(&form)?;
        if status != expected {
            return Err(invalid("download rejection mismatch"));
        }
        println!("download_{label}_http={status}");
    }
    if download(&valid)? != (200, b"cannotlah log bundle stand-in\n".to_vec()) {
        return Err(invalid("fixed log download changed after denied requests"));
    }
    println!("download_fixed_standin=yes unchanged_after_denials=yes");
    Ok(())
}

fn field_keys(value: &Value, field: &str) -> BTreeSet<String> {
    value
        .get(field)
        .and_then(Value::as_object)
        .map(|map| map.keys().cloned().collect())
        .unwrap_or_default()
}

fn array_names(value: &Value, field: &str) -> Vec<String> {
    value
        .get(field)
        .and_then(Value::as_array)
        .map(|entries| {
            entries
                .iter()
                .filter_map(|entry| entry.get("name").and_then(Value::as_str))
                .map(str::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

fn live_language_smoke(password: &str, leave_changed: bool) -> io::Result<()> {
    let trial_sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        30,
        "call",
        json!([normal_sid, "ui", "get_lang", {}]),
    )?;
    let original = required_str(&before, "lang")?.to_owned();
    let alternate = if original == "de" { "en" } else { "de" };
    let changed = rpc(
        TRIAL,
        31,
        "call",
        json!([trial_sid, "ui", "set_lang", {"lang":alternate}]),
    )?;
    let observed = rpc(
        &panel_url()?,
        32,
        "call",
        json!([normal_sid, "ui", "get_lang", {}]),
    );
    if leave_changed {
        if required_str(&changed, "lang")? != alternate
            || required_str(&observed?, "lang")? != alternate
        {
            return Err(invalid("live language change was not visible"));
        }
        println!("live_language_change=yes awaiting_trial_cleanup=yes");
        return Ok(());
    }
    // Attempt restoration even if the normal-panel readback failed.
    let restored = rpc(
        TRIAL,
        33,
        "call",
        json!([trial_sid, "ui", "set_lang", {"lang":original}]),
    );
    let after = rpc(
        &panel_url()?,
        34,
        "call",
        json!([normal_sid, "ui", "get_lang", {}]),
    );
    if required_str(&changed, "lang")? != alternate
        || required_str(&observed?, "lang")? != alternate
        || required_str(&restored?, "lang")? != original
        || required_str(&after?, "lang")? != original
    {
        return Err(invalid("live language write/readback or restore mismatch"));
    }
    println!("live_language_change=yes normal_panel_readback=yes restored=yes");
    Ok(())
}

fn operational_language_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        200,
        "call",
        json!([sid, "ui", "get_lang", {}]),
    )?;
    let original = required_str(&before, "lang")?.to_owned();
    let alternate = if original == "de" { "en" } else { "de" };
    if rpc(
        &panel_url()?,
        201,
        "call",
        json!(["0123456789abcdef", "ui", "set_lang", {"lang":alternate}]),
    )
    .is_ok()
    {
        return Err(invalid("forged operational language session accepted"));
    }
    let denied_after = rpc(
        &panel_url()?,
        202,
        "call",
        json!([sid, "ui", "get_lang", {}]),
    )?;
    if denied_after != before {
        return Err(invalid(
            "forged operational language request changed config",
        ));
    }
    let changed = rpc(
        &panel_url()?,
        203,
        "call",
        json!([sid, "ui", "set_lang", {"lang":alternate}]),
    )?;
    let observed = rpc(
        &panel_url()?,
        204,
        "call",
        json!([sid, "ui", "get_lang", {}]),
    );
    let protected = rpc(
        &panel_url()?,
        205,
        "call",
        json!([sid, "dns", "get_config", {}]),
    );
    let restored = rpc(
        &panel_url()?,
        206,
        "call",
        json!([sid, "ui", "set_lang", {"lang":original}]),
    );
    let after = rpc(
        &panel_url()?,
        207,
        "call",
        json!([sid, "ui", "get_lang", {}]),
    );
    let changed_ok = required_str(&changed, "lang")? == alternate;
    let observed_ok = observed
        .as_ref()
        .ok()
        .and_then(|v| v.get("lang").and_then(Value::as_str))
        == Some(alternate);
    let protected_ok = protected.as_ref().is_ok_and(Value::is_object);
    let restored_ok = restored
        .as_ref()
        .ok()
        .and_then(|v| v.get("lang").and_then(Value::as_str))
        == Some(original.as_str());
    let after_ok = after
        .as_ref()
        .ok()
        .and_then(|v| v.get("lang").and_then(Value::as_str))
        == Some(original.as_str());
    if !(changed_ok && observed_ok && protected_ok && restored_ok && after_ok) {
        eprintln!(
            "operational_language_steps changed={changed_ok} observed={observed_ok} protected={protected_ok} restored={restored_ok} after={after_ok}"
        );
        return Err(invalid(
            "operational language or session continuity mismatch",
        ));
    }
    println!(
        "operational_language_forged=denied_no_change change=visible same_session_protected_read=passed restored=yes"
    );
    Ok(())
}

fn wifi_readonly_smoke(password: &str) -> io::Result<()> {
    let trial_sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    let trial = rpc(
        TRIAL,
        81,
        "call",
        json!([trial_sid, "wifi", "get_config", {}]),
    )?;
    let normal = rpc(
        &panel_url()?,
        82,
        "call",
        json!([normal_sid, "wifi", "get_config", {}]),
    )?;
    if !trial.is_object() || !normal.is_object() {
        return Err(invalid("Wi-Fi config response was not an object"));
    }
    let mut differences = Vec::new();
    changed_paths(&trial, &normal, "response", 0, &mut differences);
    println!(
        "wifi_get_config=accepted matches_factory={} differing_paths_count={}",
        trial == normal,
        differences.len()
    );
    println!("wifi_differing_paths={}", differences.join(","));
    for radio in 0..2 {
        let trial_radio = &trial["res"][radio];
        let normal_radio = &normal["res"][radio];
        println!(
            "wifi_radio_{radio}_channels trial={} factory={} secondary_init trial={} factory={}",
            value_shape(&trial_radio["channels"]),
            value_shape(&normal_radio["channels"]),
            value_shape(&trial_radio["ifaces"][1]["init"]),
            value_shape(&normal_radio["ifaces"][1]["init"]),
        );
    }
    Ok(())
}

fn cable_readonly_smoke(password: &str) -> io::Result<()> {
    let trial_sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    let trial = rpc(
        TRIAL,
        83,
        "call",
        json!([trial_sid, "cable", "get_ports_config", {}]),
    )?;
    let normal = rpc(
        &panel_url()?,
        84,
        "call",
        json!([normal_sid, "cable", "get_ports_config", {}]),
    )?;
    let mut differences = Vec::new();
    changed_paths(&trial, &normal, "response", 0, &mut differences);
    println!(
        "cable_get_ports_config=accepted matches_factory={} differing_paths_count={}",
        trial == normal,
        differences.len()
    );
    println!("cable_differing_paths={}", differences.join(","));
    Ok(())
}

fn operational_home_readonly_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let cable = rpc(
        &panel_url()?,
        85,
        "call",
        json!([sid, "cable", "get_ports_config", {}]),
    )?;
    let wifi = rpc(
        &panel_url()?,
        86,
        "call",
        json!([sid, "wifi", "get_config", {}]),
    )?;
    let cable_bytes = serde_json::to_vec(&cable)?;
    let cable_digest = Sha256::digest(&cable_bytes)
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect::<String>();
    let radios = wifi["res"]
        .as_array()
        .ok_or_else(|| invalid("Wi-Fi radio list missing"))?;
    if radios.len() != 2 {
        return Err(invalid("unexpected Wi-Fi radio count"));
    }
    let channel_counts = radios
        .iter()
        .map(|radio| {
            radio["channels"]
                .as_array()
                .map(Vec::len)
                .ok_or_else(|| invalid("Wi-Fi channel list missing"))
        })
        .collect::<io::Result<Vec<_>>>()?;
    println!("operational_cable_sha256={cable_digest}");
    println!("operational_wifi_channel_counts={channel_counts:?}");
    Ok(())
}

fn router_dns_healthy() -> io::Result<()> {
    let output = Command::new("nslookup")
        .args(["localhost", &router()?.to_string()])
        .output()?;
    if !output.status.success() || !output.stdout.windows(9).any(|part| part == b"127.0.0.1") {
        return Err(invalid("router DNS lookup failed"));
    }
    Ok(())
}

fn routed_https_healthy() -> io::Result<()> {
    let output = Command::new("curl")
        .args([
            "--interface",
            &lab::setting("CANNOTLAH_INTERFACE")?,
            "--noproxy",
            "*",
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "10",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code}",
            "https://example.com",
        ])
        .output()?;
    if !output.status.success() || output.stdout != b"200" {
        return Err(invalid("routed HTTPS request failed"));
    }
    Ok(())
}

fn live_dns_smoke(password: &str, leave_changed: bool) -> io::Result<()> {
    let trial_sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        40,
        "call",
        json!([normal_sid, "dns", "get_config", {}]),
    )?;
    if required_str(&before, "mode")? != "auto" {
        return Err(invalid("live DNS trial requires auto mode"));
    }
    let flag = |name| {
        before
            .get(name)
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("missing DNS boolean"))
    };
    let force_dns = flag("force_dns")?;
    let override_vpn = flag("override_vpn")?;
    let original = flag("rebind_protection")?;
    let args = |rebind| {
        json!({"mode":"auto","force_dns":force_dns,
        "override_vpn":override_vpn,"rebind_protection":rebind})
    };
    let changed = rpc(
        TRIAL,
        41,
        "call",
        json!([trial_sid, "dns", "set_config", args(!original)]),
    )?;
    let observed = rpc(
        &panel_url()?,
        42,
        "call",
        json!([normal_sid, "dns", "get_config", {}]),
    );
    let healthy = router_dns_healthy();
    let routed = routed_https_healthy();
    if leave_changed {
        if changed.get("rebind_protection").and_then(Value::as_bool) != Some(!original)
            || observed?.get("rebind_protection").and_then(Value::as_bool) != Some(!original)
        {
            return Err(invalid("live DNS change was not visible"));
        }
        healthy?;
        routed?;
        println!(
            "live_dns_rebind_change=yes lookup_healthy=yes routed_https=yes awaiting_trial_cleanup=yes"
        );
        return Ok(());
    }
    let restored = rpc(
        TRIAL,
        43,
        "call",
        json!([trial_sid, "dns", "set_config", args(original)]),
    );
    let after = rpc(
        &panel_url()?,
        44,
        "call",
        json!([normal_sid, "dns", "get_config", {}]),
    );
    let healthy_after = router_dns_healthy();
    let routed_after = routed_https_healthy();
    if changed.get("rebind_protection").and_then(Value::as_bool) != Some(!original)
        || observed?.get("rebind_protection").and_then(Value::as_bool) != Some(!original)
        || restored?.get("rebind_protection").and_then(Value::as_bool) != Some(original)
        || after?.get("rebind_protection").and_then(Value::as_bool) != Some(original)
    {
        return Err(invalid("live DNS write/readback or restore mismatch"));
    }
    healthy?;
    healthy_after?;
    routed?;
    routed_after?;
    println!(
        "live_dns_rebind_change=yes normal_panel_readback=yes lookup_healthy=yes routed_https=yes restored=yes"
    );
    Ok(())
}

fn operational_live_dns_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        180,
        "call",
        json!([sid, "dns", "get_config", {}]),
    )?;
    if required_str(&before, "mode")? != "auto" {
        return Err(invalid("operational DNS trial requires auto mode"));
    }
    let flag = |name| {
        before
            .get(name)
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("missing DNS boolean"))
    };
    let force_dns = flag("force_dns")?;
    let override_vpn = flag("override_vpn")?;
    let original = flag("rebind_protection")?;
    let args = |rebind| {
        json!({"mode":"auto","force_dns":force_dns,
            "override_vpn":override_vpn,"rebind_protection":rebind})
    };
    if rpc(
        &panel_url()?,
        181,
        "call",
        json!(["0123456789abcdef", "dns", "set_config", args(!original)]),
    )
    .is_ok()
    {
        return Err(invalid("forged operational DNS session accepted"));
    }
    let denied_after = rpc(
        &panel_url()?,
        182,
        "call",
        json!([sid, "dns", "get_config", {}]),
    )?;
    if denied_after != before {
        return Err(invalid("forged operational DNS request changed config"));
    }
    let _changed = rpc(
        &panel_url()?,
        183,
        "call",
        json!([sid, "dns", "set_config", args(!original)]),
    )?;
    let observed = rpc(
        &panel_url()?,
        184,
        "call",
        json!([sid, "dns", "get_config", {}]),
    );
    let lookup = router_dns_healthy();
    let restored = rpc(
        &panel_url()?,
        185,
        "call",
        json!([sid, "dns", "set_config", args(original)]),
    );
    let after = rpc(
        &panel_url()?,
        186,
        "call",
        json!([sid, "dns", "get_config", {}]),
    );
    let observed = observed?;
    let _restored = restored?;
    let after = after?;
    let steps = [
        observed.get("rebind_protection").and_then(Value::as_bool) == Some(!original),
        after.get("rebind_protection").and_then(Value::as_bool) == Some(original),
    ];
    if !steps.into_iter().all(|step| step) {
        eprintln!(
            "operational_dns_steps observed={} after={}",
            steps[0], steps[1]
        );
        return Err(invalid(
            "operational DNS write/readback or restore mismatch",
        ));
    }
    lookup?;
    router_dns_healthy()?;
    println!(
        "operational_dns_forged=denied_no_change rebind_change=visible restored=panel_flag router_dns=healthy"
    );
    Ok(())
}

fn upload_standin(sid: &str, path: &str, declared: usize, extra: bool) -> io::Result<u16> {
    const STANDIN: &[u8] = b"CANNOTLAH-HARMLESS-UPLOAD-STANDIN\n";
    let mut command = Command::new("curl");
    command.args([
        "--silent",
        "--show-error",
        "--max-time",
        "20",
        "-o",
        "/dev/null",
        "-w",
        "%{http_code}",
        "--form-string",
        &format!("sid={sid}"),
        "--form-string",
        &format!("size={declared}"),
        "--form-string",
        &format!("path={path}"),
        "--form",
        "file=@-;filename=standin.bin",
    ]);
    if extra {
        command.args(["--form-string", "extra=denied"]);
    }
    let mut child = command
        .arg(format!("{TRIAL}/upload"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    if let Some(mut stdin) = child.stdin.take() {
        let _ = stdin.write_all(STANDIN);
    }
    let output = child.wait_with_output()?;
    if !output.status.success() {
        return Err(invalid("upload request failed"));
    }
    let status =
        std::str::from_utf8(&output.stdout).map_err(|_| invalid("upload status encoding"))?;
    status
        .parse::<u16>()
        .map_err(|_| invalid("upload status parse"))
}

fn upload_smoke(password: &str) -> io::Result<()> {
    const SIZE: usize = b"CANNOTLAH-HARMLESS-UPLOAD-STANDIN\n".len();
    let sid = login(TRIAL, password)?;
    let forged = "00000000000000000000000000000000";
    let invalid_path = upload_standin(&sid, "/etc/config/network", SIZE, false)?;
    let invalid_sid = upload_standin(forged, "/tmp/firmware.img", SIZE, false)?;
    let invalid_size = upload_standin(&sid, "/tmp/firmware.img", SIZE + 1, false)?;
    let invalid_extra = upload_standin(&sid, "/tmp/firmware.img", SIZE, true)?;
    if [invalid_path, invalid_sid, invalid_size, invalid_extra].contains(&200) {
        return Err(invalid("invalid firmware form was accepted"));
    }
    let valid = upload_standin(&sid, "/tmp/firmware.img", SIZE, false)?;
    if valid != 200 {
        return Err(invalid("authorized firmware staging failed"));
    }
    if rpc(
        TRIAL,
        52,
        "call",
        json!([sid, "upgrade", "check_firmware_local", {}]),
    )
    .is_ok()
    {
        return Err(invalid("invalid stand-in passed firmware check"));
    }
    if rpc(
        TRIAL,
        56,
        "call",
        json!([sid, "upgrade", "upgrade_local",
            {"keep_config":true,"keep_package":true}]),
    )
    .is_ok()
    {
        return Err(invalid("invalid stand-in passed install preflight"));
    }
    println!(
        "upload_path_denied={invalid_path} forged_session_denied={invalid_sid} size_mismatch_denied={invalid_size} extra_part_denied={invalid_extra} harmless_stage_http={valid} invalid_firmware_check=denied invalid_install_preflight=denied"
    );
    Ok(())
}

fn signed_upload_smoke(password: &str, base: &str) -> io::Result<()> {
    const IMAGE: &str = "target/firmware-mt3000-op24-beta1.bin";
    const SIZE: u64 = 75_607_989;
    const SHA256: &str = "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750";
    let mut file = File::open(IMAGE)?;
    if file.metadata()?.len() != SIZE {
        return Err(invalid("manufacturer image size mismatch"));
    }
    let mut digest = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    if format!("{:x}", digest.finalize()) != SHA256 {
        return Err(invalid("manufacturer image hash mismatch"));
    }
    let sid = login(base, password)?;
    let output = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "150",
            "--output",
            "/dev/null",
            "--write-out",
            "%{http_code} %{time_total}",
            "--form-string",
            &format!("sid={sid}"),
            "--form-string",
            &format!("size={SIZE}"),
            "--form-string",
            "path=/tmp/firmware.img",
            "--form",
            &format!("file=@{IMAGE};filename=firmware.bin"),
            &format!("{base}/upload"),
        ])
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(invalid("signed upload request failed"));
    }
    let response = std::str::from_utf8(&output.stdout).map_err(io::Error::other)?;
    let mut fields = response.split_whitespace();
    if fields.next() != Some("200") {
        return Err(invalid("signed upload was not accepted"));
    }
    println!(
        "manufacturer_image_hash=matched confined_upload_http=200 bytes={SIZE} seconds={}",
        fields.next().unwrap_or("unknown")
    );
    let checked = rpc(
        base,
        51,
        "call",
        json!([sid, "upgrade", "check_firmware_local", {}]),
    )?;
    if checked.get("status").and_then(Value::as_u64) != Some(0)
        || required_str(&checked, "sha256")? != SHA256
        || required_str(&checked, "version")? != "4.9.0-op24"
        || required_str(&checked, "firmware_type")? != "beta1"
    {
        return Err(invalid("confined firmware check result mismatch"));
    }
    println!("confined_upgrade_check=accepted version=4.9.0-op24 firmware_type=beta1");
    for (id, args) in [
        (53, json!({"keep_config":true,"keep_package":true})),
        (57, json!({"keep_config":false,"keep_package":false})),
        (54, json!({"keep_config":true,"keep_package":false})),
        (
            55,
            json!({"keep_config":true,"keep_package":true,"command":"reboot"}),
        ),
    ] {
        if rpc(
            base,
            id,
            "call",
            json!([sid, "upgrade", "upgrade_local", args]),
        )
        .is_ok()
        {
            return Err(invalid("confined firmware install unexpectedly accepted"));
        }
    }
    println!("confined_upgrade_install_preflight=denied flash_not_started=yes");
    Ok(())
}

fn upgrade_check_no_image(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let result = rpc(
        &panel_url()?,
        50,
        "call",
        json!([sid, "upgrade", "check_firmware_local", {}]),
    )?;
    println!("factory_upgrade_check_no_image={result}");
    Ok(())
}

fn online_upgrade_trial_smoke(password: &str) -> io::Result<()> {
    let sid = login(TRIAL, password)?;
    let result = rpc(
        TRIAL,
        86,
        "call",
        json!([sid, "upgrade", "check_firmware_online", {}]),
    )?;
    let map = result
        .as_object()
        .ok_or_else(|| invalid("online metadata result is not an object"))?;
    if map.len() != 3
        || required_str(&result, "current_version")? != "4.9.0-op24"
        || required_str(&result, "current_type")? != "beta1"
        || required_str(&result, "current_compile_time")? != "2026-05-28 14:47:43"
    {
        return Err(invalid(
            "confined online metadata result differs from factory",
        ));
    }
    println!("upgrade.check_firmware_online trial=ok current_fields_match_factory=yes");
    let forged = rpc(
        TRIAL,
        87,
        "call",
        json!(["0123456789abcdef", "upgrade", "check_firmware_online", {}]),
    );
    if forged.is_ok() {
        return Err(invalid("forged session reached online metadata"));
    }
    println!("upgrade.check_firmware_online forged_session=denied");
    let injected = rpc(
        TRIAL,
        88,
        "call",
        json!([sid, "upgrade", "check_firmware_online", {"url":"https://example.invalid"}]),
    );
    if injected.is_ok() {
        return Err(invalid("worker-selected online metadata URL was accepted"));
    }
    println!("upgrade.check_firmware_online supplied_url=denied");
    Ok(())
}

fn online_upgrade_factory_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let result = rpc(
        &panel_url()?,
        87,
        "call",
        json!([sid, "upgrade", "check_firmware_online", {}]),
    )?;
    let keys = result
        .as_object()
        .map(|map| map.keys().cloned().collect::<Vec<_>>().join(","))
        .unwrap_or_else(|| value_shape(&result));
    println!("upgrade.check_firmware_online factory=ok fields={keys}");
    for key in ["current_compile_time", "current_type", "current_version"] {
        let value = result
            .get(key)
            .ok_or_else(|| invalid("missing current firmware field"))?;
        if let Some(text) = value.as_str() {
            if text.len() > 80
                || !text
                    .bytes()
                    .all(|byte| byte.is_ascii_graphic() || byte == b' ')
            {
                return Err(invalid("unexpected current firmware field"));
            }
            println!("factory_{key}={text}");
        } else {
            println!("factory_{key}_type={}", value_shape(value));
        }
    }
    Ok(())
}

fn operational_online_upgrade_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let result = rpc(
        &panel_url()?,
        181,
        "call",
        json!([sid, "upgrade", "check_firmware_online", {}]),
    )?;
    let fields = result
        .as_object()
        .ok_or_else(|| invalid("operational online metadata was not an object"))?;
    if fields.len() != 3
        || required_str(&result, "current_version")? != "4.9.0-op24"
        || required_str(&result, "current_type")? != "beta1"
        || required_str(&result, "current_compile_time")? != "2026-05-28 14:47:43"
    {
        return Err(invalid(
            "operational online metadata differed from baseline",
        ));
    }
    println!("operational_online_metadata=current_fields_verified");
    if rpc(
        &panel_url()?,
        182,
        "call",
        json!(["0123456789abcdef", "upgrade", "check_firmware_online", {}]),
    )
    .is_ok()
    {
        return Err(invalid("forged session reached operational metadata"));
    }
    if rpc(
        &panel_url()?,
        183,
        "call",
        json!([sid, "upgrade", "check_firmware_online", {"url":"https://example.invalid"}]),
    )
    .is_ok()
    {
        return Err(invalid("caller-selected operational metadata URL accepted"));
    }
    println!("operational_online_metadata=forged_session_and_url_denied");
    Ok(())
}

fn home_readonly_smoke(password: &str) -> io::Result<()> {
    let sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    for (id, object, method) in [
        (60, "system", "get_info"),
        (61, "system", "get_timezone_config"),
        (62, "ui", "get_menu_list"),
        (63, "dpi", "get_subscribe_popup"),
        (64, "system", "get_load"),
    ] {
        let trial = rpc(TRIAL, id, "call", json!([sid, object, method, {}]));
        let normal = rpc(
            &panel_url()?,
            id,
            "call",
            json!([normal_sid, object, method, {}]),
        );
        match (&trial, &normal) {
            (Ok(left), Ok(right)) => {
                let mut paths = Vec::new();
                changed_paths(left, right, "response", 0, &mut paths);
                println!(
                    "{object}.{method} trial=ok factory=ok equal={} differences={}",
                    left == right,
                    paths.join(",")
                );
                if object == "system" && method == "get_timezone_config" {
                    println!(
                        "timezone_offsets trial={} factory={}",
                        left.get("tzoffset").unwrap_or(&Value::Null),
                        right.get("tzoffset").unwrap_or(&Value::Null)
                    );
                }
                if object == "system" && method == "get_info" {
                    println!(
                        "minimum_temperature trial={} factory={}",
                        left.pointer("/software_feature/minimum_temperature")
                            .unwrap_or(&Value::Null),
                        right
                            .pointer("/software_feature/minimum_temperature")
                            .unwrap_or(&Value::Null)
                    );
                }
            }
            _ => println!(
                "{object}.{method} trial={} factory={}",
                if trial.is_ok() { "ok" } else { "failed" },
                if normal.is_ok() { "ok" } else { "failed" }
            ),
        }
    }
    Ok(())
}

fn routing_upgrade_readonly_smoke(password: &str) -> io::Result<()> {
    let sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    for (id, object, method) in [
        (80, "upgrade", "get_config"),
        (81, "upgrade", "get_online_upgrade_status"),
        (82, "edgerouter", "get_config"),
        (84, "network", "get_advance_config"),
        (85, "network", "get_netnat_config"),
    ] {
        let trial = rpc(TRIAL, id, "call", json!([sid, object, method, {}]));
        let normal = rpc(
            &panel_url()?,
            id,
            "call",
            json!([normal_sid, object, method, {}]),
        );
        println!(
            "{object}.{method} trial={} factory={}",
            if trial.is_ok() { "ok" } else { "failed" },
            if normal.is_ok() { "ok" } else { "failed" }
        );
        if let (Ok(left), Ok(right)) = (trial, normal) {
            let mut paths = Vec::new();
            changed_paths(&left, &right, "response", 0, &mut paths);
            println!(
                "{object}.{method} equal={} differences={}",
                left == right,
                paths.join(",")
            );
            if object == "network" && method == "get_netnat_config" {
                for (label, result) in [("trial", &left), ("factory", &right)] {
                    println!(
                        "netnat_{label}_actype={} list={}",
                        result.get("actype").unwrap_or(&Value::Null),
                        value_shape(result.get("list").unwrap_or(&Value::Null))
                    );
                    if let Some(items) = result.get("list").and_then(Value::as_array) {
                        for (index, item) in items.iter().enumerate().take(3) {
                            let fields = item
                                .as_u64()
                                .filter(|number| *number <= 255)
                                .map(|number| number.to_string())
                                .or_else(|| {
                                    item.as_object().map(|map| {
                                        map.keys().cloned().collect::<Vec<_>>().join(",")
                                    })
                                })
                                .unwrap_or_else(|| value_shape(item));
                            println!("netnat_{label}_list_{index}_fields={fields}");
                        }
                    }
                }
            }
        }
    }
    Ok(())
}

fn routing_shadow_smoke(password: &str) -> io::Result<()> {
    let sid = login(TRIAL, password)?;
    let original = rpc(
        TRIAL,
        120,
        "call",
        json!([sid, "edgerouter", "get_config", {}]),
    )?;
    let args = json!({"enable":true,"ignore":false,"ip":"192.168.99.2",
        "netmask":"255.255.255.0","gateway":"192.168.99.1",
        "dns":["192.168.99.1","1.1.1.1"]});
    rpc(
        TRIAL,
        121,
        "call",
        json!([sid, "edgerouter", "set_config", args]),
    )?;
    let enabled = rpc(
        TRIAL,
        122,
        "call",
        json!([sid, "edgerouter", "get_config", {}]),
    )?;
    if enabled.get("enable") != Some(&Value::Bool(true))
        || enabled.get("ip").and_then(Value::as_str) != Some("192.168.99.2")
        || enabled.get("gateway").and_then(Value::as_str) != Some("192.168.99.1")
    {
        return Err(invalid("routing shadow enable did not persist"));
    }
    println!("routing_shadow_enable=passed");
    for (id, bad) in [
        (
            123,
            json!({"enable":true,"ignore":false,"ip":"192.168.99.2",
            "netmask":"255.255.255.0","gateway":"192.168.100.1",
            "dns":["192.168.99.1"]}),
        ),
        (
            124,
            json!({"enable":true,"ignore":false,"ip":"192.168.99.2",
            "netmask":"255.255.255.0","gateway":"192.168.99.1",
            "dns":["192.168.99.1"],"command":"reboot"}),
        ),
        (125, json!({"enable":false,"ignore":false})),
    ] {
        if rpc(
            TRIAL,
            id,
            "call",
            json!([sid, "edgerouter", "set_config", bad]),
        )
        .is_ok()
        {
            return Err(invalid("invalid routing configuration accepted"));
        }
        let after = rpc(
            TRIAL,
            id + 5,
            "call",
            json!([sid, "edgerouter", "get_config", {}]),
        )?;
        if after != enabled {
            return Err(invalid("denied route changed shadow config"));
        }
    }
    println!("routing_shadow_invalid=denied_no_change");
    rpc(
        TRIAL,
        130,
        "call",
        json!([sid, "edgerouter", "set_config", {"enable":false}]),
    )?;
    let disabled = rpc(
        TRIAL,
        131,
        "call",
        json!([sid, "edgerouter", "get_config", {}]),
    )?;
    if disabled.get("enable") != Some(&Value::Bool(false)) {
        return Err(invalid("routing shadow disable did not persist"));
    }
    println!(
        "routing_shadow_disable=passed original_enabled={}",
        original
            .get("enable")
            .and_then(Value::as_bool)
            .unwrap_or(false)
    );
    let normal_sid = login(&panel_url()?, password)?;
    let trial_status = rpc(
        TRIAL,
        132,
        "call",
        json!([sid, "edgerouter", "get_status", {}]),
    )?;
    let factory_status = rpc(
        &panel_url()?,
        133,
        "call",
        json!([normal_sid, "edgerouter", "get_status", {}]),
    )?;
    if trial_status != factory_status {
        return Err(invalid("routing status differs from factory"));
    }
    println!(
        "routing_status_equal_factory=yes detected={}",
        trial_status.get("detected").unwrap_or(&Value::Null)
    );
    if rpc(
        TRIAL,
        134,
        "call",
        json!([sid, "edgerouter", "get_status",
        {"interface":"sta1"}]),
    )
    .is_ok()
    {
        return Err(invalid("worker-selected routing status interface accepted"));
    }
    println!("routing_status_extra_argument=denied");
    Ok(())
}

fn routing_live_smoke(password: &str, allow: bool, operational: bool) -> io::Result<()> {
    let base = if operational { &panel_url()? } else { TRIAL };
    let sid = login(base, password)?;
    let fixed = json!({"enable":true,"ignore":true,"ip":"192.168.99.2",
        "netmask":"255.255.255.0","gateway":"192.168.99.1",
        "dns":["192.168.99.1","1.1.1.1"]});
    if allow {
        rpc(
            base,
            160,
            "call",
            json!([sid, "edgerouter", "set_config", fixed]),
        )?;
        let visible = rpc(
            base,
            165,
            "call",
            json!([sid, "edgerouter", "get_config", {}]),
        )?;
        if visible.get("enable") != Some(&Value::Bool(true))
            || visible.get("ignore") != Some(&Value::Bool(true))
            || visible.get("ip").and_then(Value::as_str) != Some("192.168.99.2")
            || visible.get("gateway").and_then(Value::as_str) != Some("192.168.99.1")
            || visible.get("dns") != Some(&json!(["192.168.99.1", "1.1.1.1"]))
        {
            return Err(invalid("live route not visible through confined panel"));
        }
        println!("routing_live_fixed_request=accepted confined_get_config=enabled");
    } else {
        for (id, attempt) in [
            (161, fixed.clone()),
            (
                162,
                json!({"enable":true,"ignore":true,"ip":"192.168.99.3",
                "netmask":"255.255.255.0","gateway":"192.168.99.1",
                "dns":["192.168.99.1","1.1.1.1"]}),
            ),
            (
                163,
                json!({"enable":true,"ignore":true,"ip":"192.168.99.2",
                "netmask":"255.255.255.0","gateway":"192.168.99.1",
                "dns":["192.168.99.1","1.1.1.1"],"command":"reboot"}),
            ),
        ] {
            if rpc(
                base,
                id,
                "call",
                json!([sid, "edgerouter", "set_config", attempt]),
            )
            .is_ok()
            {
                return Err(invalid("live route request accepted without watchdog"));
            }
        }
        if rpc(
            base,
            164,
            "call",
            json!(["0123456789abcdef", "edgerouter", "set_config", fixed]),
        )
        .is_ok()
        {
            return Err(invalid("forged route session accepted"));
        }
        let visible = rpc(
            base,
            166,
            "call",
            json!([sid, "edgerouter", "get_config", {}]),
        )?;
        if visible.get("enable") != Some(&Value::Bool(false)) {
            return Err(invalid("live route baseline unexpectedly enabled"));
        }
        println!(
            "routing_live_without_watchdog=denied invalid_and_forged=denied confined_get_config=disabled"
        );
    }
    Ok(())
}

fn operational_readonly_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    for (id, object, method) in [
        (170, "ui", "get_lang"),
        (171, "system", "get_network_status"),
        (172, "edgerouter", "get_config"),
        (173, "dns", "get_config"),
        (174, "upgrade", "get_config"),
    ] {
        let data = rpc(&panel_url()?, id, "call", json!([sid, object, method, {}]))?;
        if !data.is_object() {
            return Err(invalid("operational read-only admin response missing"));
        }
    }
    let tls = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--insecure",
            "--fail",
            "--max-time",
            "5",
            &format!("https://{}/gl_home.html", router()?),
        ])
        .output()?;
    if !tls.status.success() || tls.stdout.len() < 100 {
        return Err(invalid("operational TLS admin page failed"));
    }
    println!("operational_login=passed read_only_admin=5 tls_page=passed");
    let probe = Command::new("curl")
        .args([
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "5",
            &format!("http://{}/cannotlah_probe", router()?),
        ])
        .output()?;
    if !probe.status.success()
        || !probe
            .stdout
            .windows(b"cmd_status=-1".len())
            .any(|bytes| bytes == b"cmd_status=-1")
        || !probe
            .stdout
            .windows(b"tls_key_readable=no".len())
            .any(|bytes| bytes == b"tls_key_readable=no")
    {
        return Err(invalid("operational worker direct denial probe failed"));
    }
    println!("operational_probe_response=exec_denied tls_key_unreadable");
    Ok(())
}

fn factory_routing_disable_shape(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        140,
        "call",
        json!([sid, "edgerouter", "get_config", {}]),
    )?;
    let result = rpc(
        &panel_url()?,
        141,
        "call",
        json!([sid, "edgerouter", "set_config", {"enable":false}]),
    )?;
    if result != json!([]) {
        return Err(invalid(
            "factory disable payload did not return empty success",
        ));
    }
    let after = rpc(
        &panel_url()?,
        142,
        "call",
        json!([sid, "edgerouter", "get_config", {}]),
    )?;
    if before != after {
        return Err(invalid("factory disable payload changed routing config"));
    }
    println!("factory_ui_disable_payload=accepted no_config_change=yes");
    Ok(())
}

fn log_readonly_smoke(password: &str) -> io::Result<()> {
    let sid = login(TRIAL, password)?;
    let normal_sid = login(&panel_url()?, password)?;
    for (id, method, args) in [
        (70, "get_module_name", json!({})),
        (71, "get_config", json!({})),
        (
            72,
            "get_system_log",
            json!({"level":"all","module":["all"],"keyword":"","lines":10}),
        ),
    ] {
        let trial = rpc(TRIAL, id, "call", json!([sid, "logread", method, args]));
        let normal = rpc(
            &panel_url()?,
            id,
            "call",
            json!([normal_sid, "logread", method, args]),
        );
        println!(
            "logread.{method} trial={} factory={}",
            if trial.is_ok() { "ok" } else { "failed" },
            if normal.is_ok() { "ok" } else { "failed" }
        );
        if method == "get_system_log" {
            let left = trial?;
            let right = normal?;
            let trial_len = left.get("log").and_then(Value::as_str).map_or(0, str::len);
            let factory_len = right.get("log").and_then(Value::as_str).map_or(0, str::len);
            if trial_len == 0 || trial_len > 65_536 || factory_len == 0 {
                return Err(invalid("fixed log read was empty or oversized"));
            }
            println!(
                "logread.get_system_log trial_log_len={trial_len} factory_log_len={factory_len}"
            );
        } else if let (Ok(left), Ok(right)) = (trial, normal) {
            println!("logread.{method}_equal={}", left == right);
        }
    }
    let denied = rpc(
        TRIAL,
        73,
        "call",
        json!([sid, "logread", "get_system_log", {"level":"all","module":["all"],"keyword":"","lines":100}]),
    );
    if denied.is_ok() {
        return Err(invalid("unapproved log line count was accepted"));
    }
    println!("logread.unapproved_line_count=denied");
    Ok(())
}

fn check_log_session(
    sid: &str,
    mut request: impl FnMut(u32, &str, Value) -> io::Result<(u16, Value)>,
) -> io::Result<usize> {
    let read = |lines: u32| json!([sid, "logread", "get_system_log", {"level":"all","module":["all"],"keyword":"","lines":lines}]);
    // Don't let an early return from either probe skip the logout attempt.
    let result = (|| {
        let (status, response) = request(170, "call", read(10))?;
        let len = response["result"]["log"].as_str().map_or(0, str::len);
        if status != 200
            || response["id"] != 170
            || response.get("error").is_some()
            || !(1..=65_536).contains(&len)
        {
            return Err(invalid("invalid response to fixed log read"));
        }
        let (status, response) = request(171, "call", read(100))?;
        if status != 200
            || response["id"] != 171
            || response["error"]["code"] != -32602
            || response.get("result").is_some()
        {
            return Err(invalid("missing explicit log line count denial"));
        }
        Ok(len)
    })();
    let (status, logout) = request(172, "logout", json!({"sid":sid}))?;
    if status != 200
        || logout["id"] != 172
        || logout.get("error").is_some()
        || logout.get("result").is_none()
    {
        return Err(invalid("log check logout failed"));
    }
    result
}

fn operational_log_readonly_smoke(password: &str) -> io::Result<()> {
    let base = panel_url()?;
    let sid = login(&base, password)?;
    let len = check_log_session(&sid, |id, method, params| {
        rpc_response(&base, id, method, params)
    })?;
    println!("operational_logread.fixed_log_len={len}");
    println!("operational_logread.unapproved_line_count=denied");
    Ok(())
}

fn session_lifecycle_smoke(base: &str, password: &str) -> io::Result<()> {
    let sid = login(base, password)?;
    println!("session_lifecycle_step=read");
    let before = rpc(
        base,
        190,
        "call",
        json!([sid.clone(), "dns", "get_config", {}]),
    )?;
    println!("session_lifecycle_step=touch");
    rpc(base, 191, "alive", json!({"sid":sid.clone()}))?;
    println!("session_lifecycle_step=read_after_touch");
    let after_touch = rpc(
        base,
        192,
        "call",
        json!([sid.clone(), "dns", "get_config", {}]),
    )?;
    if before.is_null() || after_touch != before {
        return Err(invalid("session lifecycle returned an empty result"));
    }
    println!("session_lifecycle_step=logout");
    rpc(base, 193, "logout", json!({"sid":sid.clone()}))?;
    println!("session_lifecycle_step=read_after_logout");
    if rpc(base, 194, "call", json!([sid, "dns", "get_config", {}])).is_ok() {
        return Err(invalid("logged out session remained valid"));
    }
    println!("session_lifecycle=read_touch_logout_invalidated");
    Ok(())
}

fn factory_luci_status_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let result = rpc(
        &panel_url()?,
        195,
        "call",
        json!([sid.clone(), "luci", "get_status", {}]),
    )?;
    let status = result["status"]
        .as_i64()
        .ok_or_else(|| invalid("factory LuCI status is not numeric"))?;
    rpc(&panel_url()?, 196, "logout", json!({"sid":sid}))?;
    println!("factory_luci_status={status}");
    Ok(())
}

fn luci_panel_off_smoke(password: &str, selected_method: Option<&str>) -> io::Result<()> {
    let factory_sid = login(&panel_url()?, password)
        .map_err(|error| io::Error::other(format!("factory login: {error}")))?;
    let trial_sid = login(TRIAL, password)
        .map_err(|error| io::Error::other(format!("trial login: {error}")))?;
    let factory_access = rpc(
        &panel_url()?,
        198,
        "call",
        json!([factory_sid, "local-access", "get_config", {}]),
    )
    .map_err(|error| io::Error::other(format!("factory local access read: {error}")))?;
    let trial_access = rpc(
        TRIAL,
        199,
        "call",
        json!([trial_sid, "local-access", "get_config", {}]),
    )
    .map_err(|error| io::Error::other(format!("trial local access read: {error}")))?;
    if factory_access != trial_access || !trial_access["http_port"].is_number() {
        let mut differences = Vec::new();
        changed_paths(
            &factory_access,
            &trial_access,
            "local_access",
            0,
            &mut differences,
        );
        eprintln!("local_access_differing_paths={}", differences.join(","));
        if differences == ["local_access.ssh_port"] {
            eprintln!(
                "ssh_port_factory={} ssh_port_trial={}",
                factory_access["ssh_port"], trial_access["ssh_port"]
            );
        }
        return Err(invalid("Local Access read differs from factory panel"));
    }
    let factory = rpc(
        &panel_url()?,
        200,
        "call",
        json!([factory_sid, "luci", "get_status", {}]),
    )
    .map_err(|error| io::Error::other(format!("factory LuCI status read: {error}")))?;
    let before = rpc(
        TRIAL,
        201,
        "call",
        json!([trial_sid, "luci", "get_status", {}]),
    )
    .map_err(|error| io::Error::other(format!("trial LuCI status read: {error}")))?;
    if factory != before || !before["status"].is_number() {
        return Err(invalid("LuCI status differs from factory panel"));
    }
    for (id, method) in [(202, "install_luci"), (204, "uninstall_luci")] {
        if selected_method.is_some_and(|selected| selected != method) {
            continue;
        }
        let (http, response) =
            rpc_response(TRIAL, id, "call", json!([trial_sid, "luci", method, {}]))?;
        if http != 200 || response["error"]["code"] != -32603 {
            return Err(invalid("confined LuCI activation was not denied"));
        }
        let after = rpc(
            TRIAL,
            id + 1,
            "call",
            json!([trial_sid, "luci", "get_status", {}]),
        )?;
        if after != before {
            return Err(invalid("LuCI status changed after denied action"));
        }
    }
    rpc(TRIAL, 206, "logout", json!({"sid":trial_sid}))?;
    println!(
        "local_access_read=factory_equal luci_panel_status=factory_equal method={} denial=confirmed readback=unchanged",
        selected_method.unwrap_or("both")
    );
    Ok(())
}

fn luci_boot_off_smoke(password: &str) -> io::Result<()> {
    let sid = login(&panel_url()?, password)?;
    let before = rpc(
        &panel_url()?,
        210,
        "call",
        json!([sid, "luci", "get_status", {}]),
    )?;
    if !before["status"].is_number() {
        return Err(invalid("boot panel LuCI status is not numeric"));
    }
    for (id, method) in [(211, "install_luci"), (213, "uninstall_luci")] {
        let (http, response) =
            rpc_response(&panel_url()?, id, "call", json!([sid, "luci", method, {}]))?;
        if http != 200 || response["error"]["code"] != -32603 {
            return Err(invalid("boot panel LuCI activation was not denied"));
        }
        let after = rpc(
            &panel_url()?,
            id + 1,
            "call",
            json!([sid, "luci", "get_status", {}]),
        )?;
        if after != before {
            return Err(invalid("boot panel LuCI status changed after denial"));
        }
        println!("boot_luci_method={method} denial=confirmed status=unchanged");
    }
    rpc(&panel_url()?, 215, "logout", json!({"sid":sid}))?;
    Ok(())
}

fn main() -> io::Result<()> {
    let mode = env::args().nth(1);
    let live_language = matches!(
        mode.as_deref(),
        Some("--live-lang" | "--live-lang-leave-changed")
    );
    let leave_changed = mode.as_deref() == Some("--live-lang-leave-changed");
    let live_dns = matches!(
        mode.as_deref(),
        Some("--live-dns" | "--live-dns-leave-changed")
    );
    let leave_dns_changed = mode.as_deref() == Some("--live-dns-leave-changed");
    let upload = mode.as_deref() == Some("--upload");
    let upload_signed = mode.as_deref() == Some("--upload-signed");
    let operational_upload_signed = mode.as_deref() == Some("--operational-upload-signed");
    let upgrade_check_empty = mode.as_deref() == Some("--upgrade-check-no-image");
    let home_readonly = mode.as_deref() == Some("--home-readonly");
    let wifi_readonly = mode.as_deref() == Some("--wifi-readonly");
    let cable_readonly = mode.as_deref() == Some("--cable-readonly");
    let operational_home_readonly = mode.as_deref() == Some("--operational-home-readonly");
    let log_readonly = mode.as_deref() == Some("--log-readonly");
    let operational_log_readonly = mode.as_deref() == Some("--operational-log-readonly");
    let session_lifecycle_factory = mode.as_deref() == Some("--session-lifecycle-factory");
    let session_lifecycle_trial = mode.as_deref() == Some("--session-lifecycle-trial");
    let operational_session_lifecycle = mode.as_deref() == Some("--operational-session-lifecycle");
    let factory_luci_status = mode.as_deref() == Some("--factory-luci-status");
    let routing_upgrade_readonly = mode.as_deref() == Some("--routing-upgrade-readonly");
    let routing_shadow = mode.as_deref() == Some("--routing-shadow");
    let routing_live_deny = mode.as_deref() == Some("--routing-live-deny");
    let routing_live_allow = mode.as_deref() == Some("--routing-live-allow");
    let operational_route_deny = mode.as_deref() == Some("--operational-route-deny");
    let operational_route_allow = mode.as_deref() == Some("--operational-route-allow");
    let operational_readonly = mode.as_deref() == Some("--operational-readonly");
    let operational_lang = mode.as_deref() == Some("--operational-lang");
    let operational_dns = mode.as_deref() == Some("--operational-dns");
    let routing_factory_disable = mode.as_deref() == Some("--routing-factory-disable");
    let online_upgrade_trial = mode.as_deref() == Some("--online-upgrade-trial");
    let online_upgrade_factory = mode.as_deref() == Some("--online-upgrade-factory");
    let operational_online_upgrade = mode.as_deref() == Some("--operational-online-upgrade");
    let uhttpd_baseline = mode.as_deref() == Some("--uhttpd-baseline");
    let luci_panel_off = matches!(
        mode.as_deref(),
        Some("--luci-panel-off" | "--luci-panel-off-install" | "--luci-panel-off-uninstall")
    );
    let luci_boot_off = mode.as_deref() == Some("--luci-boot-off");
    if env::args().count()
        != if live_language
            || live_dns
            || upload
            || upload_signed
            || operational_upload_signed
            || upgrade_check_empty
            || home_readonly
            || wifi_readonly
            || cable_readonly
            || operational_home_readonly
            || log_readonly
            || operational_log_readonly
            || session_lifecycle_factory
            || session_lifecycle_trial
            || operational_session_lifecycle
            || factory_luci_status
            || routing_upgrade_readonly
            || routing_shadow
            || routing_live_deny
            || routing_live_allow
            || operational_route_deny
            || operational_route_allow
            || operational_readonly
            || operational_lang
            || operational_dns
            || routing_factory_disable
            || online_upgrade_trial
            || online_upgrade_factory
            || operational_online_upgrade
            || uhttpd_baseline
            || luci_panel_off
            || luci_boot_off
        {
            2
        } else {
            1
        }
    {
        return Err(invalid("unexpected argument"));
    }
    let mut password = String::new();
    io::stdin().read_to_string(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);
    if password.is_empty() {
        return Err(invalid("test password required on stdin"));
    }
    if uhttpd_baseline {
        return uhttpd_auth_baseline(password);
    }
    if luci_panel_off {
        let selected_method = match mode.as_deref() {
            Some("--luci-panel-off-install") => Some("install_luci"),
            Some("--luci-panel-off-uninstall") => Some("uninstall_luci"),
            _ => None,
        };
        return luci_panel_off_smoke(password, selected_method);
    }
    if luci_boot_off {
        return luci_boot_off_smoke(password);
    }
    if live_language {
        return live_language_smoke(password, leave_changed);
    }
    if operational_lang {
        return operational_language_smoke(password);
    }
    if live_dns {
        return live_dns_smoke(password, leave_dns_changed);
    }
    if upload {
        return upload_smoke(password);
    }
    if upload_signed {
        return signed_upload_smoke(password, TRIAL);
    }
    if operational_upload_signed {
        return signed_upload_smoke(password, &panel_url()?);
    }
    if upgrade_check_empty {
        return upgrade_check_no_image(password);
    }
    if home_readonly {
        return home_readonly_smoke(password);
    }
    if wifi_readonly {
        return wifi_readonly_smoke(password);
    }
    if cable_readonly {
        return cable_readonly_smoke(password);
    }
    if operational_home_readonly {
        return operational_home_readonly_smoke(password);
    }
    if log_readonly {
        return log_readonly_smoke(password);
    }
    if operational_log_readonly {
        return operational_log_readonly_smoke(password);
    }
    if session_lifecycle_factory || operational_session_lifecycle {
        return session_lifecycle_smoke(&panel_url()?, password);
    }
    if factory_luci_status {
        return factory_luci_status_smoke(password);
    }
    if session_lifecycle_trial {
        return session_lifecycle_smoke(TRIAL, password);
    }
    if routing_upgrade_readonly {
        return routing_upgrade_readonly_smoke(password);
    }
    if routing_shadow {
        return routing_shadow_smoke(password);
    }
    if routing_live_deny || routing_live_allow {
        return routing_live_smoke(password, routing_live_allow, false);
    }
    if operational_route_deny || operational_route_allow {
        return routing_live_smoke(password, operational_route_allow, true);
    }
    if operational_readonly {
        return operational_readonly_smoke(password);
    }
    if operational_dns {
        return operational_live_dns_smoke(password);
    }
    if routing_factory_disable {
        return factory_routing_disable_shape(password);
    }
    if online_upgrade_trial {
        return online_upgrade_trial_smoke(password);
    }
    if online_upgrade_factory {
        return online_upgrade_factory_smoke(password);
    }
    if operational_online_upgrade {
        return operational_online_upgrade_smoke(password);
    }

    let sid = login(TRIAL, password)?;
    download_smoke(&sid)?;
    ws_smoke(&sid)?;
    let original = rpc(TRIAL, 3, "call", json!([sid, "ui", "get_lang", {}]))?;
    let original = required_str(&original, "lang")?;
    let alternate = if original == "de" { "en" } else { "de" };
    for (id, lang) in [(4, alternate), (6, original)] {
        let write = rpc(
            TRIAL,
            id,
            "call",
            json!([sid, "ui", "set_lang", {"lang":lang}]),
        )?;
        let read = rpc(TRIAL, id + 1, "call", json!([sid, "ui", "get_lang", {}]))?;
        if required_str(&write, "lang")? != lang || required_str(&read, "lang")? != lang {
            return Err(invalid("shadow language write/readback mismatch"));
        }
    }
    println!("fresh_login=yes shadow_language_change=yes same_session_restore=yes");
    let dns_before = rpc(TRIAL, 12, "call", json!([sid, "dns", "get_config", {}]))?;
    if required_str(&dns_before, "mode")? != "auto" {
        return Err(invalid("shadow DNS trial requires auto mode"));
    }
    let flag = |key| {
        dns_before
            .get(key)
            .and_then(Value::as_bool)
            .ok_or_else(|| invalid("missing DNS boolean"))
    };
    let force_dns = flag("force_dns")?;
    let override_vpn = flag("override_vpn")?;
    let rebind = flag("rebind_protection")?;
    for (id, value) in [(13, !rebind), (15, rebind)] {
        let args = json!({"mode":"auto", "force_dns":force_dns,
            "override_vpn":override_vpn, "rebind_protection":value});
        let write = rpc(TRIAL, id, "call", json!([sid, "dns", "set_config", args]))?;
        let read = rpc(TRIAL, id + 1, "call", json!([sid, "dns", "get_config", {}]))?;
        if write.get("rebind_protection").and_then(Value::as_bool) != Some(value)
            || read.get("rebind_protection").and_then(Value::as_bool) != Some(value)
        {
            return Err(invalid("shadow DNS rebind write/readback mismatch"));
        }
        if value == rebind && read != dns_before {
            return Err(invalid("shadow DNS config not restored"));
        }
    }
    println!("shadow_dns_rebind_change=yes same_session_restore=yes");
    let normal_sid = login(&panel_url()?, password)?;
    let tls_sid = login(TLS_TRIAL, password)?;
    let tls_network = rpc(
        TLS_TRIAL,
        22,
        "call",
        json!([tls_sid, "system", "get_network_status", {}]),
    )?;
    let normal_network = rpc(
        &panel_url()?,
        23,
        "call",
        json!([normal_sid, "system", "get_network_status", {}]),
    )?;
    if tls_network != normal_network {
        return Err(invalid(
            "TLS admin network status differs from normal panel",
        ));
    }
    let static_page = Command::new("curl")
        .args([
            "--insecure",
            "--silent",
            "--show-error",
            "--fail",
            "--max-time",
            "10",
            "https://127.0.0.1:18087/gl_home.html",
        ])
        .output()?;
    if !static_page.status.success() || static_page.stdout.len() < 100 {
        return Err(invalid("TLS static admin page failed"));
    }
    println!("tls_fresh_login=yes tls_network_status=equal tls_static_page=yes");
    for (id, object, method) in [
        (8, "dns", "get_config"),
        (9, "upgrade", "get_config"),
        (10, "lan", "get_config_list"),
        (11, "system", "get_network_status"),
        (17, "edgerouter", "get_config"),
        (18, "upgrade", "check_firmware_local"),
    ] {
        let trial = rpc(TRIAL, id, "call", json!([sid, object, method, {}]))?;
        let normal = rpc(
            &panel_url()?,
            id,
            "call",
            json!([normal_sid, object, method, {}]),
        )?;
        if trial != normal {
            eprintln!("read_only_difference={object}.{method}");
            let mut paths = Vec::new();
            changed_paths(&trial, &normal, "response", 0, &mut paths);
            eprintln!("read_only_difference_paths={}", paths.join(","));
            if object == "dns" && method == "get_config" {
                eprintln!(
                    "server_auto_shapes=trial:{} normal:{} first:{}",
                    value_shape(&trial["server_auto"]),
                    value_shape(&normal["server_auto"]),
                    value_shape(&normal["server_auto"][0])
                );
            }
            return Err(invalid("read-only admin result differs from normal panel"));
        }
        println!("{object}.{method}=equal");
    }
    let trial_status = rpc(TRIAL, 20, "call", json!([sid, "system", "get_status", {}]))?;
    let normal_status = rpc(
        &panel_url()?,
        21,
        "call",
        json!([normal_sid, "system", "get_status", {}]),
    )?;
    for field in ["network", "client", "service", "wifi", "system"] {
        println!(
            "system.get_status.{field}_equal={}",
            trial_status.get(field) == normal_status.get(field)
        );
    }
    for field in ["network", "client", "service"] {
        if trial_status.get(field) != normal_status.get(field) {
            return Err(invalid("confined status field differs from normal panel"));
        }
    }
    for field in ["service", "system"] {
        let trial_keys = field_keys(&trial_status, field);
        let normal_keys = field_keys(&normal_status, field);
        let missing = normal_keys
            .difference(&trial_keys)
            .map(String::as_str)
            .collect::<Vec<_>>();
        println!(
            "system.get_status.{field}_missing_keys={}",
            missing.join(",")
        );
    }
    let trial_system = trial_status.get("system").and_then(Value::as_object);
    let normal_system = normal_status.get("system").and_then(Value::as_object);
    if let (Some(trial), Some(normal)) = (trial_system, normal_system) {
        println!(
            "system.get_status.dpi_info_equal={}",
            trial.get("dpi_info") == normal.get("dpi_info")
        );
        let unequal = normal
            .keys()
            .filter(|key| trial.get(*key) != normal.get(*key))
            .map(String::as_str)
            .collect::<Vec<_>>();
        println!(
            "system.get_status.system_unequal_keys={}",
            unequal.join(",")
        );
        if trial.get("dpi_info").is_none() || trial.get("dpi_info") != normal.get("dpi_info") {
            return Err(invalid("confined DPI status differs from normal panel"));
        }
    }
    let trial_wifi = trial_status
        .get("wifi")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("confined Wi-Fi status missing"))?;
    if trial_wifi.iter().any(|entry| entry.get("passwd").is_some()) {
        return Err(invalid("wireless password entered confined status view"));
    }
    println!("system.get_status.wifi_password_exposed=no");
    let normal_wifi = normal_status
        .get("wifi")
        .and_then(Value::as_array)
        .ok_or_else(|| invalid("normal Wi-Fi status missing"))?;
    let mut wifi_differences = BTreeSet::new();
    for (trial, normal) in trial_wifi.iter().zip(normal_wifi) {
        if let (Some(trial), Some(normal)) = (trial.as_object(), normal.as_object()) {
            for key in normal.keys() {
                if trial.get(key) != normal.get(key) {
                    wifi_differences.insert(key.as_str());
                }
            }
        }
    }
    println!(
        "system.get_status.wifi_unequal_fields={}",
        wifi_differences.into_iter().collect::<Vec<_>>().join(",")
    );
    let trial_services = array_names(&trial_status, "service");
    let normal_services = array_names(&normal_status, "service");
    println!(
        "system.get_status.service_counts={}/{}",
        trial_services.len(),
        normal_services.len()
    );
    let missing_services = normal_services
        .iter()
        .filter(|name| !trial_services.contains(name))
        .map(String::as_str)
        .collect::<Vec<_>>();
    println!(
        "system.get_status.service_missing_names={}",
        missing_services.join(",")
    );
    Ok(())
}

#[cfg(test)]
mod deployment_tests {
    use super::*;

    #[test]
    fn log_check_requires_explicit_denial_and_logout() {
        for failure in [
            "none",
            "read",
            "network",
            "server",
            "wrong_code",
            "accepted",
            "logout",
        ] {
            let mut logged_out = false;
            let result = check_log_session("synthetic", |id, method, params| match id {
                170 => {
                    assert_eq!(params[3]["lines"], 10);
                    if failure == "read" {
                        return Err(invalid("missing log"));
                    }
                    Ok((200, json!({"id":170,"result":{"log":"line"}})))
                }
                171 => {
                    assert_eq!(params[3]["lines"], 100);
                    match failure {
                        "network" => Err(invalid("connection lost")),
                        "server" => Ok((503, Value::Null)),
                        "wrong_code" => Ok((200, json!({"id":171,"error":{"code":-32603}}))),
                        "accepted" => Ok((200, json!({"id":171,"result":{}}))),
                        _ => Ok((200, json!({"id":171,"error":{"code":-32602}}))),
                    }
                }
                172 => {
                    assert_eq!(method, "logout");
                    assert_eq!(params["sid"], "synthetic");
                    logged_out = true;
                    if failure == "logout" {
                        return Err(invalid("logout failed"));
                    }
                    Ok((200, json!({"id":172,"result":{}})))
                }
                _ => unreachable!(),
            });
            assert!(logged_out);
            assert_eq!(result.is_ok(), failure == "none");
        }
    }
}
