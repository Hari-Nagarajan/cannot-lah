//! Disposable fixed-operation ubus proxy for the GL-MT3000 web-worker trial.
//! Runs as root, accepts only the test worker UID and bounded JSON.
use panel_network::bus::{self, Role};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    env, fs,
    io::{self, Read, Write},
    net::Ipv4Addr,
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use panel_network::isolation as request_isolation;
#[cfg(not(target_os = "linux"))]
mod request_isolation {
    pub fn confine() -> std::io::Result<()> {
        Err(std::io::Error::other("request isolation requires Linux"))
    }
}

unsafe extern "C" {
    fn chown(path: *const std::ffi::c_char, owner: u32, group: u32) -> i32;
    fn getsockopt(fd: i32, level: i32, option: i32, value: *mut u32, size: *mut u32) -> i32;
    fn fork() -> i32;
    fn _exit(status: i32) -> !;
    fn waitpid(pid: i32, status: *mut i32, options: i32) -> i32;
    fn alarm(seconds: u32) -> u32;
    fn kill(pid: i32, signal: i32) -> i32;
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
    #[cfg(target_os = "linux")]
    fn syscall(number: isize, ...) -> isize;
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

const MAX_REQUEST: usize = 8192;
const MAX_RESPONSE: u64 = 1_048_576;

const CHALLENGE: &[u8] =
    br#"{"object":"gl-session","method":"challenge","params":{"username":"root"}}"#;
const SYSTEM_INFO: &[u8] = br#"{"object":"system","method":"info","params":{}}"#;
const SYSTEM_BOARD: &[u8] = br#"{"object":"system","method":"board","params":{}}"#;
const STATUS_INTERFACES: &[&str] = &[
    "lan",
    "modem_1_1_2",
    "modem_1_1_2_6",
    "ovpnserver",
    "tethering",
    "tethering6",
    "wan",
    "wan6",
    "wgserver",
    "wwan",
    "wwan6",
];

fn invalid_data(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, error.to_string())
}
fn invalid_input(error: impl std::fmt::Display) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidInput, error.to_string())
}

fn peer_uid(stream: &UnixStream) -> io::Result<u32> {
    let mut cred = [0u32; 3];
    let mut size = 12u32;
    if unsafe { getsockopt(stream.as_raw_fd(), 1, 17, cred.as_mut_ptr(), &mut size) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if size != 12 {
        return Err(io::Error::other("invalid peer credentials"));
    }
    Ok(cred[1])
}

fn read_frame(stream: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut length = Vec::with_capacity(6);
    loop {
        let mut byte = [0];
        stream.read_exact(&mut byte)?;
        if byte[0] == b'\n' {
            break;
        }
        if !byte[0].is_ascii_digit() || length.len() == 5 {
            return Err(invalid_data("invalid length"));
        }
        length.push(byte[0]);
    }
    let count: usize = std::str::from_utf8(&length)
        .map_err(io::Error::other)?
        .parse()
        .map_err(io::Error::other)?;
    if count == 0 || count > MAX_REQUEST {
        return Err(invalid_data("length outside limit"));
    }
    let mut data = vec![0; count];
    stream.read_exact(&mut data)?;
    Ok(data)
}

fn method(data: &[u8]) -> io::Result<(String, String)> {
    let value: Value = serde_json::from_slice(data).map_err(invalid_data)?;
    let map = value
        .as_object()
        .ok_or_else(|| invalid_data("request must be object"))?;
    if map
        .keys()
        .any(|key| !matches!(key.as_str(), "object" | "method" | "params"))
    {
        return Err(invalid_data("unexpected key"));
    }
    let object = map
        .get("object")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_data("missing object"))?;
    let method = map
        .get("method")
        .and_then(Value::as_str)
        .ok_or_else(|| invalid_data("missing method"))?;
    if object.len() > 64
        || method.len() > 64
        || !object
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_.-".contains(&b))
        || !method
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
    {
        return Err(invalid_data("invalid method name"));
    }
    // Vendor Lua encodes an empty table as either {} or []. Recognize both
    // shapes at the framing layer; each privileged operation still validates
    // and reconstructs its own exact argument object below.
    if map
        .get("params")
        .is_some_and(|v| !v.is_object() && !v.is_array())
    {
        return Err(invalid_data("invalid params"));
    }
    Ok((object.to_owned(), method.to_owned()))
}

fn fixed_request(object: &str, method: &str, data: &[u8]) -> Option<Vec<u8>> {
    let value: Value = serde_json::from_slice(data).ok()?;
    let params = value.get("params")?;
    if object == "iwinfo" && method == "freqlist" {
        let params = params.as_object()?;
        let device = params.get("device")?.as_str()?;
        return (params.len() == 1 && matches!(device, "phy0" | "phy1")).then(|| {
            serde_json::to_vec(
                &json!({"object":"iwinfo","method":"freqlist","params":{"device":device}}),
            )
            .ok()
        })?;
    }
    if object == "system" && matches!(method, "info" | "board") {
        return (params.as_object().is_some_and(serde_json::Map::is_empty)
            || params.as_array().is_some_and(Vec::is_empty))
        .then(|| {
            if method == "info" {
                SYSTEM_INFO
            } else {
                SYSTEM_BOARD
            }
            .to_vec()
        });
    }
    if matches!(
        (object, method),
        ("gl-clients", "status")
            | ("repeater", "status")
            | ("edgerouter", "get_config")
            | ("cellular.modem", "info")
            | ("gl-dpi", "get_dpi_status")
    ) {
        return (params.as_object().is_some_and(serde_json::Map::is_empty)
            || params.as_array().is_some_and(Vec::is_empty))
        .then(|| serde_json::to_vec(&json!({"object":object,"method":method,"params":{}})).ok())?;
    }
    if let Some(interface) = object.strip_prefix("network.interface.") {
        if method == "status"
            && STATUS_INTERFACES.contains(&interface)
            && (params.as_object().is_some_and(serde_json::Map::is_empty)
                || params.as_array().is_some_and(Vec::is_empty))
        {
            return serde_json::to_vec(&json!({"object":object,"method":"status","params":{}}))
                .ok();
        }
        return None;
    }
    let params = params.as_object()?;
    if object != "gl-session" {
        return None;
    }
    match method {
        "challenge" if params.len() == 1 && params.get("username")?.as_str()? == "root" => {
            Some(CHALLENGE.to_vec())
        }
        "login" if params.len() == 2 && params.get("username")?.as_str()? == "root" => {
            let hash = params.get("hash")?.as_str()?;
            if hash.len() != 64
                || !hash
                    .bytes()
                    .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            {
                return None;
            }
            serde_json::to_vec(&json!({"object":"gl-session","method":"login","params":{"username":"root","hash":hash}})).ok()
        }
        "session" | "touch" | "logout" if params.len() == 1 => {
            let sid = params.get("sid")?.as_str()?;
            if !(16..=128).contains(&sid.len())
                || !sid
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
            {
                return None;
            }
            serde_json::to_vec(&json!({"object":"gl-session","method":method,"params":{"sid":sid}}))
                .ok()
        }
        _ => None,
    }
}

fn valid_sid(sid: &str) -> bool {
    (16..=128).contains(&sid.len())
        && sid
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(&b))
}

fn shadow_language_request(object: &str, method: &str, data: &[u8]) -> Option<(String, String)> {
    if object != "cannotlah" || !matches!(method, "set_lang" | "set_lang_live") {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 2 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    let lang = params.get("lang")?.as_str()?;
    if !valid_sid(sid) || !matches!(lang, "de" | "en" | "es" | "it" | "ja" | "zh-cn" | "zh-tw") {
        return None;
    }
    Some((sid.to_owned(), lang.to_owned()))
}

struct DnsAutoRequest {
    sid: String,
    force_dns: bool,
    override_vpn: bool,
    rebind_protection: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct EdgeRouteRequest {
    sid: String,
    enable: bool,
    ignore: bool,
    ip: Option<Ipv4Addr>,
    netmask: Option<Ipv4Addr>,
    gateway: Option<Ipv4Addr>,
    dns: Vec<Ipv4Addr>,
}

fn valid_edge_route_fields(request: &EdgeRouteRequest) -> bool {
    if !request.enable {
        return request.ip.is_none()
            && request.netmask.is_none()
            && request.gateway.is_none()
            && request.dns.is_empty();
    }
    let (Some(ip), Some(netmask), Some(gateway)) = (request.ip, request.netmask, request.gateway)
    else {
        return false;
    };
    let mask = u32::from(netmask);
    let network = u32::from(ip) & mask;
    mask == 0xffffff00
        && network == (u32::from(gateway) & mask)
        && ip != gateway
        && !matches!(ip.octets()[3], 0 | 255)
        && !matches!(gateway.octets()[3], 0 | 255)
        && (1..=2).contains(&request.dns.len())
        && request
            .dns
            .iter()
            .all(|addr| !addr.is_unspecified() && !addr.is_multicast())
}

fn edge_route_request(object: &str, method: &str, data: &[u8]) -> Option<EdgeRouteRequest> {
    if object != "cannotlah" || !matches!(method, "set_edgerouter_shadow" | "set_edgerouter_live") {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    let sid = params.get("sid")?.as_str()?;
    if !valid_sid(sid) {
        return None;
    }
    let enable = params.get("enable")?.as_bool()?;
    if !enable {
        return (params.len() == 2).then(|| EdgeRouteRequest {
            sid: sid.to_owned(),
            enable,
            ignore: false,
            ip: None,
            netmask: None,
            gateway: None,
            dns: Vec::new(),
        });
    }
    if params.len() != 7 {
        return None;
    }
    let ignore = params.get("ignore")?.as_bool()?;
    let ip: Ipv4Addr = params.get("ip")?.as_str()?.parse().ok()?;
    let netmask: Ipv4Addr = params.get("netmask")?.as_str()?.parse().ok()?;
    let gateway: Ipv4Addr = params.get("gateway")?.as_str()?.parse().ok()?;
    let dns_values = params.get("dns")?.as_array()?;
    if !(1..=2).contains(&dns_values.len()) {
        return None;
    }
    let dns = dns_values
        .iter()
        .map(|v| v.as_str()?.parse().ok())
        .collect::<Option<Vec<_>>>()?;
    let request = EdgeRouteRequest {
        sid: sid.to_owned(),
        enable,
        ignore,
        ip: Some(ip),
        netmask: Some(netmask),
        gateway: Some(gateway),
        dns,
    };
    valid_edge_route_fields(&request).then_some(request)
}

fn fixed_live_edge_route(request: &EdgeRouteRequest) -> bool {
    request.enable
        && request.ignore
        && request.ip == Some(Ipv4Addr::new(192, 168, 99, 2))
        && request.netmask == Some(Ipv4Addr::new(255, 255, 255, 0))
        && request.gateway == Some(Ipv4Addr::new(192, 168, 99, 1))
        && request.dns == [Ipv4Addr::new(192, 168, 99, 1), Ipv4Addr::new(1, 1, 1, 1)]
}

fn read_edge_route(broker: &mut UnixStream, sid: String) -> io::Result<EdgeRouteRequest> {
    let mut flags = [0; 2];
    broker.read_exact(&mut flags)?;
    if flags.iter().any(|v| *v > 1) {
        return Err(invalid_data("invalid route flag"));
    }
    let mut request = EdgeRouteRequest {
        sid,
        enable: flags[0] == 1,
        ignore: flags[1] == 1,
        ip: None,
        netmask: None,
        gateway: None,
        dns: Vec::new(),
    };
    if request.enable {
        let mut fields = [0; 13];
        broker.read_exact(&mut fields)?;
        request.ip = Some(Ipv4Addr::new(fields[0], fields[1], fields[2], fields[3]));
        request.netmask = Some(Ipv4Addr::new(fields[4], fields[5], fields[6], fields[7]));
        request.gateway = Some(Ipv4Addr::new(fields[8], fields[9], fields[10], fields[11]));
        if !(1..=2).contains(&fields[12]) {
            return Err(invalid_data("invalid DNS count"));
        }
        for _ in 0..fields[12] {
            let mut address = [0; 4];
            broker.read_exact(&mut address)?;
            request.dns.push(Ipv4Addr::from(address));
        }
    }
    if !valid_edge_route_fields(&request) {
        return Err(invalid_data("invalid route fields"));
    }
    Ok(request)
}

fn shadow_dns_auto_request(object: &str, method: &str, data: &[u8]) -> Option<DnsAutoRequest> {
    if object != "cannotlah" || !matches!(method, "set_dns_rebind" | "set_dns_rebind_live") {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 5 || params.get("mode")?.as_str()? != "auto" {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    if !valid_sid(sid) {
        return None;
    }
    Some(DnsAutoRequest {
        sid: sid.to_owned(),
        force_dns: params.get("force_dns")?.as_bool()?,
        override_vpn: params.get("override_vpn")?.as_bool()?,
        rebind_protection: params.get("rebind_protection")?.as_bool()?,
    })
}

const UPGRADE_CONFIG_OK: &[u8] = b"{\"res\":{\"code\":0,\"data\":{}}}";

fn shadow_upgrade_config_request(
    object: &str,
    method: &str,
    data: &[u8],
) -> Option<(String, bool, bool)> {
    if object != "cannotlah" || method != "set_upgrade_config_shadow" {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.as_object()?.len() != 3
        || value.get("object")?.as_str()? != object
        || value.get("method")?.as_str()? != method
    {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 3 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    if !valid_sid(sid) {
        return None;
    }
    Some((
        sid.to_owned(),
        params.get("prompt")?.as_bool()?,
        params.get("upgrade_enable")?.as_bool()?,
    ))
}

fn firmware_check_request(object: &str, method: &str, data: &[u8]) -> Option<String> {
    if object != "cannotlah" || !matches!(method, "check_firmware_local" | "check_firmware_online")
    {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 1 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    valid_sid(sid).then(|| sid.to_owned())
}

struct FirmwareInstallRequest {
    sid: String,
    keep_config: bool,
    keep_package: bool,
}

fn firmware_install_request(
    object: &str,
    method: &str,
    data: &[u8],
) -> Option<FirmwareInstallRequest> {
    if object != "cannotlah" || method != "prepare_firmware_install" {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 3 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    let keep_config = params.get("keep_config")?.as_bool()?;
    let keep_package = params.get("keep_package")?.as_bool()?;
    if !valid_sid(sid) || keep_config != keep_package {
        return None;
    }
    Some(FirmwareInstallRequest {
        sid: sid.to_owned(),
        keep_config,
        keep_package,
    })
}

fn sid_only_request(object: &str, method: &str, data: &[u8]) -> Option<String> {
    if object != "cannotlah"
        || !matches!(
            method,
            "edgerouter_status"
                | "get_edgerouter_live"
                | "get_dns_rebind_live"
                | "led_read"
                | "led_on"
                | "led_off"
        )
    {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 1 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    valid_sid(sid).then(|| sid.to_owned())
}

fn read_edge_status(socket: &Path, sid: &str) -> io::Result<Option<Vec<u8>>> {
    if !authenticated_root(sid)? {
        return Ok(None);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid route status work path"))?;
    root_owned_dir(work)?;
    let helper = work.join("edgerouter-status");
    let meta = fs::symlink_metadata(&helper)?;
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
        return Err(invalid_input("invalid route status helper"));
    }
    let mut child = Command::new("/usr/bin/timeout")
        .arg("10")
        .arg(&helper)
        .arg("--broker")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut response = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| invalid_data("missing route status output"))?
        .take(513)
        .read_to_end(&mut response)?;
    let status = child.wait()?;
    if !status.success() || response.len() > 512 {
        return Err(invalid_data("route status helper failed or oversized"));
    }
    if response.last() == Some(&b'\n') {
        response.pop();
    }
    if !response.starts_with(b"{\"res\":{\"code\":0,\"data\":") || !response.ends_with(b"}}") {
        return Err(invalid_data("route status helper response shape"));
    }
    Ok(Some(response))
}

fn check_online_metadata(socket: &Path, sid: &str) -> io::Result<Option<Value>> {
    if !authenticated_root(sid)? {
        return Ok(None);
    }
    let work =
        work_dir(socket).ok_or_else(|| invalid_input("invalid online metadata work path"))?;
    root_owned_dir(work)?;
    for (name, mode) in [("online-metadata", 0o700), ("metadata-filter.so", 0o500)] {
        let path = work.join(name);
        let metadata = fs::symlink_metadata(path)?;
        if !metadata.file_type().is_file() || metadata.uid() != 0 || metadata.mode() & 0o777 != mode
        {
            return Err(invalid_input("untrusted online metadata executable"));
        }
    }
    let helper = work.join("online-metadata");
    let mut child = Command::new("/usr/bin/timeout")
        .arg("30")
        .arg(&helper)
        .arg("--broker")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()?;
    let mut response = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| invalid_data("missing online metadata output"))?
        .take(16)
        .read_to_end(&mut response)?;
    let status = child.wait()?;
    if !status.success() || response != b"false\n" {
        return Err(io::Error::other(
            "online metadata unavailable or update path unverified",
        ));
    }
    let read_field = |path: &str, expected: &str| -> io::Result<String> {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file() || meta.uid() != 0 || meta.len() > 80 {
            return Err(invalid_input("invalid current firmware field"));
        }
        let value = fs::read_to_string(path)?;
        if value.trim_end() != expected {
            return Err(invalid_input("current firmware changed"));
        }
        Ok(expected.to_owned())
    };
    let version = read_field("/etc/glversion", "4.9.0-op24")?;
    let date = read_field("/etc/version.date", "2026-05-28 14:47:43")?;
    let kind = read_field("/etc/version.type", "beta1")?;
    Ok(Some(
        json!({"current_version":version,"current_compile_time":date,
        "current_type":kind}),
    ))
}

fn fixed_log_request(object: &str, method: &str, data: &[u8]) -> Option<String> {
    if object != "cannotlah" || method != "read_system_log" {
        return None;
    }
    let value: Value = serde_json::from_slice(data).ok()?;
    if value.get("object")?.as_str()? != object || value.get("method")?.as_str()? != method {
        return None;
    }
    let params = value.get("params")?.as_object()?;
    if params.len() != 2 || params.get("lines")?.as_u64()? != 10 {
        return None;
    }
    let sid = params.get("sid")?.as_str()?;
    valid_sid(sid).then(|| sid.to_owned())
}

fn read_fixed_log(socket: &Path, sid: &str) -> io::Result<Option<Value>> {
    if !require_root_session(sid)? {
        return Ok(None);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid log helper work path"))?;
    root_owned_dir(work)?;
    let filter = work.join("logread-filter.so");
    let metadata = fs::symlink_metadata(&filter)?;
    if !metadata.file_type().is_file() || metadata.uid() != 0 || metadata.mode() & 0o022 != 0 {
        return Err(invalid_input("invalid log helper filter"));
    }
    let mut command = Command::new("/sbin/logread");
    command
        .args(["-l", "10"])
        .env_clear()
        .env("LD_PRELOAD", filter)
        .stdin(Stdio::null())
        .stderr(Stdio::piped());
    // The preload connects while root for ubus ACL purposes, then drops
    // privileges and installs seccomp before logread receives log content.
    let mut child = command.stdout(Stdio::piped()).spawn()?;
    let stdout = child
        .stdout
        .take()
        .ok_or_else(|| io::Error::other("missing log output"))?;
    let stderr = child
        .stderr
        .take()
        .ok_or_else(|| io::Error::other("missing log helper status"))?;
    let output_reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        stdout.take(65_537).read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let status_reader = thread::spawn(move || -> io::Result<Vec<u8>> {
        let mut bytes = Vec::new();
        stderr.take(8_193).read_to_end(&mut bytes)?;
        Ok(bytes)
    });
    let deadline = Instant::now() + Duration::from_secs(3);
    let status = loop {
        if let Some(status) = child.try_wait()? {
            break status;
        }
        if Instant::now() >= deadline {
            child.kill()?;
            child.wait()?;
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "fixed log read timed out",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    };
    let output = output_reader
        .join()
        .map_err(|_| io::Error::other("log output reader failed"))??;
    let helper_status = status_reader
        .join()
        .map_err(|_| io::Error::other("log status reader failed"))??;
    if !status.success() || output.len() > 65_536 {
        return Err(io::Error::other(format!(
            "fixed log read exit={:?} bytes={}",
            status.code(),
            output.len()
        )));
    }
    let lines: Vec<&[u8]> = helper_status.split(|byte| *byte == b'\n').collect();
    if helper_status.len() > 8_192
        || [
            b"logread_preinput_boundary=installed".as_slice(),
            b"logread_fd_inventory=single_bus_no_protected".as_slice(),
            b"logread_bus_sendmsg_sealed=-1:1".as_slice(),
            b"logread_bus_write_sealed=-1:1".as_slice(),
            b"logread_bus_writev_sealed=-1:1".as_slice(),
            b"logread_bus_dup_sealed=-1:1".as_slice(),
        ]
        .iter()
        .any(|marker| !lines.contains(marker))
    {
        return Err(io::Error::other("log helper pre-input boundary missing"));
    }
    let log = String::from_utf8_lossy(&output).into_owned();
    Ok(Some(json!({"log":log})))
}

fn work_dir(socket: &Path) -> Option<&Path> {
    if socket.file_name()?.to_str()? != "broker.sock" {
        return None;
    }
    let dir = socket.parent()?;
    if dir.parent()? != Path::new("/tmp") {
        return None;
    }
    let name = dir.file_name()?.to_str()?;
    let suffix = name.strip_prefix("cannotlah-webpath.")?;
    if suffix.len() == 6 && suffix.bytes().all(|b| b.is_ascii_alphanumeric()) {
        Some(dir)
    } else {
        None
    }
}

fn root_owned_dir(path: &Path) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid_input("shadow directory is not root-owned"));
    }
    Ok(())
}

fn authenticated_root(sid: &str) -> io::Result<bool> {
    let request =
        serde_json::to_vec(&json!({"object":"gl-session","method":"session","params":{"sid":sid}}))
            .map_err(invalid_data)?;
    Ok(session_is_root(&forward(&request)?))
}

fn session_is_root(bytes: &[u8]) -> bool {
    let Ok(response) = serde_json::from_slice::<Value>(bytes) else {
        return false;
    };
    response.pointer("/res/aclgroup").and_then(Value::as_str) == Some("root")
}

fn shadow_uci_command(work: &Path, file: &str, args: &[&str]) -> io::Result<Command> {
    if !matches!(
        file,
        "oui-httpd" | "dhcp" | "gl-dns-v2" | "edgerouter" | "upgrade"
    ) {
        return Err(invalid_input("unexpected shadow config"));
    }
    let config = work.join("config");
    let override_dir = work.join("uci-override");
    let delta = work.join("uci-delta");
    for dir in [&config, &override_dir, &delta] {
        root_owned_dir(dir)?;
    }
    let config_file = fs::symlink_metadata(config.join(file))?;
    if !config_file.file_type().is_file()
        || config_file.uid() != 0
        || config_file.mode() & 0o022 != 0
    {
        return Err(invalid_input("shadow config is not root-owned"));
    }
    let mut command = Command::new("/sbin/uci");
    command
        .env_clear()
        .args(["-q", "-c"])
        .arg(&config)
        .arg("-C")
        .arg(&override_dir)
        .arg("-t")
        .arg(&delta)
        .args(args)
        .stdin(Stdio::null())
        .stderr(Stdio::null());
    Ok(command)
}

fn uci_shadow(work: &Path, file: &str, args: &[&str]) -> io::Result<()> {
    let status = shadow_uci_command(work, file, args)?
        .stdout(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("shadow UCI operation failed"))
    }
}

fn uci_shadow_get(work: &Path, file: &str, field: &str) -> io::Result<String> {
    let output = shadow_uci_command(work, file, &["get", field])?.output()?;
    if !output.status.success() || output.stdout.len() > 64 {
        return Err(io::Error::other("shadow UCI read failed"));
    }
    Ok(String::from_utf8(output.stdout)
        .map_err(invalid_data)?
        .trim()
        .to_owned())
}

fn set_shadow_language(socket: &Path, sid: &str, lang: &str) -> io::Result<bool> {
    if !authenticated_root(sid)? {
        return Ok(false);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid shadow path"))?;
    root_owned_dir(work)?;
    let assignment = format!("oui-httpd.main.lang={lang}");
    uci_shadow(work, "oui-httpd", &["set", &assignment])?;
    if let Err(error) = uci_shadow(work, "oui-httpd", &["commit", "oui-httpd"]) {
        let _ = uci_shadow(work, "oui-httpd", &["revert", "oui-httpd"]);
        return Err(error);
    }
    Ok(true)
}

fn live_led(socket: &Path, sid: &str, state: Option<bool>) -> io::Result<Option<Value>> {
    if env::var("CANNOTLAH_LIVE_LED").as_deref() != Ok("1") || !authenticated_root(sid)? {
        return Ok(None);
    }
    let on = system_led(socket, state)?;
    Ok(Some(if state.is_none() {
        json!({"led_enable":on})
    } else {
        json!({})
    }))
}

// The SSH trial and authenticated panel share a fixed kernel interface.
// Recovery takes the same lock and removes the marker before restoring.
fn system_led(socket: &Path, state: Option<bool>) -> io::Result<bool> {
    let dir = work_dir(socket).ok_or_else(|| invalid_input("invalid LED trial"))?;
    root_owned_dir(dir)?;
    let lock = fs::File::open(dir.join("led.lock"))?;
    lock.lock()?;
    let arm = fs::symlink_metadata(dir.join("led.armed"))?;
    if !arm.is_file() || arm.uid() != 0 || arm.mode() & 0o077 != 0 {
        return Err(invalid_input("unarmed LED trial"));
    }
    let led = Path::new("/sys/class/leds/white:system");
    if fs::read_to_string(led.join("max_brightness"))?.trim() != "1"
        || !fs::read_to_string(led.join("trigger"))?
            .split_whitespace()
            .any(|s| s == "[none]")
    {
        return Err(invalid_input("unexpected LED mode"));
    }
    let brightness = led.join("brightness");
    if let Some(on) = state {
        fs::OpenOptions::new()
            .write(true)
            .open(&brightness)?
            .write_all(if on { b"1" } else { b"0" })?;
    }
    let on = match fs::read_to_string(brightness)?.trim() {
        "1" => true,
        "0" => false,
        _ => return Err(invalid_data("unexpected brightness")),
    };
    if state.is_some_and(|expected| expected != on) {
        return Err(invalid_data("LED readback mismatch"));
    }
    Ok(on)
}

fn set_live_language(socket: &Path, sid: &str, lang: &str) -> io::Result<bool> {
    let Some(work) = work_dir(socket) else {
        return Ok(false);
    };
    if env::var("CANNOTLAH_LIVE_LANG").as_deref() != Ok("1")
        || !matches!(lang, "de" | "en" | "es" | "it" | "ja" | "zh-cn" | "zh-tw")
        || !authenticated_root(sid)?
    {
        return Ok(false);
    }
    let backup = fs::symlink_metadata(work.join("live-oui-httpd.before"))?;
    if !backup.file_type().is_file() || backup.uid() != 0 || backup.mode() & 0o077 != 0 {
        return Err(invalid_input("missing root-only live language backup"));
    }
    let config = Path::new("/etc/config/oui-httpd");
    let meta = fs::symlink_metadata(config)?;
    if !meta.file_type().is_file() || meta.uid() != 0 || meta.mode() & 0o022 != 0 {
        return Err(invalid_input("live language config is not root-owned"));
    }
    let assignment = format!("oui-httpd.main.lang={lang}");
    for args in [
        vec!["set", assignment.as_str()],
        vec!["commit", "oui-httpd"],
    ] {
        let status = Command::new("/sbin/uci")
            .env_clear()
            .arg("-q")
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !status.success() {
            return Err(io::Error::other("fixed live language UCI operation failed"));
        }
    }
    Ok(true)
}

fn get_live_language() -> io::Result<Option<Value>> {
    let output = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "get", "oui-httpd.main.lang"])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() || output.stdout.len() > 32 {
        return Err(invalid_data("live language read failed"));
    }
    let lang = std::str::from_utf8(&output.stdout)
        .map_err(invalid_data)?
        .trim_end_matches('\n');
    if !matches!(lang, "de" | "en" | "es" | "it" | "ja" | "zh-cn" | "zh-tw") {
        return Err(invalid_data("unexpected live language"));
    }
    Ok(Some(json!({"lang":lang})))
}

fn set_shadow_dns_rebind(socket: &Path, request: &DnsAutoRequest) -> io::Result<bool> {
    if !authenticated_root(&request.sid)? {
        return Ok(false);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid shadow path"))?;
    root_owned_dir(work)?;
    let expected = |value: bool| if value { "1" } else { "0" };
    if uci_shadow_get(work, "gl-dns-v2", "gl-dns-v2.@dns[0].mode")? != "auto"
        || uci_shadow_get(work, "gl-dns-v2", "gl-dns-v2.@dns[0].force_dns")?
            != expected(request.force_dns)
        || uci_shadow_get(work, "gl-dns-v2", "gl-dns-v2.@dns[0].override_vpn")?
            != expected(request.override_vpn)
    {
        return Ok(false);
    }
    let assignment = format!(
        "dhcp.@dnsmasq[0].rebind_protection={}",
        expected(request.rebind_protection)
    );
    uci_shadow(work, "dhcp", &["set", &assignment])?;
    if let Err(error) = uci_shadow(work, "dhcp", &["commit", "dhcp"]) {
        let _ = uci_shadow(work, "dhcp", &["revert", "dhcp"]);
        return Err(error);
    }
    Ok(true)
}

fn set_shadow_upgrade_config(
    socket: &Path,
    sid: &str,
    prompt: bool,
    upgrade_enable: bool,
) -> io::Result<bool> {
    if !authenticated_root(sid)? {
        return Ok(false);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid upgrade shadow path"))?;
    root_owned_dir(work)?;
    if uci_shadow_get(work, "upgrade", "upgrade.general")? != "service" {
        return Ok(false);
    }
    let bit = |value| if value { "1" } else { "0" };
    let prompt_value = format!("upgrade.general.prompt={}", bit(prompt));
    let enabled_value = format!("upgrade.general.upgrade_enable={}", bit(upgrade_enable));
    let result = (|| -> io::Result<()> {
        uci_shadow(work, "upgrade", &["set", &prompt_value])?;
        uci_shadow(work, "upgrade", &["set", &enabled_value])?;
        uci_shadow(work, "upgrade", &["commit", "upgrade"])?;
        if uci_shadow_get(work, "upgrade", "upgrade.general.prompt")? != bit(prompt)
            || uci_shadow_get(work, "upgrade", "upgrade.general.upgrade_enable")?
                != bit(upgrade_enable)
        {
            return Err(invalid_data("upgrade shadow readback differs"));
        }
        Ok(())
    })();
    if result.is_err() {
        let _ = uci_shadow(work, "upgrade", &["revert", "upgrade"]);
    }
    result?;
    Ok(true)
}

fn set_shadow_edgerouter(socket: &Path, request: &EdgeRouteRequest) -> io::Result<bool> {
    if !valid_edge_route_fields(request) || !authenticated_root(&request.sid)? {
        return Ok(false);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid route shadow path"))?;
    root_owned_dir(work)?;
    let route = |args: &[&str]| uci_shadow(work, "edgerouter", args);
    let result = (|| -> io::Result<()> {
        route(&["set", "edgerouter.global=global"])?;
        route(&[
            "set",
            if request.enable {
                "edgerouter.global.enabled=1"
            } else {
                "edgerouter.global.enabled=0"
            },
        ])?;
        if request.enable {
            let ip = request
                .ip
                .ok_or_else(|| invalid_input("missing route IP"))?;
            let mask = request
                .netmask
                .ok_or_else(|| invalid_input("missing route mask"))?;
            let gateway = request
                .gateway
                .ok_or_else(|| invalid_input("missing route gateway"))?;
            let start = if gateway.octets()[3] == 1 { 2 } else { 1 };
            let end = if gateway.octets()[3] == 254 { 253 } else { 254 };
            route(&["set", "edgerouter.wandhcp=dhcp"])?;
            for assignment in [
                format!("edgerouter.wandhcp.ignore={}", u8::from(request.ignore)),
                format!("edgerouter.wandhcp.ip={ip}"),
                format!("edgerouter.wandhcp.netmask={mask}"),
                format!("edgerouter.wandhcp.gateway={gateway}"),
                format!("edgerouter.wandhcp.start={start}"),
                format!("edgerouter.wandhcp.end={end}"),
            ] {
                route(&["set", &assignment])?;
            }
            route(&["delete", "edgerouter.wandhcp.dns"]).ok();
            for address in &request.dns {
                route(&["add_list", &format!("edgerouter.wandhcp.dns={address}")])?;
            }
        }
        route(&["commit", "edgerouter"])
    })();
    if let Err(error) = result {
        let _ = route(&["revert", "edgerouter"]);
        return Err(error);
    }
    Ok(true)
}

fn uci_live_get(field: &str) -> io::Result<String> {
    let output = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "get", field])
        .output()?;
    if !output.status.success() || output.stdout.len() > 64 {
        return Err(io::Error::other("live UCI read failed"));
    }
    Ok(String::from_utf8(output.stdout)
        .map_err(invalid_data)?
        .trim()
        .to_owned())
}

fn uci_live(args: &[&str]) -> io::Result<()> {
    let status = Command::new("/sbin/uci")
        .env_clear()
        .arg("-q")
        .args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if status.success() {
        Ok(())
    } else {
        Err(io::Error::other("fixed live UCI operation failed"))
    }
}

fn uci_live_optional(key: &str) -> io::Result<Option<String>> {
    if !matches!(
        key,
        "edgerouter.global.enabled"
            | "edgerouter.wandhcp.ignore"
            | "edgerouter.wandhcp.ip"
            | "edgerouter.wandhcp.netmask"
            | "edgerouter.wandhcp.gateway"
            | "edgerouter.wandhcp.dns"
    ) {
        return Err(invalid_input("invalid route read key"));
    }
    let output = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "get", key])
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    if output.stdout.len() > 128 {
        return Err(invalid_data("route read too large"));
    }
    Ok(Some(
        String::from_utf8(output.stdout)
            .map_err(invalid_data)?
            .trim_end_matches('\n')
            .to_owned(),
    ))
}

fn live_edgerouter_config(sid: &str) -> io::Result<Option<Value>> {
    if !authenticated_root(sid)? {
        return Ok(None);
    }
    let enabled = uci_live_optional("edgerouter.global.enabled")?.unwrap_or_else(|| "0".into());
    let ignore = uci_live_optional("edgerouter.wandhcp.ignore")?.unwrap_or_default();
    if !matches!(enabled.as_str(), "0" | "1") || !matches!(ignore.as_str(), "" | "0" | "1") {
        return Err(invalid_data("unexpected route flags"));
    }
    let mut config = serde_json::Map::new();
    config.insert("enable".into(), json!(enabled != "0"));
    config.insert("ignore".into(), json!(ignore != "0"));
    for (key, field) in [
        ("edgerouter.wandhcp.ip", "ip"),
        ("edgerouter.wandhcp.netmask", "netmask"),
        ("edgerouter.wandhcp.gateway", "gateway"),
    ] {
        if let Some(value) = uci_live_optional(key)? {
            let address: Ipv4Addr = value.parse().map_err(invalid_data)?;
            config.insert(field.into(), json!(address.to_string()));
        }
    }
    if let Some(value) = uci_live_optional("edgerouter.wandhcp.dns")? {
        let dns = value
            .split_ascii_whitespace()
            .map(|word| word.parse::<Ipv4Addr>().map(|addr| addr.to_string()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(invalid_data)?;
        if dns.is_empty() || dns.len() > 4 {
            return Err(invalid_data("unexpected route DNS count"));
        }
        config.insert("dns".into(), json!(dns));
    }
    Ok(Some(Value::Object(config)))
}

fn live_route_watchdog_ready(web_work: &Path) -> io::Result<bool> {
    let marker = web_work.join("live-route-watchdog");
    let metadata = match fs::symlink_metadata(&marker) {
        Ok(value) => value,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > 64
    {
        return Ok(false);
    }
    let value = fs::read_to_string(marker)?;
    let Some(suffix) = value
        .trim_end_matches('\n')
        .strip_prefix("/tmp/cannotlah-route-rollback.")
    else {
        return Ok(false);
    };
    if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
        return Ok(false);
    }
    let route_work = Path::new(value.trim_end_matches('\n'));
    let route_meta = fs::symlink_metadata(route_work)?;
    if !route_meta.file_type().is_dir()
        || route_meta.uid() != 0
        || route_meta.mode() & 0o777 != 0o700
        || !route_work.join("ready").is_file()
        || route_work.join("done").exists()
    {
        return Ok(false);
    }
    let service = Command::new("/bin/ubus")
        .args([
            "-S",
            "call",
            "service",
            "list",
            r#"{"name":"cannotlah-route-rollback"}"#,
        ])
        .env_clear()
        .output()?;
    if !service.status.success() || service.stdout.len() > 16384 {
        return Ok(false);
    }
    let value: Value = serde_json::from_slice(&service.stdout).map_err(invalid_data)?;
    let instance = &value["cannotlah-route-rollback"]["instances"]["instance1"];
    if instance["running"] != true
        || instance["command"]
            != json!([
                "/usr/bin/timeout",
                "100",
                route_work.join("watchdog").to_string_lossy(),
                "--watchdog",
                route_work.to_string_lossy()
            ])
    {
        return Ok(false);
    }
    for (path, expected) in [
        (
            "/etc/config/edgerouter",
            "38b2ee4318afe2c180f4ccafc8d5b14b200f88cbe15599e277f58320e91aa96b",
        ),
        (
            "/etc/config/network",
            "298c4d489fd34c29316ed371686222d10abf7c8a57336eeaa62c7bb5cd7bcc5f",
        ),
        (
            "/etc/config/dhcp",
            "5e85bd8c049c33d24b7489c16c55bb2496764786e26ac42ce5cb405e04528d3c",
        ),
        (
            "/etc/config/firewall",
            "d48be2ce861955158a195270f42c4f0060f3710faf87a8379dab5092c738d008",
        ),
        (
            "/etc/config/parental_control",
            "8ffe1ff82909e7745f27905128b9d0d3e6bdd01868497f4541e1173ed6a0920b",
        ),
        (
            "/etc/config/parental_control_v2",
            "711c0335bcf2e8e366756c77877d64cfc0e22f24e4e911a4b13eaa90119b8acf",
        ),
    ] {
        let meta = fs::symlink_metadata(path)?;
        if !meta.file_type().is_file()
            || meta.uid() != 0
            || format!("{:x}", Sha256::digest(fs::read(path)?)) != expected
        {
            return Ok(false);
        }
    }
    Ok(uci_live_get("edgerouter.global.enabled")? == "0"
        && !Command::new("/sbin/uci")
            .env_clear()
            .args(["-q", "get", "network.wan_ori"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success()
        && !Path::new("/usr/share/nftables.d/chain-pre/forward/02-edg.nft").exists()
        && !Path::new("/usr/share/nftables.d/chain-pre/input/02-edg.nft").exists())
}

fn set_live_edgerouter(socket: &Path, request: &EdgeRouteRequest) -> io::Result<bool> {
    let Some(work) = work_dir(socket) else {
        return Ok(false);
    };
    if env::var("CANNOTLAH_LIVE_ROUTE").as_deref() != Ok("1")
        || !fixed_live_edge_route(request)
        || !require_root_session(&request.sid)?
        || !live_route_watchdog_ready(work)?
    {
        return Ok(false);
    }
    root_owned_dir(work)?;
    for assignment in [
        "edgerouter.global.enabled=1",
        "edgerouter.wandhcp.ignore=1",
        "edgerouter.wandhcp.ip=192.168.99.2",
        "edgerouter.wandhcp.netmask=255.255.255.0",
        "edgerouter.wandhcp.gateway=192.168.99.1",
        "edgerouter.wandhcp.start=2",
        "edgerouter.wandhcp.end=254",
    ] {
        uci_live(&["set", assignment])?;
    }
    let _ = uci_live(&["delete", "edgerouter.wandhcp.dns"]);
    for assignment in [
        "edgerouter.wandhcp.dns=192.168.99.1",
        "edgerouter.wandhcp.dns=1.1.1.1",
    ] {
        uci_live(&["add_list", assignment])?;
    }
    uci_live(&["commit", "edgerouter"])?;
    // The firmware restart briefly interrupts the admin connection. Run only
    // this fixed operation after the RPC response has had time to leave nginx.
    // The independent routing watchdog restores the baseline if it fails.
    Command::new("/proc/self/exe")
        .arg("--fixed-route-restart")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    Ok(true)
}

fn fixed_route_restart() -> io::Result<()> {
    thread::sleep(Duration::from_millis(750));
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
        || uci_live_get("edgerouter.global.enabled")? != "1"
    {
        return Err(io::Error::other("fixed route restart precondition changed"));
    }
    let status = Command::new("/usr/bin/timeout")
        .args(["10", "/etc/init.d/edgerouter", "restart"])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("fixed live route restart failed"));
    }
    Ok(())
}

fn restart_dnsmasq() -> io::Result<()> {
    let mut child = Command::new("/etc/init.d/dnsmasq")
        .arg("restart")
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .process_group(0)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let deadline = Instant::now() + Duration::from_secs(12);
    loop {
        if let Some(status) = child.try_wait()? {
            return if status.success() {
                Ok(())
            } else {
                Err(io::Error::other("fixed dnsmasq restart failed"))
            };
        }
        if Instant::now() >= deadline {
            unsafe { kill(-(child.id() as i32), 9) };
            let _ = child.kill();
            let _ = child.wait();
            return Err(io::Error::new(
                io::ErrorKind::TimedOut,
                "dnsmasq restart timed out",
            ));
        }
        thread::sleep(Duration::from_millis(20));
    }
}

fn set_live_dns_rebind(socket: &Path, request: &DnsAutoRequest) -> io::Result<bool> {
    let Some(work) = work_dir(socket) else {
        return Ok(false);
    };
    if env::var("CANNOTLAH_LIVE_DNS").as_deref() != Ok("1") || !require_root_session(&request.sid)?
    {
        return Ok(false);
    }
    let backup = work.join("live-dhcp.before");
    let backup_meta = fs::symlink_metadata(&backup)?;
    let config = Path::new("/etc/config/dhcp");
    let config_meta = fs::symlink_metadata(config)?;
    if !backup_meta.file_type().is_file()
        || backup_meta.uid() != 0
        || backup_meta.mode() & 0o077 != 0
        || !config_meta.file_type().is_file()
        || config_meta.uid() != 0
        || config_meta.mode() & 0o022 != 0
    {
        return Err(invalid_input("live DNS backup or config is not root-only"));
    }
    let expected = |value: bool| if value { "1" } else { "0" };
    if uci_live_get("gl-dns-v2.@dns[0].mode")? != "auto"
        || uci_live_get("gl-dns-v2.@dns[0].force_dns")? != expected(request.force_dns)
        || uci_live_get("gl-dns-v2.@dns[0].override_vpn")? != expected(request.override_vpn)
    {
        return Ok(false);
    }
    let assignment = format!(
        "dhcp.@dnsmasq[0].rebind_protection={}",
        expected(request.rebind_protection)
    );
    let result = uci_live(&["set", &assignment])
        .and_then(|()| uci_live(&["commit", "dhcp"]))
        .and_then(|()| restart_dnsmasq());
    if let Err(error) = result {
        fs::copy(&backup, config)?;
        fs::set_permissions(config, fs::Permissions::from_mode(0o600))?;
        restart_dnsmasq()?;
        return Err(error);
    }
    Ok(true)
}

fn live_dns_rebind(sid: &str) -> io::Result<Option<Value>> {
    if env::var("CANNOTLAH_LIVE_DNS").as_deref() != Ok("1") || !authenticated_root(sid)? {
        return Ok(None);
    }
    let value = uci_live_get("dhcp.@dnsmasq[0].rebind_protection")?;
    let flag = match value.as_str() {
        "0" => false,
        "1" => true,
        _ => return Err(invalid_data("unexpected live DNS rebind value")),
    };
    Ok(Some(json!({"rebind_protection":flag})))
}

fn check_staged_firmware(socket: &Path, sid: &str, keep_config: bool) -> io::Result<Option<Value>> {
    if !authenticated_root(sid)? {
        return Ok(None);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid firmware work path"))?;
    root_owned_dir(work)?;
    let image = work.join("firmware.img");
    let metadata = match fs::symlink_metadata(&image) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(Some(json!({"status":5,"sha256":""})));
        }
        Err(error) => return Err(error),
    };
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o077 != 0
        || !(1..=128 * 1024 * 1024).contains(&metadata.len())
    {
        return Err(invalid_input("invalid staged firmware metadata"));
    }
    let verifier = work.join("firmware-check.sh");
    let script = fs::symlink_metadata(&verifier)?;
    if !script.file_type().is_file() || script.uid() != 0 || script.mode() & 0o077 != 0 {
        return Err(invalid_input("invalid firmware verifier"));
    }
    let verify_mode = if keep_config {
        "staged-factory-keep-test"
    } else {
        "staged-factory-test"
    };
    let source_marker = format!("board_compatibility=matched source={verify_mode}");
    let choice_marker: &[u8] = if keep_config {
        b"factory_sysupgrade_option=keep"
    } else {
        b"factory_sysupgrade_option=discard"
    };
    let output = Command::new("/usr/bin/timeout")
        .arg("120")
        .arg("/bin/sh")
        .arg(&verifier)
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .env("CANNOTLAH_VERIFY_MODE", verify_mode)
        .env("CANNOTLAH_STAGE_WORK", work)
        .stdin(Stdio::null())
        .output()?;
    if !output.status.success()
        || !output
            .stdout
            .windows(source_marker.len())
            .any(|bytes| bytes == source_marker.as_bytes())
        || !output
            .stdout
            .windows(b"factory_sysupgrade_test=passed flash_not_entered=yes".len())
            .any(|bytes| bytes == b"factory_sysupgrade_test=passed flash_not_entered=yes")
        || !output
            .stdout
            .windows(b"protected_hashes=matched host_upgrade_path_absent=yes".len())
            .any(|bytes| bytes == b"protected_hashes=matched host_upgrade_path_absent=yes")
        || !output
            .stdout
            .windows(choice_marker.len())
            .any(|bytes| bytes == choice_marker)
    {
        return Err(io::Error::other("fixed staged firmware check failed"));
    }
    Ok(Some(
        json!({"status":0,"version":"4.9.0-op24","firmware_type":"beta1",
        "sha256":"320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750"}),
    ))
}

fn prepare_firmware_install(socket: &Path, request: &FirmwareInstallRequest) -> io::Result<bool> {
    if request.keep_config != request.keep_package {
        return Ok(false);
    }
    let Some(data) = check_staged_firmware(socket, &request.sid, request.keep_config)? else {
        return Ok(false);
    };
    if data.get("status").and_then(Value::as_u64) != Some(0)
        || data.get("sha256").and_then(Value::as_str)
            != Some("320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750")
    {
        return Ok(false);
    }
    let handler = fs::read("/usr/lib/oui-httpd/rpc/upgrade")?;
    if format!("{:x}", Sha256::digest(handler))
        != "e1ef6269fc5a0fa522cc74eb35bea37f8a88f016c83b11f8246542ac4f748cdf"
        || Path::new("/tmp/firmware.img").exists()
    {
        return Ok(false);
    }
    let work = work_dir(socket).ok_or_else(|| invalid_input("invalid firmware work path"))?;
    let start = Instant::now();
    let mut before = Rusage::default();
    let measured = unsafe { getrusage(0, &mut before) } == 0;
    let staged = stage_install_image(work);
    let mut after = Rusage::default();
    if measured && unsafe { getrusage(0, &mut after) } == 0 {
        let cpu_before = micros(before.user) + micros(before.system);
        let cpu_after = micros(after.user) + micros(after.system);
        let action = match &staged {
            Ok(true) => "linked",
            Ok(false) => "reused",
            Err(_) => "failed",
        };
        eprintln!(
            "firmware_ready_copy action={action} wall_us={} cpu_us={} broker_peak_rss_kib={}",
            start.elapsed().as_micros(),
            cpu_after - cpu_before,
            after.maxrss_kib
        );
    }
    staged?;
    Ok(true)
}

const INSTALL_IMAGE_SIZE: u64 = 75_607_989;
const INSTALL_IMAGE_DIGEST: &str =
    "320902010e976ce82843b121569913c4b1b2727df3a6ffbd0b2390a828c1e750";

fn stage_install_image(work: &Path) -> io::Result<bool> {
    root_owned_dir(work)?;
    let ready = work.join("firmware.ready");
    let source = work.join("firmware.img");
    let path_meta = fs::symlink_metadata(&source)?;
    if !path_meta.file_type().is_file() {
        return Err(invalid_input("source firmware is not a regular file"));
    }
    let input = fs::File::open(&source)?;
    let meta = input.metadata()?;
    if !meta.is_file()
        || meta.dev() != path_meta.dev()
        || meta.ino() != path_meta.ino()
        || meta.uid() != 0
        || meta.mode() & 0o777 != 0o600
        || meta.len() != INSTALL_IMAGE_SIZE
    {
        return Err(invalid_input("invalid source firmware metadata"));
    }
    let old = match fs::symlink_metadata(&ready) {
        Ok(old) => {
            if !old.file_type().is_file()
                || old.uid() != 0
                || old.mode() & 0o777 != 0o600
                || old.len() != INSTALL_IMAGE_SIZE
            {
                return Err(invalid_input("invalid ready firmware metadata"));
            }
            let file = fs::File::open(&ready)?;
            let mut hasher = Sha256::new();
            let total = io::copy(&mut file.take(INSTALL_IMAGE_SIZE + 1), &mut hasher)?;
            if total != INSTALL_IMAGE_SIZE
                || format!("{:x}", hasher.finalize()) != INSTALL_IMAGE_DIGEST
            {
                return Err(invalid_input("ready firmware digest changed"));
            }
            Some(old)
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => None,
        Err(error) => return Err(error),
    };
    if old
        .as_ref()
        .is_some_and(|old| old.dev() == meta.dev() && old.ino() == meta.ino())
    {
        return Ok(false);
    }
    let mut hasher = Sha256::new();
    let total = io::copy(&mut input.take(INSTALL_IMAGE_SIZE + 1), &mut hasher)?;
    if total != INSTALL_IMAGE_SIZE || format!("{:x}", hasher.finalize()) != INSTALL_IMAGE_DIGEST {
        return Err(invalid_input(
            "source firmware digest changed during staging",
        ));
    }
    if old.is_some() {
        fs::remove_file(&ready)?;
    }
    fs::hard_link(&source, &ready)?;
    let linked = fs::symlink_metadata(&ready)?;
    if !linked.file_type().is_file()
        || linked.dev() != meta.dev()
        || linked.ino() != meta.ino()
        || linked.uid() != 0
        || linked.mode() & 0o777 != 0o600
        || linked.len() != INSTALL_IMAGE_SIZE
    {
        let _ = fs::remove_file(&ready);
        return Err(invalid_input(
            "ready firmware is not the verified source inode",
        ));
    }
    Ok(true)
}

fn mediated_proxy(role: Role, data: &[u8]) -> io::Result<Vec<u8>> {
    if role_for(data) != Some(role) {
        return Err(invalid_data("wrong mediator role"));
    }
    let (object, method) = method(data)?;
    eprintln!("mediated={role:?} object={object} method={method}");
    bus::proxy(bus::PROXY, data, MAX_RESPONSE as usize)
}

fn forward(data: &[u8]) -> io::Result<Vec<u8>> {
    let role = role_for(data).ok_or_else(|| invalid_data("invalid upstream request"))?;
    bus::call(role, data)
}

// Only the fixed log reader and the separately enabled service changes
// require root access to the factory bus. This endpoint accepts no JSON,
// commands, service names, DNS addresses or worker-selected paths.
fn privileged(socket: &Path, data: &[u8]) -> io::Result<Vec<u8>> {
    let (op, sid) = data
        .split_first()
        .ok_or_else(|| invalid_data("missing operation"))?;
    if *op == b'K' {
        let Some((&code, raw)) = sid.split_first() else {
            return Err(invalid_data("missing board action"));
        };
        let session = std::str::from_utf8(raw).map_err(invalid_data)?;
        if !board::service_code(code)
            && !matches!(code, 22 | 24 | 26 | 27 | 36 | 37 | 43..=45 | 47 | 49 | 51..=70 | 74..=79 | 84..=89 | 91..=94 | 96..=99 | 104..=109 | 121..=129 | 136)
            || !valid_sid(session)
        {
            return Err(invalid_data("invalid board action"));
        }
        if board::service_code(code) {
            return board::service_read(socket, session, code);
        }
        return Ok(vec![board::apply(socket, session, code)? as u8]);
    }
    let (flags, sid) = if *op == b'T' && sid.len() >= 3 {
        sid.split_at(3)
    } else {
        (&[][..], sid)
    };
    let sid = std::str::from_utf8(sid).map_err(invalid_data)?;
    if !valid_sid(sid) || flags.iter().any(|f| *f > 1) {
        return Err(invalid_data("invalid operation fields"));
    }
    match op {
        b'G' => serde_json::to_vec(&read_fixed_log(socket, sid)?).map_err(invalid_data),
        b'T' if flags.len() == 3 && env::var("CANNOTLAH_LIVE_DNS").as_deref() == Ok("1") => {
            let request = DnsAutoRequest {
                sid: sid.into(),
                force_dns: flags[0] != 0,
                override_vpn: flags[1] != 0,
                rebind_protection: flags[2] != 0,
            };
            Ok(vec![set_live_dns_rebind(socket, &request)? as u8])
        }
        b'Q' if env::var("CANNOTLAH_LIVE_ROUTE").as_deref() == Ok("1") => {
            let request = EdgeRouteRequest {
                sid: sid.into(),
                enable: true,
                ignore: true,
                ip: Some([192, 168, 99, 2].into()),
                netmask: Some([255, 255, 255, 0].into()),
                gateway: Some([192, 168, 99, 1].into()),
                dns: vec![[192, 168, 99, 1].into(), [1, 1, 1, 1].into()],
            };
            Ok(vec![set_live_edgerouter(socket, &request)? as u8])
        }
        _ => Err(invalid_data("operation disabled")),
    }
}
fn call_operation(prefix: &[u8], sid: &str) -> io::Result<Vec<u8>> {
    bus::call(Role::Operations, &[prefix, sid.as_bytes()].concat())
}
fn require_root_session(sid: &str) -> io::Result<bool> {
    if !valid_sid(sid) {
        return Ok(false);
    }
    let request = serde_json::to_vec(
        &json!({"object":"gl-session","method":"session","params":{"sid":sid}}),
    )?;
    Ok(session_is_root(&bus::proxy(bus::FACTORY, &request, 8192)?))
}

fn start_mediators(path: &Path) -> io::Result<()> {
    for role in [Role::Session, Role::Status] {
        bus::start(role, move |data| mediated_proxy(role, data))?;
    }
    bus::start(Role::Operations, |data| privileged(path, data))?;
    bus::hide_bus(false)?;
    for (role, request) in [
        (Role::Status, CHALLENGE),
        (Role::Session, SYSTEM_BOARD),
        (Role::Operations, b"X" as &[u8]),
    ] {
        if bus::call(role, request).err().map(|e| e.kind()) != Some(io::ErrorKind::PermissionDenied)
        {
            return Err(invalid_data("unexpected mediator permission"));
        }
    }
    eprintln!("mediator_cross_role_denied=yes");
    Ok(())
}

// The root process checks this byte grammar without deserializing a worker
// request. The confined parser constructs each canonical JSON value first.
fn role_for(data: &[u8]) -> Option<Role> {
    if data == CHALLENGE {
        return Some(Role::Session);
    }
    if data == SYSTEM_INFO || data == SYSTEM_BOARD {
        return Some(Role::Status);
    }
    for device in ["phy0", "phy1"] {
        if data
            == serde_json::to_vec(
                &json!({"object":"iwinfo","method":"freqlist","params":{"device":device}}),
            )
            .unwrap_or_default()
        {
            return Some(Role::Status);
        }
    }
    for (object, method) in [
        ("gl-clients", "status"),
        ("repeater", "status"),
        ("edgerouter", "get_config"),
        ("cellular.modem", "info"),
        ("gl-dpi", "get_dpi_status"),
    ] {
        if data
            == serde_json::to_vec(&json!({"object":object,"method":method,"params":{}}))
                .unwrap_or_default()
        {
            return Some(Role::Status);
        }
    }
    for interface in STATUS_INTERFACES {
        let object = format!("network.interface.{interface}");
        if data
            == serde_json::to_vec(&json!({"object":object,"method":"status","params":{}}))
                .unwrap_or_default()
        {
            return Some(Role::Status);
        }
    }
    const LOGIN_PREFIX: &[u8] =
        b"{\"method\":\"login\",\"object\":\"gl-session\",\"params\":{\"hash\":\"";
    const LOGIN_SUFFIX: &[u8] = b"\",\"username\":\"root\"}}";
    if let Some(hash) = data
        .strip_prefix(LOGIN_PREFIX)
        .and_then(|v| v.strip_suffix(LOGIN_SUFFIX))
    {
        return (hash.len() == 64
            && hash
                .iter()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(b)))
        .then_some(Role::Session);
    }
    for method in ["session", "touch", "logout"] {
        let prefix =
            format!("{{\"method\":\"{method}\",\"object\":\"gl-session\",\"params\":{{\"sid\":\"");
        if let Some(sid) = data
            .strip_prefix(prefix.as_bytes())
            .and_then(|v| v.strip_suffix(b"\"}}"))
            && (16..=128).contains(&sid.len())
            && sid
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || b"_-".contains(b))
        {
            return Some(Role::Session);
        }
    }
    None
}

mod worker_message;
use worker_message::Message;
#[cfg(test)]
use worker_message::edge_route_bytes;

mod board;
mod broker_operation;
use broker_operation::parent_call;

#[cfg(target_os = "linux")]
fn probe_parser_boundary() {
    for name in ["mnt", "net"] {
        if let Ok(namespace) = fs::read_link(format!("/proc/self/ns/{name}")) {
            eprintln!("broker_parser_{name}_namespace={}", namespace.display());
        }
    }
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
            eprintln!("broker_parser_{line}");
        }
    }
    for (name, number, argument) in [
        ("setuid", 146isize, 0usize),
        ("execve", 221, c"/bin/true".as_ptr() as usize),
        ("socket4", 198, 2),
    ] {
        let result = unsafe { syscall(number, argument, 0usize, 0usize) };
        eprintln!(
            "broker_parser_probe_{name}={result}:{}",
            io::Error::last_os_error().raw_os_error().unwrap_or(0)
        );
    }
    let result = unsafe {
        syscall(
            56,
            -100isize,
            c"/etc/config/network".as_ptr(),
            1usize,
            0usize,
        )
    };
    eprintln!(
        "broker_parser_probe_config_write={result}:{}",
        io::Error::last_os_error().raw_os_error().unwrap_or(0)
    );
    for path in [
        "/var/run/ubus/ubus.sock",
        "/tmp/gl_clients.sock",
        "/dev/log",
    ] {
        eprintln!(
            "broker_parser_host_socket_hidden={path}:{}",
            !Path::new(path).exists()
        );
    }
}

#[cfg(not(target_os = "linux"))]
fn probe_parser_boundary() {}

fn handle_child(mut stream: UnixStream, mut broker: UnixStream) -> io::Result<()> {
    stream.set_read_timeout(Some(Duration::from_secs(5)))?;
    stream.set_write_timeout(Some(Duration::from_secs(5)))?;
    broker.set_read_timeout(Some(Duration::from_secs(7)))?;
    broker.set_write_timeout(Some(Duration::from_secs(7)))?;
    let data = read_frame(&mut stream)?;
    let (object, method) = match method(&data) {
        Ok(names) => names,
        Err(error) => {
            eprintln!("rejected={error}");
            stream.write_all(b"{\"err\":\"denied\"}")?;
            return Ok(());
        }
    };
    eprintln!("request={object}.{method}"); // names only; never log parameters
    if object == "cannotlah" && method == "board" {
        let Some((sid, code, group)) = board::request(&data) else {
            stream.write_all(br#"{"res":{"code":-32000,"data":null}}"#)?;
            return Ok(());
        };
        stream.write_all(&Message::Board(&sid, code, group).call(&mut broker)?)?;
        return Ok(());
    }
    if object == "cannotlah" && method == "get_lang_live" {
        let request: Value = serde_json::from_slice(&data)?;
        if request.as_object().is_none_or(|map| map.len() != 3)
            || !matches!(request.get("params"), Some(Value::Object(map)) if map.is_empty())
                && !matches!(request.get("params"), Some(Value::Array(items)) if items.is_empty())
        {
            eprintln!("decision=denied:cannotlah.get_lang_live");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        }
        stream.write_all(&Message::Language.call(&mut broker)?)?;
        return Ok(());
    }
    if object == "cannotlah"
        && matches!(
            method.as_str(),
            "set_edgerouter_shadow" | "set_edgerouter_live"
        )
    {
        let Some(request) = edge_route_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.{method}");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        let live = method == "set_edgerouter_live";
        if live {
            unsafe { alarm(30) };
            broker.set_read_timeout(Some(Duration::from_secs(25)))?;
        }
        stream.write_all(
            &Message::Route {
                live,
                request: &request,
            }
            .call(&mut broker)?,
        )?;
        return Ok(());
    }
    if object == "cannotlah"
        && matches!(
            method.as_str(),
            "edgerouter_status"
                | "get_edgerouter_live"
                | "get_dns_rebind_live"
                | "led_read"
                | "led_on"
                | "led_off"
        )
    {
        let Some(sid) = sid_only_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.{method}");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        unsafe { alarm(15) };
        broker.set_read_timeout(Some(Duration::from_secs(12)))?;
        stream.write_all(
            &(match method.as_str() {
                "led_read" => Message::Led(&sid, None),
                "led_on" => Message::Led(&sid, Some(true)),
                "led_off" => Message::Led(&sid, Some(false)),
                "edgerouter_status" => Message::Status(&sid),
                "get_edgerouter_live" => Message::RouteConfig(&sid),
                _ => Message::DnsConfig(&sid),
            })
            .call(&mut broker)?,
        )?;
        return Ok(());
    }
    if object == "cannotlah" && matches!(method.as_str(), "set_lang" | "set_lang_live") {
        let Some((sid, lang)) = shadow_language_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.{method}");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        stream.write_all(
            &Message::SetLanguage {
                live: method == "set_lang_live",
                sid: &sid,
                lang: &lang,
            }
            .call(&mut broker)?,
        )?;
        return Ok(());
    }
    if object == "cannotlah" && method == "set_upgrade_config_shadow" {
        let Some((sid, prompt, upgrade_enable)) =
            shadow_upgrade_config_request(&object, &method, &data)
        else {
            eprintln!("decision=denied:cannotlah.set_upgrade_config_shadow");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        stream.write_all(
            &Message::Upgrade {
                sid: &sid,
                prompt,
                upgrade_enable,
            }
            .call(&mut broker)?,
        )?;
        return Ok(());
    }
    if object == "cannotlah" && matches!(method.as_str(), "set_dns_rebind" | "set_dns_rebind_live")
    {
        let Some(request) = shadow_dns_auto_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.{method}");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        let live = method == "set_dns_rebind_live";
        if live {
            unsafe { alarm(35) };
            broker.set_read_timeout(Some(Duration::from_secs(25)))?;
        }
        stream.write_all(
            &Message::Dns {
                live,
                request: &request,
            }
            .call(&mut broker)?,
        )?;
        return Ok(());
    }
    if object == "cannotlah"
        && matches!(
            method.as_str(),
            "check_firmware_local" | "check_firmware_online"
        )
    {
        let Some(sid) = firmware_check_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.{method}");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        let online = method == "check_firmware_online";
        unsafe { alarm(if online { 40 } else { 150 }) };
        broker.set_read_timeout(Some(Duration::from_secs(if online { 35 } else { 145 })))?;
        stream.write_all(&Message::Firmware { online, sid: &sid }.call(&mut broker)?)?;
        return Ok(());
    }
    if object == "cannotlah" && method == "prepare_firmware_install" {
        let Some(request) = firmware_install_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.prepare_firmware_install");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        unsafe { alarm(150) };
        broker.set_read_timeout(Some(Duration::from_secs(145)))?;
        stream.write_all(&Message::Install(&request).call(&mut broker)?)?;
        return Ok(());
    }
    if object == "cannotlah" && method == "read_system_log" {
        let Some(sid) = fixed_log_request(&object, &method, &data) else {
            eprintln!("decision=denied:cannotlah.read_system_log");
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
            return Ok(());
        };
        stream.write_all(&Message::Log(&sid).call(&mut broker)?)?;
        return Ok(());
    }
    let Some(request) = fixed_request(&object, &method, &data) else {
        eprintln!("decision=denied:{object}.{method}");
        // The vendor alive handler dereferences res.code without checking
        // for nil. Preserve its expected response shape for an empty SID.
        if object == "gl-session" && method == "touch" {
            stream.write_all(b"{\"res\":{\"code\":-32000,\"data\":null}}")?;
        } else {
            stream.write_all(b"{\"err\":\"denied\"}")?;
        }
        return Ok(());
    };
    eprintln!("decision=allowed:{object}.{method}");
    // Recreate permitted upstream requests so alternate JSON interpretations
    // or duplicate keys cannot change their privileged arguments.
    let result = Message::Fixed(&request).call(&mut broker)?;
    stream.write_all(&result)
}

fn run() -> io::Result<()> {
    let path = env::args_os()
        .nth(1)
        .ok_or_else(|| invalid_input("missing socket path"))?;
    if env::args_os().count() != 3 {
        return Err(invalid_input("unexpected argument"));
    }
    let allowed_uid: u32 = env::args()
        .nth(2)
        .ok_or_else(|| invalid_input("missing peer uid"))?
        .parse()
        .map_err(invalid_input)?;
    panel_network::check_local()?;
    if !matches!(allowed_uid, 65534 | 60001) {
        return Err(invalid_input("unexpected peer uid"));
    }
    let path = Path::new(&path);
    if work_dir(path).is_none() || path.exists() {
        return Err(invalid_input("invalid disposable socket"));
    }
    start_mediators(path)?;
    let listener = UnixListener::bind(path)?;
    let cpath = std::ffi::CString::new(path.as_os_str().as_bytes()).map_err(invalid_input)?;
    if unsafe { chown(cpath.as_ptr(), 0, allowed_uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    fs::set_permissions(path, fs::Permissions::from_mode(0o770))?;
    for name in ["mnt", "net"] {
        if let Ok(namespace) = fs::read_link(format!("/proc/self/ns/{name}")) {
            eprintln!("broker_parent_{name}_namespace={}", namespace.display());
        }
    }
    for peer in listener.incoming() {
        match peer {
            Ok(stream) => {
                if peer_uid(&stream)? != allowed_uid {
                    eprintln!("rejected=wrong peer uid");
                    continue;
                }
                let (parent_broker, child_broker) = UnixStream::pair()?;
                let pid = unsafe { fork() };
                if pid < 0 {
                    return Err(io::Error::last_os_error());
                }
                if pid == 0 {
                    bus::close_links();
                    drop(listener);
                    drop(parent_broker);
                    unsafe {
                        alarm(20);
                    }
                    if panel_network::check_local().is_err() {
                        unsafe { _exit(1) }
                    }
                    let result = request_isolation::confine().and_then(|()| {
                        probe_parser_boundary();
                        handle_child(stream, child_broker)
                    });
                    if let Err(error) = result {
                        eprintln!("parser_child_error={error}");
                        unsafe { _exit(1) };
                    }
                    unsafe { _exit(0) };
                }
                drop(stream);
                drop(child_broker);
                if let Err(error) = parent_call(parent_broker, path) {
                    eprintln!("broker_call_error={error}");
                }
                let mut status = 0;
                if unsafe { waitpid(pid, &mut status, 0) } != pid {
                    eprintln!("parser_wait_error={}", io::Error::last_os_error());
                } else if status != 0 {
                    eprintln!("parser_exit_status={status}");
                }
                let mut usage = Rusage::default();
                if unsafe { getrusage(-1, &mut usage) } == 0 {
                    eprintln!(
                        "broker_parser_children_cpu_us={} child_peak_rss_kib={}",
                        micros(usage.user) + micros(usage.system),
                        usage.maxrss_kib
                    );
                }
            }
            Err(error) => eprintln!("accept={error}"),
        }
    }
    Ok(())
}

fn main() {
    if env::args_os().len() == 2
        && env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--trial-led-off"))
    {
        let result =
            env::current_dir().and_then(|dir| system_led(&dir.join("broker.sock"), Some(false)));
        if result.is_err() {
            std::process::exit(1);
        }
        return;
    }
    if env::args_os().nth(1).as_deref() == Some(std::ffi::OsStr::new("--fixed-route-restart")) {
        if env::args_os().count() != 2 {
            std::process::exit(1);
        }
        if let Err(error) = fixed_route_restart() {
            eprintln!("fixed route restart: {error}");
            std::process::exit(1);
        }
        return;
    }
    if let Err(error) = run() {
        eprintln!("ubus broker: {error}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod bus_cases;
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shadow_route_has_exact_schema_and_root_byte_validation() {
        let enabled = br#"{"object":"cannotlah","method":"set_edgerouter_shadow","params":{"sid":"0123456789abcdef","enable":true,"ignore":false,"ip":"192.168.99.2","netmask":"255.255.255.0","gateway":"192.168.99.1","dns":["192.168.99.1","1.1.1.1"]}}"#;
        let parsed = edge_route_request("cannotlah", "set_edgerouter_shadow", enabled).unwrap();
        assert!(parsed.enable);
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(&edge_route_bytes(&parsed)).unwrap();
        assert_eq!(
            read_edge_route(&mut reader, parsed.sid.clone()).unwrap(),
            parsed
        );

        let disabled = br#"{"object":"cannotlah","method":"set_edgerouter_shadow","params":{"sid":"0123456789abcdef","enable":false}}"#;
        let parsed = edge_route_request("cannotlah", "set_edgerouter_shadow", disabled).unwrap();
        assert!(!parsed.enable);
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        writer.write_all(&edge_route_bytes(&parsed)).unwrap();
        assert_eq!(
            read_edge_route(&mut reader, parsed.sid.clone()).unwrap(),
            parsed
        );
        assert!(!parsed.ignore);
        assert!(edge_route_request(
            "cannotlah",
            "set_edgerouter_shadow",
            br#"{"object":"cannotlah","method":"set_edgerouter_shadow","params":{"sid":"0123456789abcdef","enable":false,"ignore":true}}"#,
        )
        .is_none());

        for bad in [
            String::from_utf8_lossy(enabled).replace("192.168.99.2", "192.168.100.2"),
            String::from_utf8_lossy(enabled).replace("255.255.255.0", "255.0.255.0"),
            String::from_utf8_lossy(enabled).replace("192.168.99.1", "192.168.99.255"),
            String::from_utf8_lossy(enabled).replace("1.1.1.1", "0.0.0.0"),
            String::from_utf8_lossy(enabled).replace("\"ignore\":false", "\"ignore\":0"),
            String::from_utf8_lossy(enabled).replace("\"dns\":", "\"command\":\"reboot\",\"dns\":"),
        ] {
            assert!(
                edge_route_request("cannotlah", "set_edgerouter_shadow", bad.as_bytes()).is_none()
            );
        }
        let (mut writer, mut reader) = UnixStream::pair().unwrap();
        let mut invalid = edge_route_bytes(
            &edge_route_request("cannotlah", "set_edgerouter_shadow", enabled).unwrap(),
        );
        invalid[9] = 1; // network mask is no longer /24
        writer.write_all(&invalid).unwrap();
        assert!(read_edge_route(&mut reader, "0123456789abcdef".to_owned()).is_err());
    }

    #[test]
    fn live_route_trial_accepts_only_fixed_synthetic_settings() {
        let live = br#"{"object":"cannotlah","method":"set_edgerouter_live","params":{"sid":"0123456789abcdef","enable":true,"ignore":true,"ip":"192.168.99.2","netmask":"255.255.255.0","gateway":"192.168.99.1","dns":["192.168.99.1","1.1.1.1"]}}"#;
        let parsed = edge_route_request("cannotlah", "set_edgerouter_live", live).unwrap();
        assert!(fixed_live_edge_route(&parsed));
        for bad in [
            String::from_utf8_lossy(live).replace("192.168.99.2", "192.168.99.3"),
            String::from_utf8_lossy(live).replace("\"ignore\":true", "\"ignore\":false"),
            String::from_utf8_lossy(live).replace("1.1.1.1", "8.8.8.8"),
        ] {
            let parsed =
                edge_route_request("cannotlah", "set_edgerouter_live", bad.as_bytes()).unwrap();
            assert!(!fixed_live_edge_route(&parsed));
        }
        assert!(edge_route_request(
            "cannotlah",
            "set_edgerouter_live",
            br#"{"object":"cannotlah","method":"set_edgerouter_live","params":{"sid":"0123456789abcdef","enable":false}}"#,
        )
        .is_some_and(|request| !fixed_live_edge_route(&request)));
        assert!(edge_route_request(
            "cannotlah",
            "set_edgerouter_live",
            br#"{"object":"cannotlah","method":"set_edgerouter_live","params":{"sid":"0123456789abcdef","enable":true,"ignore":true,"ip":"192.168.99.2","netmask":"255.255.255.0","gateway":"192.168.99.1","dns":["192.168.99.1","1.1.1.1"],"command":"reboot"}}"#,
        )
        .is_none());
    }

    #[test]
    fn route_status_requires_only_a_bounded_session() {
        let good = br#"{"object":"cannotlah","method":"edgerouter_status","params":{"sid":"0123456789abcdef"}}"#;
        assert_eq!(
            sid_only_request("cannotlah", "edgerouter_status", good),
            Some("0123456789abcdef".to_owned())
        );
        for bad in [
            br#"{"object":"cannotlah","method":"edgerouter_status","params":{"sid":"../../etc/passwd"}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"edgerouter_status","params":{"sid":"0123456789abcdef","interface":"sta1"}}"#,
            br#"{"object":"cannotlah","method":"edgerouter_status","params":{"sid":"0123456789abcdef","command":"reboot"}}"#,
        ] {
            assert!(sid_only_request("cannotlah", "edgerouter_status", bad).is_none());
        }
        let live = br#"{"object":"cannotlah","method":"get_edgerouter_live","params":{"sid":"0123456789abcdef"}}"#;
        assert_eq!(
            sid_only_request("cannotlah", "get_edgerouter_live", live),
            Some("0123456789abcdef".to_owned())
        );
        for bad in [
            br#"{"object":"cannotlah","method":"get_edgerouter_live","params":{"sid":"../../etc/passwd"}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"get_edgerouter_live","params":{"sid":"0123456789abcdef","file":"/etc/shadow"}}"#,
        ] {
            assert!(sid_only_request("cannotlah", "get_edgerouter_live", bad).is_none());
        }
        let dns = br#"{"object":"cannotlah","method":"get_dns_rebind_live","params":{"sid":"0123456789abcdef"}}"#;
        assert_eq!(
            sid_only_request("cannotlah", "get_dns_rebind_live", dns),
            Some("0123456789abcdef".to_owned())
        );
        for bad in [
            br#"{"object":"cannotlah","method":"get_dns_rebind_live","params":{"sid":"../../etc/shadow"}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"get_dns_rebind_live","params":{"sid":"0123456789abcdef","key":"dhcp.foo"}}"#,
        ] {
            assert!(sid_only_request("cannotlah", "get_dns_rebind_live", bad).is_none());
        }
    }
    #[test]
    fn firmware_check_accepts_only_exact_session_shape() {
        let accepted = br#"{"object":"cannotlah","method":"check_firmware_local","params":{"sid":"0123456789abcdef"}}"#;
        assert_eq!(
            firmware_check_request("cannotlah", "check_firmware_local", accepted),
            Some("0123456789abcdef".to_owned())
        );
        let online = br#"{"object":"cannotlah","method":"check_firmware_online","params":{"sid":"0123456789abcdef"}}"#;
        assert_eq!(
            firmware_check_request("cannotlah", "check_firmware_online", online),
            Some("0123456789abcdef".to_owned())
        );
        for rejected in [
            br#"{"object":"cannotlah","method":"check_firmware_local","params":{"sid":"../../etc/passwd"}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"check_firmware_local","params":{"sid":"0123456789abcdef","path":"/tmp/firmware.img"}}"#,
            br#"{"object":"cannotlah","method":"check_firmware_local","params":{"sid":"0123456789abcdef","upgrade":true}}"#,
            br#"{"object":"cannotlah","method":"upgrade_local","params":{"sid":"0123456789abcdef"}}"#,
        ] {
            assert!(firmware_check_request("cannotlah", "check_firmware_local", rejected).is_none());
        }
        for rejected in [
            br#"{"object":"cannotlah","method":"check_firmware_online","params":{"sid":"../../etc/passwd"}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"check_firmware_online","params":{"sid":"0123456789abcdef","url":"https://example.invalid"}}"#,
            br#"{"object":"cannotlah","method":"check_firmware_online","params":{"sid":"0123456789abcdef","download":true}}"#,
        ] {
            assert!(firmware_check_request("cannotlah", "check_firmware_online", rejected).is_none());
        }
    }
    #[test]
    fn firmware_install_preflight_accepts_only_ui_boolean_choices() {
        let accepted = br#"{"object":"cannotlah","method":"prepare_firmware_install","params":{"sid":"0123456789abcdef","keep_config":true,"keep_package":true}}"#;
        let request = firmware_install_request("cannotlah", "prepare_firmware_install", accepted)
            .expect("exact UI request");
        assert_eq!(request.sid, "0123456789abcdef");
        assert!(request.keep_config && request.keep_package);
        for rejected in [
            br#"{"object":"cannotlah","method":"prepare_firmware_install","params":{"sid":"../../etc/passwd","keep_config":true,"keep_package":true}}"#.as_slice(),
            br#"{"object":"cannotlah","method":"prepare_firmware_install","params":{"sid":"0123456789abcdef","keep_config":true,"keep_package":false}}"#,
            br#"{"object":"cannotlah","method":"prepare_firmware_install","params":{"sid":"0123456789abcdef","keep_config":true,"keep_package":true,"command":"reboot"}}"#,
            br#"{"object":"cannotlah","method":"prepare_firmware_install","params":{"sid":"0123456789abcdef","keep_config":"true","keep_package":true}}"#,
        ] {
            assert!(firmware_install_request("cannotlah", "prepare_firmware_install", rejected).is_none());
        }
    }
    #[test]
    fn allowlist_is_exact_and_bounded() {
        let empty_array = br#"{"object":"system","method":"board","params":[]}"#;
        assert_eq!(
            method(empty_array).unwrap(),
            ("system".into(), "board".into())
        );
        assert_eq!(
            fixed_request("system", "board", empty_array),
            Some(SYSTEM_BOARD.to_vec())
        );
        let dotted = br#"{"object":"network.interface.wan","method":"status","params":[]}"#;
        assert_eq!(
            method(dotted).unwrap(),
            ("network.interface.wan".into(), "status".into())
        );
        assert_eq!(
            fixed_request("network.interface.wan", "status", dotted),
            Some(br#"{"method":"status","object":"network.interface.wan","params":{}}"#.to_vec())
        );
        for request in [
            br#"{"object":"network.interface.unknown","method":"status","params":[]}"#.as_slice(),
            br#"{"object":"network.interface.wan","method":"up","params":[]}"#,
            br#"{"object":"network.interface.wan","method":"status","params":{"extra":1}}"#,
        ] {
            let (object, method) = method(request).unwrap();
            assert!(fixed_request(&object, &method, request).is_none());
        }
        for params in ["{}", "[]"] {
            let request = format!(r#"{{"object":"system","method":"info","params":{params}}}"#);
            assert_eq!(
                fixed_request("system", "info", request.as_bytes()),
                Some(SYSTEM_INFO.to_vec())
            );
        }
        assert!(
            fixed_request(
                "system",
                "info",
                br#"{"object":"system","method":"info","params":{"extra":1}}"#
            )
            .is_none()
        );
        for object in ["gl-clients", "repeater"] {
            let request = format!(r#"{{"object":"{object}","method":"status","params":[]}}"#);
            assert!(fixed_request(object, "status", request.as_bytes()).is_some());
            let extra = format!(r#"{{"object":"{object}","method":"status","params":{{"x":1}}}}"#);
            assert!(fixed_request(object, "status", extra.as_bytes()).is_none());
        }
        assert!(
            fixed_request(
                "edgerouter",
                "get_config",
                br#"{"object":"edgerouter","method":"get_config","params":{}}"#
            )
            .is_some()
        );
        assert!(
            fixed_request(
                "edgerouter",
                "get_config",
                br#"{"object":"edgerouter","method":"get_config","params":{"x":1}}"#
            )
            .is_none()
        );
        let modem_info = br#"{"object":"cellular.modem","method":"info","params":[]}"#;
        assert_eq!(
            fixed_request("cellular.modem", "info", modem_info),
            Some(br#"{"method":"info","object":"cellular.modem","params":{}}"#.to_vec())
        );
        assert!(
            fixed_request(
                "cellular.modem",
                "info",
                br#"{"object":"cellular.modem","method":"info","params":{"extra":1}}"#
            )
            .is_none()
        );
        let dpi_status = br#"{"object":"gl-dpi","method":"get_dpi_status","params":[]}"#;
        assert_eq!(
            fixed_request("gl-dpi", "get_dpi_status", dpi_status),
            Some(br#"{"method":"get_dpi_status","object":"gl-dpi","params":{}}"#.to_vec())
        );
        assert!(
            fixed_request(
                "gl-dpi",
                "get_dpi_status",
                br#"{"object":"gl-dpi","method":"get_dpi_status","params":{"extra":1}}"#
            )
            .is_none()
        );
        assert!(
            fixed_request(
                "gl-session",
                "session",
                br#"{"object":"gl-session","method":"session","params":{}}"#
            )
            .is_none()
        );
        assert_eq!(
            fixed_request(
                "gl-session",
                "challenge",
                br#"{"object":"gl-session","method":"challenge","params":{"username":"root"}}"#
            ),
            Some(CHALLENGE.to_vec())
        );
        assert!(
            fixed_request(
                "system",
                "get_timezone_list",
                br#"{"object":"system","method":"get_timezone_list","params":{}}"#
            )
            .is_none()
        );
        assert!(
            fixed_request(
                "system",
                "reset_firmware",
                br#"{"object":"system","method":"reset_firmware","params":{}}"#
            )
            .is_none()
        );
        assert!(
            fixed_request(
                "system",
                "get_timezone_list",
                br#"{"object":"system","method":"get_timezone_list","params":{"path":"/etc"}}"#
            )
            .is_none()
        );
        let hash = "a".repeat(64);
        let login = format!(
            r#"{{"object":"gl-session","method":"login","params":{{"username":"root","hash":"{hash}"}}}}"#
        );
        assert!(fixed_request("gl-session", "login", login.as_bytes()).is_some());
        let malformed = login.replace(&hash, "z");
        assert!(fixed_request("gl-session", "login", malformed.as_bytes()).is_none());
        assert!(
            fixed_request(
                "gl-session",
                "touch",
                br#"{"object":"gl-session","method":"touch","params":{"sid":"0123456789abcdef"}}"#
            )
            .is_some()
        );
        assert!(
            fixed_request(
                "gl-session",
                "touch",
                br#"{"object":"gl-session","method":"touch","params":{"sid":"../../etc/passwd"}}"#
            )
            .is_none()
        );
        assert!(
            fixed_request(
                "gl-session",
                "session",
                br#"{"object":"gl-session","method":"session","params":{"sid":""}}"#
            )
            .is_none()
        );
    }

    #[test]
    fn root_byte_grammar_accepts_only_canonical_broker_requests() {
        for request in [
            CHALLENGE.to_vec(), SYSTEM_INFO.to_vec(), SYSTEM_BOARD.to_vec(),
            br#"{"object":"iwinfo","method":"freqlist","params":{"device":"phy0"}}"#.to_vec(),
            br#"{"object":"gl-clients","method":"status","params":[]}"#.to_vec(),
            br#"{"object":"network.interface.wwan","method":"status","params":[]}"#.to_vec(),
            br#"{"object":"gl-session","method":"login","params":{"username":"root","hash":"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}}"#.to_vec(),
            br#"{"object":"gl-session","method":"touch","params":{"sid":"0123456789abcdef"}}"#.to_vec(),
        ] {
            let (object, method) = method(&request).unwrap();
            let canonical = fixed_request(&object, &method, &request).unwrap();
            assert_eq!(role_for(&canonical),Some(if object=="gl-session"{Role::Session}else{Role::Status}));
        }
        for request in [
            br#"{"object":"system","method":"reboot","params":{}}"#.as_slice(),
            br#"{"object":"iwinfo","method":"freqlist","params":{"device":"wlan0"}}"#,
            br#"{"object":"iwinfo","method":"freqlist","params":{"device":"radio0"}}"#,
            br#"{"object":"iwinfo","method":"freqlist","params":{"device":"phy0","command":"set"}}"#,
            br#"{"object":"gl-mesh","method":"status","params":{}}"#,
            br#"{"object":"gl-mesh","method":"status","params":{"command":"set"}}"#,
            br#"{"method":"login","object":"gl-session","params":{"hash":"invalid","username":"root"}}"#,
            br#"{"method":"touch","object":"gl-session","params":{"sid":"../../etc/passwd"}}"#,
        ] {
            assert_eq!(role_for(request),None);
            let (object, method) = method(request).unwrap();
            assert!(fixed_request(&object, &method, request).is_none());
        }
    }

    #[test]
    fn audit_inputs_match_the_mediator_policy() {
        use super::bus_cases;
        for &(case, object, name, params) in bus_cases::CASES {
            let request = format!(r#"{{"object":"{object}","method":"{name}","params":{params}}}"#);
            let role =
                fixed_request(object, name, request.as_bytes()).and_then(|data| role_for(&data));
            assert_eq!(
                role,
                match case {
                    "denied" => None,
                    "session" => Some(Role::Session),
                    _ => Some(Role::Status),
                },
                "{case}"
            );
        }
    }

    #[test]
    fn mediator_rejects_other_roles_and_actions_before_connecting() {
        for (role, data) in [
            (Role::Status, CHALLENGE),
            (Role::Session, SYSTEM_INFO),
            (Role::Stage, CHALLENGE),
            (Role::Operations, SYSTEM_BOARD),
        ] {
            assert_eq!(
                mediated_proxy(role, data).unwrap_err().kind(),
                io::ErrorKind::InvalidData
            );
        }
        for payload in [
            b"".as_slice(),
            b"Gshort",
            b"K\x14",
            b"K\x160123456789abcde!",
            b"K\xff0123456789abcdef",
            b"X0123456789abcdef",
            b"T\x00\x02\x010123456789abcdef",
            b"G0123456789abcdef/extra",
            SYSTEM_BOARD,
        ] {
            assert!(privileged(Path::new("/"), payload).is_err());
        }
        for data in [
            br#"{"method":"status","object":"network.interface.wan","params":{"extra":true}}"#
                .as_slice(),
            br#"{"method":"restart","object":"service","params":{}}"#,
            br#"{"method":"status","object":"repeater","params":{"target":"example.invalid"}}"#,
        ] {
            assert_eq!(role_for(data), None);
        }
    }

    #[test]
    fn fixed_log_read_rejects_worker_selected_commands_and_filters() {
        let sid = "0123456789abcdef";
        let allowed = format!(
            r#"{{"object":"cannotlah","method":"read_system_log","params":{{"sid":"{sid}","lines":10}}}}"#
        );
        assert_eq!(
            fixed_log_request("cannotlah", "read_system_log", allowed.as_bytes()),
            Some(sid.to_owned())
        );
        for rejected in [
            r#"{"object":"cannotlah","method":"read_system_log","params":{"sid":"0123456789abcdef","lines":100}}"#,
            r#"{"object":"cannotlah","method":"read_system_log","params":{"sid":"0123456789abcdef","lines":10,"command":"touch /tmp/marker"}}"#,
            r#"{"object":"cannotlah","method":"read_system_log","params":{"sid":"../../etc/passwd","lines":10}}"#,
        ] {
            assert!(
                fixed_log_request("cannotlah", "read_system_log", rejected.as_bytes()).is_none()
            );
        }
    }

    #[test]
    fn shadow_language_requires_bounded_session_and_enum() {
        let sid = "0123456789abcdef";
        let request = format!(
            r#"{{"object":"cannotlah","method":"set_lang","params":{{"sid":"{sid}","lang":"de"}}}}"#
        );
        assert_eq!(
            shadow_language_request("cannotlah", "set_lang", request.as_bytes()),
            Some((sid.to_owned(), "de".to_owned()))
        );
        let live = request.replace("set_lang", "set_lang_live");
        assert_eq!(
            shadow_language_request("cannotlah", "set_lang_live", live.as_bytes()),
            Some((sid.to_owned(), "de".to_owned()))
        );
        assert!(shadow_language_request("cannotlah", "set_lang", live.as_bytes()).is_none());
        assert!(
            shadow_language_request(
                "cannotlah",
                "set_lang",
                request.replace("de", "../../etc").as_bytes()
            )
            .is_none()
        );
        assert!(
            shadow_language_request(
                "cannotlah",
                "set_lang",
                request.replace(sid, "short").as_bytes()
            )
            .is_none()
        );
        assert!(!session_is_root(br#"{"res":{"aclgroup":"guest"}}"#));
        assert!(!session_is_root(br#"{"err":"denied"}"#));
        assert!(!session_is_root(
            br#"{"res":{"code":0,"data":{"aclgroup":"root"}}}"#
        ));
        assert!(session_is_root(br#"{"res":{"aclgroup":"root"}}"#));
        assert!(work_dir(Path::new("/tmp/cannotlah-webpath.A1b2C3/broker.sock")).is_some());
        assert!(work_dir(Path::new("/tmp/cannotlah-webpath.A1b2C3/../broker.sock")).is_none());
    }

    #[test]
    fn shadow_dns_accepts_only_auto_mode_and_exact_boolean_flags() {
        let request = br#"{"object":"cannotlah","method":"set_dns_rebind","params":{"sid":"0123456789abcdef","mode":"auto","force_dns":false,"override_vpn":true,"rebind_protection":false}}"#;
        let parsed = shadow_dns_auto_request("cannotlah", "set_dns_rebind", request).unwrap();
        assert!(!parsed.force_dns);
        assert!(parsed.override_vpn);
        assert!(!parsed.rebind_protection);
        let live = String::from_utf8(request.to_vec())
            .unwrap()
            .replace("set_dns_rebind", "set_dns_rebind_live");
        assert!(
            shadow_dns_auto_request("cannotlah", "set_dns_rebind_live", live.as_bytes()).is_some()
        );
        assert!(shadow_dns_auto_request("cannotlah", "set_dns_rebind", live.as_bytes()).is_none());
        for changed in [
            String::from_utf8(request.to_vec())
                .unwrap()
                .replace("\"auto\"", "\"manual\""),
            String::from_utf8(request.to_vec())
                .unwrap()
                .replace("\"force_dns\":false", "\"force_dns\":1"),
            String::from_utf8(request.to_vec())
                .unwrap()
                .replace("\"mode\":\"auto\"", "\"mode\":\"auto\",\"path\":\"/etc\""),
        ] {
            assert!(
                shadow_dns_auto_request("cannotlah", "set_dns_rebind", changed.as_bytes())
                    .is_none()
            );
        }
    }

    #[test]
    fn shadow_upgrade_accepts_only_two_boolean_fields_and_root_sid() {
        let response: Value = serde_json::from_slice(UPGRADE_CONFIG_OK).unwrap();
        assert_eq!(response["res"]["code"], 0);
        let request = br#"{"object":"cannotlah","method":"set_upgrade_config_shadow","params":{"sid":"0123456789abcdef","prompt":false,"upgrade_enable":true}}"#;
        assert_eq!(
            shadow_upgrade_config_request("cannotlah", "set_upgrade_config_shadow", request),
            Some(("0123456789abcdef".to_owned(), false, true))
        );
        let request = String::from_utf8(request.to_vec()).unwrap();
        for changed in [
            request.replace("\"prompt\":false", "\"prompt\":0"),
            request.replace("\"upgrade_enable\":true", "\"upgrade_enable\":\"true\""),
            request.replace("\"prompt\":false", "\"prompt\":false,\"path\":\"/etc\""),
            request.replace("0123456789abcdef", "../etc/passwd"),
            request.replace("set_upgrade_config_shadow", "set_upgrade_config_live"),
        ] {
            assert!(
                shadow_upgrade_config_request(
                    "cannotlah",
                    "set_upgrade_config_shadow",
                    changed.as_bytes()
                )
                .is_none()
            );
        }
    }
}
