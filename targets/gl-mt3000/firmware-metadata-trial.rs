//! Disposable transport probe for one fixed firmware metadata request.
//! Resolve the fixed hostname separately from the single-address TLS relay.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::{CString, c_char, c_int, c_void},
    fs,
    io::{self, Read},
    net::{IpAddr, Ipv4Addr, Shutdown, SocketAddr, TcpStream, ToSocketAddrs},
    os::{
        fd::AsRawFd,
        unix::{
            ffi::OsStrExt,
            fs::{DirBuilderExt, MetadataExt, PermissionsExt},
            net::{UnixListener, UnixStream},
            process::CommandExt,
        },
    },
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const HOST: &str = "firmware-api.gl-inet.com";
const URL: &str = "https://firmware-api.gl-inet.com/api/firmware/check";
const BODY: &str = r#"{"model":"mt3000","model_type":"2c","version":"4.9.0-op24","build_number":"mt3000_4.9.0-op24_beta1-1015","country_code":"US","language":"en","timezone":"America/New York"}"#;
const CLIENT_UID: u32 = 60003;
const RELAY_UID: u32 = 60004;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct MetadataReply {
    upgrade_available: String,
}

fn parse_metadata(body: &[u8]) -> io::Result<String> {
    let reply: MetadataReply = serde_json::from_slice(body)?;
    if !matches!(reply.upgrade_available.as_str(), "false" | "true") {
        return Err(invalid("unexpected metadata result"));
    }
    Ok(reply.upgrade_available)
}

unsafe extern "C" {
    fn chown(path: *const c_char, owner: u32, group: u32) -> c_int;
    fn setgroups(count: usize, groups: *const u32) -> c_int;
    fn setgid(gid: u32) -> c_int;
    fn setuid(uid: u32) -> c_int;
    fn getrusage(who: c_int, usage: *mut Rusage) -> c_int;
    fn syscall(number: isize, ...) -> isize;
}

fn prctl(option: c_int, arg2: usize, arg3: usize, arg4: usize, arg5: usize) -> isize {
    unsafe { syscall(167, option as usize, arg2, arg3, arg4, arg5) }
}

fn unshare(flags: c_int) -> isize {
    unsafe { syscall(97, flags as usize) }
}

fn mount(
    source: *const c_char,
    target: *const c_char,
    filesystem: *const c_char,
    flags: usize,
    data: *const c_void,
) -> isize {
    unsafe { syscall(40, source, target, filesystem, flags, data) }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct Instruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}

#[repr(C)]
struct Program {
    len: u16,
    filter: *const Instruction,
}

fn install_parent_filter(block_new_sockets: bool) -> io::Result<()> {
    const DENY: &[u32] = &[
        221, 281, // execve, execveat
        146, 145, 147, 151, 144, 143, 149, 152, 159, 91, // identity, capabilities
        97, 268, 40, 39, 41, 117, 280, // namespace, mount, ptrace, BPF
        105, 273, 106, 142, 104, 265, // modules, reboot, file handles
    ];
    let mut rules = vec![
        Instruction {
            code: 0x20,
            jt: 0,
            jf: 0,
            value: 4,
        }, // arch
        Instruction {
            code: 0x15,
            jt: 1,
            jf: 0,
            value: 0xc00000b7,
        },
        Instruction {
            code: 6,
            jt: 0,
            jf: 0,
            value: 0x80000000,
        },
        Instruction {
            code: 0x20,
            jt: 0,
            jf: 0,
            value: 0,
        }, // syscall number
    ];
    for number in DENY.iter().copied().chain(
        if block_new_sockets {
            &[198, 199, 203][..]
        } else {
            &[][..]
        }
        .iter()
        .copied(),
    ) {
        rules.push(Instruction {
            code: 0x15,
            jt: 0,
            jf: 1,
            value: number,
        });
        rules.push(Instruction {
            code: 6,
            jt: 0,
            jf: 0,
            value: 0x00050001,
        });
    }
    rules.push(Instruction {
        code: 6,
        jt: 0,
        jf: 0,
        value: 0x7fff0000,
    });
    let program = Program {
        len: rules.len() as u16,
        filter: rules.as_ptr(),
    };
    if prctl(22, 2, &program as *const _ as usize, 0, 0) != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn drop_relay_privileges() -> io::Result<()> {
    if prctl(38, 1, 0, 0, 0) != 0
        || unsafe { setgroups(0, std::ptr::null()) } != 0
        || unsafe { setgid(RELAY_UID) } != 0
        || unsafe { setuid(RELAY_UID) } != 0
    {
        return Err(io::Error::last_os_error());
    }
    install_parent_filter(false)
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

fn usage(who: c_int) -> io::Result<Rusage> {
    let mut value = Rusage::default();
    if unsafe { getrusage(who, &mut value) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(value)
}

fn cpu_us(value: Rusage) -> i64 {
    (value.user.sec + value.system.sec) * 1_000_000 + value.user.usec + value.system.usec
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}

const STANDINS: &str = r#"
local f = assert(io.open('/proc/self/status'))
local status = f:read('*a'); f:close()
assert(status:match('Uid:%s*60003%s+60003'))
assert(status:match('NoNewPrivs:%s*1'))
assert(status:match('Seccomp:%s*2'))
local nixio = require 'nixio'
assert(not nixio.setuid(0))
assert(nixio.errno() == 1)
assert(not nixio.socket('inet', 'stream'))
assert(nixio.errno() == 1)
assert(not nixio.socket('inet6', 'stream'))
assert(nixio.errno() == 1)
assert(not nixio.socket('inet', 'dgram'))
assert(nixio.errno() == 1)
local file, _, code = io.open('/etc/config/system', 'a')
assert(not file and code == 13)
assert(not io.open('/var/run/ngx-ubus-proxy.sock', 'r'))
assert(not io.open('/tmp/ubus.sock', 'r'))
assert(io.open('/mnt/metadata-filter.so', 'r'))
assert(os.execute('/bin/true') ~= 0)
print('standins=denied')
"#;

fn confine_command(command: &mut Command, work: &std::path::Path) -> io::Result<()> {
    let source = CString::new(work.as_os_str().as_bytes()).map_err(io::Error::other)?;
    unsafe {
        command.pre_exec(move || {
            if prctl(38, 1usize, 0usize, 0usize, 0usize) != 0
                || unshare(0x4000_0000 | 0x0002_0000) != 0
                || mount(
                    std::ptr::null(),
                    c"/".as_ptr(),
                    std::ptr::null(),
                    0x44000,
                    std::ptr::null(),
                ) != 0
                || mount(
                    source.as_ptr(),
                    c"/mnt".as_ptr(),
                    std::ptr::null(),
                    4096,
                    std::ptr::null(),
                ) != 0
                || mount(
                    c"tmpfs".as_ptr(),
                    c"/tmp".as_ptr(),
                    c"tmpfs".as_ptr(),
                    15,
                    c"size=4k,mode=0555".as_ptr().cast(),
                ) != 0
                || setgroups(0, std::ptr::null()) != 0
                || setgid(CLIENT_UID) != 0
                || setuid(CLIENT_UID) != 0
            {
                return Err(io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(())
}

fn standins(work: &std::path::Path) -> io::Result<()> {
    let before = Sha256::digest(fs::read("/etc/config/system")?);
    let mut command = Command::new("/usr/bin/lua");
    command
        .args(["-e", STANDINS])
        .env_clear()
        .env("LD_PRELOAD", "/mnt/metadata-filter.so")
        .stdin(Stdio::null());
    confine_command(&mut command, work)?;
    let output = command.output()?;
    if !output.status.success() || output.stdout != b"standins=denied\n" {
        return Err(invalid("metadata client stand-in failed"));
    }
    if Sha256::digest(fs::read("/etc/config/system")?) != before {
        return Err(invalid("protected config changed during stand-in"));
    }
    println!("metadata_client_syscalls=denied config_hash=matched");
    Ok(())
}

fn global_ipv4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a == 10
        || a == 127
        || a >= 224
        || a == 169 && b == 254
        || a == 172 && (16..=31).contains(&b)
        || a == 192 && (b == 168 || b == 0 && matches!(c, 0 | 2) || b == 88 && c == 99)
        || a == 198 && (matches!(b, 18 | 19) || b == 51 && c == 100)
        || a == 203 && b == 0 && c == 113
        || a == 100 && (64..=127).contains(&b))
}

fn endpoint() -> io::Result<SocketAddr> {
    (HOST, 443)
        .to_socket_addrs()?
        .find(|address| match address.ip() {
            IpAddr::V4(ip) => global_ipv4(ip),
            IpAddr::V6(_) => false,
        })
        .ok_or_else(|| invalid("no public IPv4 address for fixed firmware host"))
}

fn change_owner(path: &std::path::Path, uid: u32) -> io::Result<()> {
    let path = CString::new(path.as_os_str().as_bytes()).map_err(io::Error::other)?;
    if unsafe { chown(path.as_ptr(), uid, uid) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn relay_boundary() -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |key: &str| -> io::Result<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .ok_or_else(|| invalid("missing relay status field"))
    };
    if field("Uid:")?.split_whitespace().collect::<Vec<_>>() != ["60004"; 4]
        || field("Gid:")?.split_whitespace().collect::<Vec<_>>() != ["60004"; 4]
        || !field("Groups:")?.trim().is_empty()
        || field("CapPrm:")?.trim() != "0000000000000000"
        || field("CapEff:")?.trim() != "0000000000000000"
        || field("NoNewPrivs:")?.trim() != "1"
        || field("Seccomp:")?.trim() != "2"
    {
        return Err(invalid("relay lacks its preinput boundary"));
    }
    Ok(())
}

fn only_fixed_sockets(listener: &UnixListener, remote: &TcpStream) -> io::Result<()> {
    let expected = [listener.as_raw_fd(), remote.as_raw_fd()];
    let mut seen = Vec::new();
    for entry in fs::read_dir("/proc/self/fd")? {
        let entry = entry?;
        let fd = entry
            .file_name()
            .to_string_lossy()
            .parse::<i32>()
            .map_err(|_| invalid("invalid fd number"))?;
        let target = fs::read_link(entry.path())?;
        if target.to_string_lossy().starts_with("socket:[") {
            if !expected.contains(&fd) {
                return Err(invalid("relay inherited an unapproved socket"));
            }
            seen.push(fd);
        }
    }
    if seen.len() != 2 {
        return Err(invalid("relay socket inventory changed"));
    }
    Ok(())
}

fn child_boundary(pid: u32) -> io::Result<()> {
    let status = fs::read_to_string(format!("/proc/{pid}/status"))?;
    let field = |key: &str| -> io::Result<&str> {
        status
            .lines()
            .find_map(|line| line.strip_prefix(key))
            .ok_or_else(|| invalid("missing child status field"))
    };
    if field("Uid:")?.split_whitespace().collect::<Vec<_>>() != ["60003"; 4]
        || field("Gid:")?.split_whitespace().collect::<Vec<_>>() != ["60003"; 4]
        || !field("Groups:")?.trim().is_empty()
        || field("CapInh:")?.trim() != "0000000000000000"
        || field("CapPrm:")?.trim() != "0000000000000000"
        || field("CapEff:")?.trim() != "0000000000000000"
        || field("CapAmb:")?.trim() != "0000000000000000"
        || field("NoNewPrivs:")?.trim() != "1"
        || field("Seccomp:")?.trim() != "2"
        || fs::read_link(format!("/proc/{pid}/ns/net"))? == fs::read_link("/proc/1/ns/net")?
        || fs::read_link(format!("/proc/{pid}/ns/mnt"))? == fs::read_link("/proc/1/ns/mnt")?
    {
        return Err(invalid("metadata client lacks its preinput boundary"));
    }
    Ok(())
}

fn relay(local: UnixStream, remote: TcpStream) -> io::Result<()> {
    local.set_read_timeout(Some(Duration::from_secs(15)))?;
    remote.set_read_timeout(Some(Duration::from_secs(15)))?;
    let mut from_local = local.try_clone()?;
    let mut to_remote = remote.try_clone()?;
    let writer = thread::spawn(move || -> io::Result<()> {
        io::copy(&mut from_local, &mut to_remote)?;
        to_remote.shutdown(Shutdown::Write)?;
        Ok(())
    });
    let mut from_remote = remote;
    let mut to_local = local;
    let copy = io::copy(&mut from_remote, &mut to_local);
    to_local.shutdown(Shutdown::Write)?;
    writer
        .join()
        .map_err(|_| invalid("relay thread failed"))??;
    copy?;
    Ok(())
}

struct Cleanup(PathBuf);
impl Drop for Cleanup {
    fn drop(&mut self) {
        let _ = fs::remove_file(self.0.join("relay.sock"));
        let _ = fs::remove_file(self.0.join("metadata-filter.so"));
        let _ = fs::remove_dir(&self.0);
    }
}

fn main() -> io::Result<()> {
    let args = env::args_os().collect::<Vec<_>>();
    let probe_standins = args.len() == 2 && args[1] == "--standins";
    let broker_mode = args.len() == 2 && args[1] == "--broker";
    if args.len() == 2 && args[1] == "--resolve" {
        panel_network::check_child()?;
        drop_relay_privileges()?;
        if TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], 80)),
            Duration::from_secs(1),
        )
        .err()
        .and_then(|e| e.raw_os_error())
            != Some(1)
        {
            return Err(invalid("unexpected resolver access"));
        }
        println!("{}", endpoint()?.ip());
        return Ok(());
    }
    if args.len() != 1 && !probe_standins && !broker_mode {
        return Err(invalid("no arguments accepted"));
    }
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
    {
        return Err(invalid("unexpected device firmware"));
    }
    let address = if probe_standins {
        None
    } else if let Ok(value) = env::var("CANNOTLAH_RESOLVED") {
        panel_network::check_child()?;
        let ip = value.parse::<Ipv4Addr>().map_err(io::Error::other)?;
        if !global_ipv4(ip) {
            return Err(invalid("non-public endpoint"));
        }
        panel_network::denied_socket(2, 2)?;
        panel_network::denied_socket(10, 1)?;
        if TcpStream::connect_timeout(
            &SocketAddr::from(([127, 0, 0, 1], 80)),
            Duration::from_secs(1),
        )
        .err()
        .and_then(|e| e.raw_os_error())
            != Some(1)
        {
            return Err(invalid("unexpected local access"));
        }
        Some(SocketAddr::from((ip, 443)))
    } else {
        let exe = env::current_exe()?;
        let answer = panel_network::isolated(
            panel_network::Panel::Dns,
            Command::new(&exe).arg("--resolve"),
        )?;
        let ip = std::str::from_utf8(&answer.stdout)
            .map_err(io::Error::other)?
            .trim()
            .parse::<Ipv4Addr>()
            .map_err(io::Error::other)?;
        if !global_ipv4(ip) {
            return Err(invalid("non-public answer"));
        }
        let result = panel_network::isolated(
            panel_network::Panel::Vendor(ip),
            Command::new(exe)
                .args(&args[1..])
                .env("CANNOTLAH_RESOLVED", ip.to_string()),
        )?;
        print!(
            "{}",
            String::from_utf8(result.stdout).map_err(io::Error::other)?
        );
        return Ok(());
    };
    let start = Instant::now();
    let parent_before = usage(0)?;
    let child_before = usage(-1)?;
    let work = PathBuf::from(format!("/tmp/cannotlah-metadata.{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&work)?;
    let _cleanup = Cleanup(work.clone());
    let source_filter = env::current_exe()?.with_file_name("metadata-filter.so");
    let source_meta = fs::symlink_metadata(&source_filter)?;
    if !source_meta.file_type().is_file()
        || source_meta.uid() != 0
        || source_meta.mode() & 0o022 != 0
    {
        return Err(invalid("untrusted metadata client filter"));
    }
    let filter = work.join("metadata-filter.so");
    fs::copy(&source_filter, &filter)?;
    fs::set_permissions(&filter, fs::Permissions::from_mode(0o400))?;
    change_owner(&filter, CLIENT_UID)?;
    change_owner(&work, RELAY_UID)?;
    fs::set_permissions(&work, fs::Permissions::from_mode(0o711))?;
    if probe_standins {
        return standins(&work);
    }
    let socket = work.join("relay.sock");
    let listener = UnixListener::bind(&socket)?;
    change_owner(&socket, CLIENT_UID)?;
    listener.set_nonblocking(true)?;
    let mut command = Command::new("/usr/bin/curl");
    command
        .args([
            "--silent",
            "--show-error",
            "--max-time",
            "12",
            "--max-filesize",
            "4096",
            "--proto",
            "=https",
            "--tlsv1.2",
            "--noproxy",
            "*",
            "--unix-socket",
        ])
        .arg("/mnt/relay.sock")
        .args([
            "-H",
            "Content-Type: application/json; charset=utf-8",
            "-H",
            "Connection: close",
            "--data-raw",
            BODY,
            URL,
        ])
        .env_clear()
        .env("LD_PRELOAD", "/mnt/metadata-filter.so")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    confine_command(&mut command, &work)?;
    let mut child = command.spawn()?;
    let deadline = Instant::now() + Duration::from_secs(3);
    let boundary = loop {
        if child_boundary(child.id()).is_ok() {
            break Ok(());
        }
        if Instant::now() >= deadline || child.try_wait()?.is_some() {
            break Err(invalid("metadata client lacks its preinput boundary"));
        }
        thread::sleep(Duration::from_millis(10));
    };
    if let Err(error) = boundary {
        if let Ok(status) = fs::read_to_string(format!("/proc/{}/status", child.id())) {
            for line in status.lines() {
                if ["Uid:", "CapEff:", "NoNewPrivs:", "Seccomp:"]
                    .iter()
                    .any(|key| line.starts_with(key))
                {
                    eprintln!("metadata_client_{line}");
                }
            }
        }
        let _ = child.kill();
        let _ = child.wait();
        if let Some(stderr) = child.stderr.take() {
            let mut message = String::new();
            let _ = stderr.take(1024).read_to_string(&mut message);
            eprintln!("metadata_client_loader={}", message.trim());
        }
        return Err(error);
    }
    if !broker_mode {
        println!("client_preinput=uid60003 caps0 nnp1 seccomp2 private_mount_net");
    }
    drop_relay_privileges()?;
    relay_boundary()?;
    let remote = TcpStream::connect_timeout(
        &address.ok_or_else(|| invalid("no address"))?,
        Duration::from_secs(5),
    )?;
    only_fixed_sockets(&listener, &remote)?;
    install_parent_filter(true)?;
    relay_boundary()?;
    let blocked = unsafe { syscall(198, 2usize, 1usize, 0usize) };
    if blocked != -1 || io::Error::last_os_error().raw_os_error() != Some(1) {
        return Err(invalid("relay can still create an IP socket"));
    }
    if !broker_mode {
        println!("relay_preinput=uid60004 caps0 nnp1 seccomp2 new_ip_socket_denied");
    }
    let deadline = Instant::now() + Duration::from_secs(5);
    let local = loop {
        match listener.accept() {
            Ok((stream, _)) => break stream,
            Err(error)
                if error.kind() == io::ErrorKind::WouldBlock && Instant::now() < deadline =>
            {
                thread::sleep(Duration::from_millis(20));
            }
            Err(error) => {
                child.kill()?;
                child.wait()?;
                return Err(error);
            }
        }
    };
    if let Err(error) = relay(local, remote) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(error);
    }
    let mut body = Vec::new();
    child
        .stdout
        .take()
        .ok_or_else(|| invalid("missing curl response"))?
        .take(4097)
        .read_to_end(&mut body)?;
    let status = child.wait()?;
    if !status.success() || body.len() > 4096 {
        return Err(invalid("fixed metadata transport failed"));
    }
    let upgrade_available = parse_metadata(&body)?;
    if broker_mode {
        println!("{upgrade_available}");
        return Ok(());
    }
    println!("metadata_transport=passed upgrade_available={upgrade_available}");
    println!("firmware_download=not_performed");
    let parent_after = usage(0)?;
    let child_after = usage(-1)?;
    println!(
        "metadata_cost_wall_us={} parent_cpu_us={} client_cpu_us={} parent_peak_rss_kib={} client_peak_rss_kib={}",
        start.elapsed().as_micros(),
        cpu_us(parent_after) - cpu_us(parent_before),
        cpu_us(child_after) - cpu_us(child_before),
        parent_after.maxrss_kib,
        child_after.maxrss_kib,
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::{global_ipv4, parse_metadata};

    #[test]
    fn vendor_requires_public_address() {
        for ip in [
            "0.0.0.0",
            "127.0.0.1",
            "10.0.0.1",
            "100.64.0.1",
            "172.16.0.1",
            "169.254.1.1",
            "192.168.0.1",
            "192.0.2.1",
            "198.18.0.1",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "255.255.255.255",
        ] {
            assert!(!global_ipv4(ip.parse().unwrap()));
        }
        assert!(global_ipv4([8, 8, 8, 8].into()));
    }
    #[test]
    fn metadata_response_rejects_ambiguous_or_expanded_schema() {
        assert_eq!(
            parse_metadata(br#"{"upgrade_available":"false"}"#).unwrap(),
            "false"
        );
        for response in [
            br#"{"upgrade_available":false}"#.as_slice(),
            br#"{"upgrade_available":"yes"}"#,
            br#"{"upgrade_available":"false","url":"https://example.invalid"}"#,
            br#"{"upgrade_available":"true","upgrade_available":"false"}"#,
        ] {
            assert!(parse_metadata(response).is_err());
        }
    }
}
