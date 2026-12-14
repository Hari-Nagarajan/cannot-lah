//! Exact WAN DHCP status experiment for the installed MT3000 firmware.
//! Sends one fixed discovery before entering the pre-input boundary, receives
//! a bounded packet set, closes the socket, then parses only inside the jail.
use serde_json::{Value, json};
use std::{
    env, fs,
    io::{self, Read},
    net::{Ipv4Addr, UdpSocket},
    os::fd::AsRawFd,
    path::PathBuf,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

#[cfg(target_os = "linux")]
use panel_network::isolation as request_isolation;
#[cfg(not(target_os = "linux"))]
mod request_isolation {
    pub fn confine() -> std::io::Result<()> {
        Err(std::io::Error::other("Linux isolation required"))
    }
}

unsafe extern "C" {
    fn setsockopt(fd: i32, level: i32, option: i32, value: *const u8, len: u32) -> i32;
    fn getrusage(who: i32, usage: *mut Rusage) -> i32;
    #[cfg(target_os = "linux")]
    fn prctl(option: i32, ...) -> i32;
    #[cfg(target_os = "linux")]
    fn syscall(number: isize, ...) -> isize;
}

const ETH0: &str = "eth0";
const MAX_REPLY: usize = 1536;
const MAX_REPLIES: usize = 8;
const STANDIN_XID: [u8; 4] = [1, 2, 3, 4];
const STANDIN_MAC: [u8; 6] = [2, 4, 6, 8, 10, 12];

#[cfg(target_os = "linux")]
#[repr(C)]
#[derive(Clone, Copy)]
struct FilterInstruction {
    code: u16,
    jt: u8,
    jf: u8,
    value: u32,
}
#[cfg(target_os = "linux")]
#[repr(C)]
struct FilterProgram {
    len: u16,
    filter: *const FilterInstruction,
}

#[cfg(target_os = "linux")]
fn deny_late_egress() -> io::Result<()> {
    const ALLOW: u32 = 0x7fff0000;
    const EPERM: u32 = 0x00050001;
    const KILL: u32 = 0x80000000;
    const fn ins(code: u16, jt: u8, jf: u8, value: u32) -> FilterInstruction {
        FilterInstruction {
            code,
            jt,
            jf,
            value,
        }
    }
    let denied = [203, 206, 211, 269]; // connect, sendto, sendmsg, sendmmsg
    let mut rules = [ins(6, 0, 0, ALLOW); 13];
    rules[0] = ins(0x20, 0, 0, 4); // seccomp_data.arch
    rules[1] = ins(0x15, 1, 0, 0xc00000b7);
    rules[2] = ins(6, 0, 0, KILL);
    rules[3] = ins(0x20, 0, 0, 0); // seccomp_data.nr
    for (index, number) in denied.iter().enumerate() {
        rules[4 + index * 2] = ins(0x15, 0, 1, *number);
        rules[5 + index * 2] = ins(6, 0, 0, EPERM);
    }
    let program = FilterProgram {
        len: rules.len() as u16,
        filter: rules.as_ptr(),
    };
    if unsafe { prctl(22, 2usize, &program as *const _ as usize, 0usize, 0usize) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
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

fn invalid(reason: &str) -> io::Error {
    io::Error::other(reason)
}

fn fixed_device() -> io::Result<()> {
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
        || fs::read_to_string("/etc/openwrt_version")?.trim() != "r28959-29397011cc"
        || !fs::read_to_string("/proc/version")?.contains("Linux version 6.6.110")
    {
        return Err(invalid("unexpected board or firmware"));
    }
    Ok(())
}

fn fixed_uci(field: &str) -> io::Result<Option<String>> {
    if !matches!(
        field,
        "glconfig.general.wan2lan" | "edgerouter.wandhcp.ip" | "edgerouter.wandhcp.netmask"
    ) {
        return Err(invalid("unexpected UCI field"));
    }
    let output = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "get", field])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Ok(None);
    }
    if output.stdout.len() > 64 {
        return Err(invalid("UCI field too long"));
    }
    Ok(Some(
        String::from_utf8(output.stdout)
            .map_err(io::Error::other)?
            .trim()
            .to_owned(),
    ))
}

fn mac_address() -> io::Result<[u8; 6]> {
    let text = fs::read_to_string("/sys/class/net/eth0/address")?;
    let fields = text.trim().split(':').collect::<Vec<_>>();
    if fields.len() != 6 {
        return Err(invalid("invalid WAN MAC"));
    }
    let mut mac = [0; 6];
    for (slot, value) in mac.iter_mut().zip(fields) {
        if value.len() != 2 {
            return Err(invalid("invalid WAN MAC octet"));
        }
        *slot = u8::from_str_radix(value, 16).map_err(io::Error::other)?;
    }
    Ok(mac)
}

fn discovery(xid: [u8; 4], mac: [u8; 6]) -> Vec<u8> {
    let mut bytes = vec![0; 240];
    bytes[0] = 1; // BOOTREQUEST
    bytes[1] = 1; // Ethernet
    bytes[2] = 6;
    bytes[4..8].copy_from_slice(&xid);
    bytes[10..12].copy_from_slice(&0x8000u16.to_be_bytes()); // broadcast reply
    bytes[28..34].copy_from_slice(&mac);
    bytes[236..240].copy_from_slice(&[99, 130, 83, 99]);
    bytes.extend_from_slice(&[53, 1, 1, 55, 4, 1, 3, 6, 15, 255]);
    bytes
}

fn synthetic_offer() -> Vec<u8> {
    let mut offer = discovery(STANDIN_XID, STANDIN_MAC);
    offer[0] = 2;
    offer[16..20].copy_from_slice(&[192, 168, 99, 20]);
    offer[24..28].copy_from_slice(&[192, 168, 99, 1]);
    offer.truncate(240);
    offer.extend_from_slice(&[
        53, 1, 2, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 99, 1, 6, 4, 1, 1, 1, 1, 255,
    ]);
    offer
}

fn random_xid() -> io::Result<[u8; 4]> {
    let mut bytes = [0; 4];
    fs::File::open("/dev/urandom")?.read_exact(&mut bytes)?;
    Ok(bytes)
}

fn bind_wan(socket: &UdpSocket) -> io::Result<()> {
    let interface = b"eth0\0";
    if unsafe {
        setsockopt(
            socket.as_raw_fd(),
            1,
            25, // SOL_SOCKET, SO_BINDTODEVICE
            interface.as_ptr(),
            interface.len() as u32,
        )
    } != 0
    {
        return Err(io::Error::last_os_error());
    }
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(1)))
}

struct NamespaceBaseline {
    mount: PathBuf,
    network: PathBuf,
}

struct ReplySource {
    port: u16,
    min_wrong: usize,
}

fn namespace_baseline() -> io::Result<NamespaceBaseline> {
    Ok(NamespaceBaseline {
        mount: fs::read_link("/proc/self/ns/mnt")?,
        network: fs::read_link("/proc/self/ns/net")?,
    })
}

fn boundary_ok(baseline: &NamespaceBaseline) -> io::Result<()> {
    let status = fs::read_to_string("/proc/self/status")?;
    let field = |name: &str| {
        status
            .lines()
            .find(|line| line.starts_with(name))
            .and_then(|line| line.split_whitespace().nth(1))
    };
    if field("Uid:") != Some("60002")
        || field("Gid:") != Some("60002")
        || field("CapEff:") != Some("0000000000000000")
        || field("NoNewPrivs:") != Some("1")
        || field("Seccomp:") != Some("2")
        || fs::read_link("/proc/self/ns/mnt")? == baseline.mount
        || fs::read_link("/proc/self/ns/net")? == baseline.network
    {
        return Err(invalid("status parser boundary missing"));
    }
    eprintln!("route_status_preinput=uid60002 caps0 nnp1 seccomp2 private_mount_net=yes");
    Ok(())
}

fn no_socket_descriptors() -> io::Result<()> {
    for entry in fs::read_dir("/proc/self/fd")? {
        let path = fs::read_link(entry?.path())?;
        if path.to_string_lossy().starts_with("socket:[") {
            return Err(invalid("network descriptor survived into parser"));
        }
    }
    eprintln!("route_status_preparse_sockets=none");
    Ok(())
}

#[cfg(target_os = "linux")]
fn closed_egress_probe(fd: i32) -> io::Result<()> {
    let fresh = unsafe { syscall(198, 2usize, 2usize, 0usize) };
    if fresh != -1 || io::Error::last_os_error().raw_os_error() != Some(1) {
        return Err(invalid("new IP socket allowed after receive"));
    }
    let send = unsafe { syscall(206, fd, b"x".as_ptr(), 1usize, 0usize, 0usize, 0usize) };
    if send != -1 || io::Error::last_os_error().raw_os_error() != Some(1) {
        return Err(invalid("DHCP sendto allowed after boundary"));
    }
    eprintln!("route_status_postreceive_socket=EPERM sendto=EPERM");
    Ok(())
}

fn option_ipv4(option: &[u8]) -> Option<Ipv4Addr> {
    (option.len() >= 4).then(|| Ipv4Addr::new(option[0], option[1], option[2], option[3]))
}

fn parse_offer(
    packet: &[u8],
    xid: [u8; 4],
    mac: [u8; 6],
    our_ip: Option<Ipv4Addr>,
    our_mask: Option<Ipv4Addr>,
) -> Option<Value> {
    if packet.len() < 240
        || packet[0..3] != [2, 1, 6]
        || packet[4..8] != xid
        || packet[28..34] != mac
        || packet[236..240] != [99, 130, 83, 99]
    {
        return None;
    }
    let yiaddr = Ipv4Addr::new(packet[16], packet[17], packet[18], packet[19]);
    let giaddr = Ipv4Addr::new(packet[24], packet[25], packet[26], packet[27]);
    let mut kind = None;
    let mut mask = None;
    let mut router = None;
    let mut dns = None;
    let mut index = 240;
    while index < packet.len() {
        let code = packet[index];
        index += 1;
        if code == 255 {
            break;
        }
        if code == 0 {
            continue;
        }
        let size = usize::from(*packet.get(index)?);
        index += 1;
        let value = packet.get(index..index.checked_add(size)?)?;
        index += size;
        match code {
            53 if kind.replace(*value.first()?).is_some() || size != 1 => return None,
            1 if mask.replace(option_ipv4(value)?).is_some() || size != 4 => return None,
            3 if router.replace(option_ipv4(value)?).is_some() || size % 4 != 0 => return None,
            6 if dns.replace(option_ipv4(value)?).is_some() || size % 4 != 0 => return None,
            _ => {}
        }
    }
    if kind != Some(2) || yiaddr.is_unspecified() || mask.is_none() {
        return None;
    }
    let mask = mask?;
    let bits = u32::from(mask);
    if bits == 0 || (bits | bits.wrapping_sub(1)) != u32::MAX {
        return None;
    }
    let detected = if router == our_ip && our_ip.is_some() {
        1
    } else {
        2
    };
    let valid = our_ip.zip(our_mask).is_some_and(|(ip, original_mask)| {
        u32::from(ip) & u32::from(original_mask) == u32::from(yiaddr) & bits
    });
    let mut servers = vec![giaddr.to_string()];
    if let Some(first_dns) = dns
        && !first_dns.is_unspecified()
        && first_dns != giaddr
    {
        servers.push(first_dns.to_string());
    }
    Some(json!({"detected":detected,"ip":yiaddr.to_string(),
        "netmask":mask.to_string(),"gateway":giaddr.to_string(),
        "dns":servers,"valid":valid}))
}

fn receive_status(
    socket: UdpSocket,
    xid: [u8; 4],
    mac: [u8; 6],
    our_ip: Option<Ipv4Addr>,
    our_mask: Option<Ipv4Addr>,
    source: ReplySource,
    baseline: &NamespaceBaseline,
) -> io::Result<Value> {
    request_isolation::confine()?; // before any DHCP reply enters userspace
    #[cfg(target_os = "linux")]
    deny_late_egress()?;
    boundary_ok(baseline)?;
    let deadline = Instant::now() + Duration::from_secs(4);
    let mut packets = Vec::new();
    let mut wrong_source = 0usize;
    while packets.len() < MAX_REPLIES && Instant::now() < deadline {
        let mut buffer = [0u8; MAX_REPLY + 1];
        match socket.recv_from(&mut buffer) {
            Ok((size, peer)) if size <= MAX_REPLY && peer.port() == source.port => {
                packets.push(buffer[..size].to_vec())
            }
            Ok((size, _)) if size <= MAX_REPLY => wrong_source += 1,
            Ok(_) => return Err(invalid("DHCP reply too large")),
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) => {}
            Err(error) => return Err(error),
        }
    }
    #[cfg(target_os = "linux")]
    let raw_fd = socket.as_raw_fd();
    drop(socket); // no outbound descriptor survives into packet parsing
    no_socket_descriptors()?;
    if wrong_source < source.min_wrong {
        return Err(invalid("wrong-source stand-in was not delivered"));
    }
    if source.min_wrong > 0 {
        eprintln!("route_status_wrong_source_ignored={wrong_source}");
    }
    #[cfg(target_os = "linux")]
    closed_egress_probe(raw_fd)?;
    for packet in packets {
        if let Some(status) = parse_offer(&packet, xid, mac, our_ip, our_mask) {
            return Ok(status);
        }
    }
    Ok(json!({"detected":0}))
}

fn current_status() -> io::Result<Value> {
    fixed_device()?;
    let baseline = namespace_baseline()?;
    if ETH0 != "eth0" {
        return Err(invalid("wrong WAN interface"));
    }
    let carrier = fs::read_to_string("/sys/class/net/eth0/carrier")?;
    let wan2lan = fixed_uci("glconfig.general.wan2lan")?;
    let our_ip = fixed_uci("edgerouter.wandhcp.ip")?.and_then(|v| v.parse().ok());
    let our_mask = fixed_uci("edgerouter.wandhcp.netmask")?.and_then(|v| v.parse().ok());
    if carrier.trim() == "0" || wan2lan.as_deref() == Some("1") {
        request_isolation::confine()?;
        boundary_ok(&baseline)?;
        return Ok(json!({"detected":3}));
    }
    if carrier.trim() != "1" {
        return Err(invalid("invalid WAN carrier"));
    }
    let mac = mac_address()?;
    let xid = random_xid()?;
    let socket = UdpSocket::bind("0.0.0.0:68")?;
    bind_wan(&socket)?;
    if socket
        .send_to(&[], "127.0.0.1:67")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(1)
    {
        return Err(invalid("unexpected DHCP destination access"));
    }
    socket.send_to(&discovery(xid, mac), "255.255.255.255:67")?;
    receive_status(
        socket,
        xid,
        mac,
        our_ip,
        our_mask,
        ReplySource {
            port: 67,
            min_wrong: 0,
        },
        &baseline,
    )
}

fn standin_responder() -> io::Result<()> {
    fixed_device()?;
    let socket = UdpSocket::bind("127.0.0.1:18667")?;
    let wrong_source = UdpSocket::bind("127.0.0.1:18669")?;
    thread::sleep(Duration::from_millis(300));
    let mut spoof = synthetic_offer();
    spoof[16..20].copy_from_slice(&[192, 168, 99, 21]);
    wrong_source.send_to(&spoof, "127.0.0.1:18668")?;
    socket.send_to(&synthetic_offer(), "127.0.0.1:18668")?;
    Ok(())
}

fn standin_offer() -> io::Result<Value> {
    fixed_device()?;
    let baseline = namespace_baseline()?;
    let socket = UdpSocket::bind("127.0.0.1:18668")?;
    socket.set_read_timeout(Some(Duration::from_millis(800)))?;
    let exe = env::current_exe()?;
    if exe.file_name().and_then(|n| n.to_str()) != Some("probe")
        || !exe
            .to_string_lossy()
            .starts_with("/tmp/cannotlah-route-status.")
    {
        return Err(invalid("stand-in outside route status trial"));
    }
    let mut child = Command::new(&exe)
        .arg("--standin-responder")
        .env_clear()
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let result = receive_status(
        socket,
        STANDIN_XID,
        STANDIN_MAC,
        Some(Ipv4Addr::new(192, 168, 99, 2)),
        Some(Ipv4Addr::new(255, 255, 255, 0)),
        ReplySource {
            port: 18667,
            min_wrong: 1,
        },
        &baseline,
    )?;
    if !child.wait()?.success() {
        return Err(invalid("stand-in responder failed"));
    }
    if result.get("detected") != Some(&json!(2)) || result.get("valid") != Some(&json!(true)) {
        return Err(invalid(
            "synthetic DHCP offer did not match expected status",
        ));
    }
    Ok(result)
}

#[cfg(target_os = "linux")]
fn standins() -> io::Result<()> {
    fixed_device()?;
    let baseline = namespace_baseline()?;
    request_isolation::confine()?;
    deny_late_egress()?;
    boundary_ok(&baseline)?;
    for name in [
        "setuid",
        "execve",
        "socket4",
        "sendto",
        "connect",
        "config_write",
    ] {
        let result = unsafe {
            match name {
                "setuid" => syscall(146, 0usize),
                "execve" => syscall(221, c"/bin/true".as_ptr(), 0usize, 0usize),
                "socket4" => syscall(198, 2usize, 2usize, 0usize),
                "sendto" => syscall(206, -1isize, b"x".as_ptr(), 1usize, 0usize, 0usize, 0usize),
                "connect" => syscall(203, -1isize, 0usize, 0usize),
                "config_write" => syscall(
                    56,
                    -100isize,
                    c"/etc/config/network".as_ptr(),
                    1usize,
                    0usize,
                ),
                _ => unreachable!(),
            }
        };
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(0);
        let expected = if name == "config_write" { 13 } else { 1 };
        if result != -1 || errno != expected {
            return Err(invalid("stand-in unexpectedly succeeded"));
        }
        eprintln!("status_probe_{name}=denied errno={errno}");
    }
    Ok(())
}

// Exercise both packet hooks without putting a test offer on the WAN.
#[cfg(target_os = "linux")]
fn network_test() -> io::Result<()> {
    fixed_device()?;
    unsafe extern "C" {
        fn unshare(flags: i32) -> i32;
    }
    if unsafe { unshare(0x40000000) } != 0 {
        return Err(io::Error::last_os_error());
    }
    if !fs::read_to_string("/proc/net/dev")?
        .lines()
        .skip(2)
        .all(|s| s.trim().starts_with("lo:"))
        || !Command::new("/sbin/ip")
            .args(["link", "set", "lo", "up"])
            .status()?
            .success()
    {
        return Err(invalid("expected private loopback only"));
    }
    if !Command::new("/sbin/ip")
        .args([
            "route",
            "add",
            "local",
            "255.255.255.255/32",
            "dev",
            "lo",
            "src",
            "127.0.0.1",
        ])
        .status()?
        .success()
    {
        return Err(invalid("test route failure"));
    }
    let server = UdpSocket::bind("0.0.0.0:67")?;
    server.set_read_timeout(Some(Duration::from_secs(2)))?;
    let sender = thread::spawn(move || -> io::Result<()> {
        let mut buf = [0; 16];
        let (n, peer) = server.recv_from(&mut buf)?;
        if peer.port() != 68 || &buf[..n] != b"test" {
            return Err(invalid("unexpected discovery"));
        }
        UdpSocket::bind("127.0.0.1:69")?.send_to(b"wrong", "127.0.0.1:68")?;
        server.send_to(&synthetic_offer(), "127.0.0.1:68")?;
        Ok(())
    });
    panel_network::isolated(
        panel_network::Panel::Dhcp(1),
        Command::new(env::current_exe()?).arg("--network-child"),
    )?;
    sender.join().map_err(|_| invalid("server failed"))??;
    println!("dhcp_packet_hooks=passed wrong_port=blocked offer=received");
    Ok(())
}

#[cfg(target_os = "linux")]
fn network_child() -> io::Result<()> {
    panel_network::check_child()?;
    if !fs::read_to_string("/proc/net/dev")?
        .lines()
        .skip(2)
        .all(|s| s.trim().starts_with("lo:"))
    {
        return Err(invalid("unexpected interface"));
    }
    let socket = UdpSocket::bind("0.0.0.0:68")?;
    socket.set_broadcast(true)?;
    socket.set_read_timeout(Some(Duration::from_secs(3)))?;
    if socket
        .send_to(b"test", "255.255.255.255:68")
        .err()
        .and_then(|e| e.raw_os_error())
        != Some(1)
    {
        return Err(invalid("unexpected port allowed"));
    }
    socket.send_to(b"test", "255.255.255.255:67")?;
    let mut buf = [0; MAX_REPLY];
    let n = socket.recv(&mut buf)?;
    if buf[..n] != synthetic_offer() {
        return Err(invalid("unexpected packet accepted"));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    match env::args().skip(1).collect::<Vec<_>>().as_slice() {
        #[cfg(target_os = "linux")]
        [mode] if mode == "--network-test" => network_test(),
        #[cfg(target_os = "linux")]
        [mode] if mode == "--network-child" => network_child(),
        [mode] if mode == "--probe" || mode == "--broker" => {
            if env::var_os("CANNOTLAH_DHCP").is_none() {
                fixed_device()?;
                let index = fs::read_to_string("/sys/class/net/eth0/ifindex")?
                    .trim()
                    .parse::<u32>()
                    .map_err(io::Error::other)?;
                if index == 0 {
                    return Err(invalid("missing WAN index"));
                }
                let output = panel_network::isolated(
                    panel_network::Panel::Dhcp(index),
                    std::process::Command::new(env::current_exe()?)
                        .arg(mode)
                        .env("CANNOTLAH_DHCP", "1"),
                )?;
                print!(
                    "{}",
                    String::from_utf8(output.stdout).map_err(io::Error::other)?
                );
                return Ok(());
            }
            panel_network::check_child()?;
            panel_network::denied_socket(2, 1)?;
            panel_network::denied_socket(10, 2)?;
            let started = Instant::now();
            let result = current_status()?;
            if mode == "--probe" {
                let mut usage = Rusage::default();
                if unsafe { getrusage(0, &mut usage) } == 0 {
                    eprintln!(
                        "route_status_wall_us={} cpu_us={} maxrss_kib={}",
                        started.elapsed().as_micros(),
                        (usage.user.sec + usage.system.sec) * 1_000_000
                            + usage.user.usec
                            + usage.system.usec,
                        usage.maxrss_kib
                    );
                }
            }
            if mode == "--broker" {
                println!("{}", json!({"res":{"code":0,"data":result}}));
            } else {
                println!("{result}");
            }
            Ok(())
        }
        [mode] if mode == "--standin-offer" => {
            println!("{}", standin_offer()?);
            Ok(())
        }
        [mode] if mode == "--standin-responder" => standin_responder(),
        #[cfg(target_os = "linux")]
        [mode] if mode == "--standins" => standins(),
        _ => Err(invalid("expected fixed status mode")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fixed_discovery_and_offer_parser() {
        let xid = [1, 2, 3, 4];
        let mac = [2, 4, 6, 8, 10, 12];
        let request = discovery(xid, mac);
        assert_eq!(&request[4..8], &xid);
        assert_eq!(&request[28..34], &mac);
        assert_eq!(&request[240..], &[53, 1, 1, 55, 4, 1, 3, 6, 15, 255]);
        let mut offer = request;
        offer[0] = 2;
        offer[16..20].copy_from_slice(&[192, 168, 99, 20]);
        offer[24..28].copy_from_slice(&[192, 168, 99, 1]);
        offer.truncate(240);
        offer.extend_from_slice(&[
            53, 1, 2, 1, 4, 255, 255, 255, 0, 3, 4, 192, 168, 99, 1, 6, 4, 1, 1, 1, 1, 255,
        ]);
        let parsed = parse_offer(
            &offer,
            xid,
            mac,
            Some(Ipv4Addr::new(192, 168, 99, 2)),
            Some(Ipv4Addr::new(255, 255, 255, 0)),
        )
        .unwrap();
        assert_eq!(parsed["detected"], 2);
        assert_eq!(parsed["valid"], true);
        assert_eq!(parsed["dns"], json!(["192.168.99.1", "1.1.1.1"]));
        let mut wrong_xid = offer.clone();
        wrong_xid[4] = 9;
        let mut wrong_mac = offer.clone();
        wrong_mac[28] = 9;
        let mut wrong_type = offer.clone();
        wrong_type[242] = 3;
        let mut invalid_mask = offer.clone();
        invalid_mask[246] = 0;
        let mut duplicate_type = offer.clone();
        duplicate_type.pop();
        duplicate_type.extend_from_slice(&[53, 1, 2, 255]);
        let truncated = offer[..247].to_vec();
        for packet in [
            wrong_xid,
            wrong_mac,
            wrong_type,
            invalid_mask,
            duplicate_type,
            truncated,
        ] {
            assert!(parse_offer(&packet, xid, mac, None, None).is_none());
        }
    }
}
