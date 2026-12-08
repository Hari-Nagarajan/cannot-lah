//! GL-MT3000 Linux 6.6 cgroup v2 policy. Install on an empty group before nginx
//! opens its listeners. Cgroup attachments last until the group is removed.
pub mod bus;
#[cfg(target_os = "linux")]
#[path = "request-isolation.rs"]
pub mod isolation;
pub mod recovery;
#[cfg(all(test, not(target_os = "linux")))]
#[path = "request_filter.rs"]
mod request_filter;
use std::{
    fs, io,
    path::{Path, PathBuf},
};

#[derive(Clone, Copy)]
pub enum Panel {
    Trial,
    Main,
    Local,
    Health,
    Dns,
    Vendor(std::net::Ipv4Addr),
    Dhcp(u32),
}

fn sibling(runtime: &Path, suffix: &str) -> PathBuf {
    runtime.with_file_name(format!(
        "{}.{}",
        runtime.file_name().unwrap().to_string_lossy(),
        suffix
    ))
}

pub fn valid_runtime_path(runtime: &Path) -> bool {
    let Some(name) = runtime.file_name().and_then(|part| part.to_str()) else {
        return false;
    };
    let Some(suffix) = name.strip_prefix("cannotlah-webpath.") else {
        return false;
    };
    runtime.parent() == Some(Path::new("/tmp"))
        && suffix.len() == 6
        && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn validate(runtime: &Path) -> io::Result<()> {
    if !valid_runtime_path(runtime) {
        return Err(io::Error::other("invalid panel runtime"));
    }
    Ok(())
}

// The runner owns teardown even when a supervised process dies.
pub struct PanelRuntime(PathBuf);
use std::process::{Child, Command};
impl PanelRuntime {
    pub fn prepare(runtime: &Path) -> io::Result<Self> {
        validate(runtime)?;
        prepare_groups(&group(runtime), attach)?;
        Ok(Self(runtime.to_owned()))
    }
    pub fn spawn_local(&self, mut command: Command) -> io::Result<Child> {
        enter_on_exec(&sibling(&self.0, "local"), &mut command)?;
        command.spawn()
    }
    pub fn spawn_server(&self, mut command: Command) -> io::Result<Child> {
        install(&self.0, Panel::Main)?;
        enter_on_exec(&self.0, &mut command)?;
        command.spawn()
    }
}
pub fn install_switch(runtime: &Path) -> io::Result<()> {
    validate(runtime)?;
    install(&sibling(runtime, "main"), Panel::Main)
}
pub fn install_trial(runtime: &Path) -> io::Result<()> {
    validate(runtime)?;
    install(runtime, Panel::Trial)
}
fn prepare_groups(base: &Path, attach: impl Fn(&Path, Panel) -> io::Result<()>) -> io::Result<()> {
    let local = sibling(base, "local");
    create(&local, Panel::Local, &attach)?;
    if let Err(error) = create(&sibling(base, "health"), Panel::Health, &attach) {
        fs::remove_dir(local)?;
        return Err(error);
    }
    Ok(())
}

pub fn cleanup(runtime: &Path) -> io::Result<()> {
    validate(runtime)?;
    remove_groups(&group(runtime))
}
fn remove_groups(base: &Path) -> io::Result<()> {
    let prefix = format!("{}.call.", base.file_name().unwrap().to_string_lossy());
    let mut errors = Vec::new();
    for entry in fs::read_dir(base.parent().unwrap())? {
        let entry = entry?;
        if entry
            .file_name()
            .to_string_lossy()
            .strip_prefix(&prefix)
            .is_some_and(|pid| !pid.is_empty() && pid.bytes().all(|b| b.is_ascii_digit()))
        {
            errors.push(fs::remove_dir(entry.path()));
        }
    }
    for path in [
        sibling(base, "local"),
        sibling(base, "health"),
        base.to_owned(),
    ] {
        errors.push(fs::remove_dir(path));
    }
    for result in errors {
        if let Err(error) = result
            && error.kind() != io::ErrorKind::NotFound
        {
            return Err(error);
        }
    }
    Ok(())
}

#[test]
fn partial_attachment_and_recovery() {
    let temp = std::env::temp_dir().join(format!("panel-test-{}", std::process::id()));
    fs::create_dir(&temp).unwrap();
    let base = temp.join("trial");
    let local = sibling(&base, "local");
    let health = sibling(&base, "health");
    fs::create_dir(&health).unwrap();
    assert!(prepare_groups(&base, |_, _| Ok(())).is_err());
    assert!(!local.exists() && health.exists());
    fs::remove_dir(health).unwrap();
    assert!(
        prepare_groups(&base, |_, p| if matches!(p, Panel::Health) {
            Err(io::Error::other("attach"))
        } else {
            Ok(())
        })
        .is_err()
    );
    prepare_groups(&base, |_, _| Ok(())).unwrap();
    for suffix in ["call.123", "call.other"] {
        fs::create_dir(sibling(&base, suffix)).unwrap()
    }
    remove_groups(&base).unwrap();
    remove_groups(&base).unwrap();
    fs::remove_dir(sibling(&base, "call.other")).unwrap();
    fs::remove_dir(temp).unwrap();
}

// The single-use parent owns the attachment until the child exits. Never
// migrate the broker itself or reuse a group left by an interrupted call.
pub fn isolated(
    panel: Panel,
    command: &mut std::process::Command,
) -> io::Result<std::process::Output> {
    let origin = fs::read_to_string("/proc/self/cgroup")?;
    let name = origin.trim().strip_prefix("0::/").unwrap_or_default();
    let base = name
        .strip_suffix(".local")
        .filter(|n| n.starts_with("cannotlah-webpath.") && !n.contains('/'))
        .unwrap_or("cannotlah-helper");
    let runtime = PathBuf::from(format!("{base}.call.{}", std::process::id()));
    install(&runtime, panel)?;
    let result = enter_on_exec(&runtime, command)
        .and_then(|_| command.stderr(std::process::Stdio::inherit()).output());
    fs::remove_dir(group(&runtime))?;
    let output = result?;
    if !output.status.success() {
        return Err(io::Error::other("network helper failed"));
    }
    Ok(output)
}

pub fn check_child() -> io::Result<()> {
    unsafe extern "C" {
        fn getppid() -> i32;
    }
    let suffix = format!(".call.{}", unsafe { getppid() });
    if !fs::read_to_string("/proc/self/cgroup")?
        .trim()
        .ends_with(&suffix)
    {
        return Err(io::Error::other("missing helper network policy"));
    }
    Ok(())
}

pub fn denied_socket(family: i32, kind: i32) -> io::Result<()> {
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, proto: i32) -> i32;
    }
    use std::os::fd::{FromRawFd, OwnedFd};
    let fd = unsafe { socket(family, kind, 0) };
    if fd < 0 && io::Error::last_os_error().raw_os_error() == Some(1) {
        return Ok(());
    }
    if fd >= 0 {
        drop(unsafe { OwnedFd::from_raw_fd(fd) });
    }
    Err(io::Error::other("expected denied IP socket"))
}

pub fn check_local() -> io::Result<()> {
    for family in [2, 10] {
        for kind in [1, 2] {
            denied_socket(family, kind)?;
        }
    }
    Ok(())
}

fn group(runtime: &Path) -> PathBuf {
    Path::new("/sys/fs/cgroup").join(runtime.file_name().expect("validated runtime"))
}

fn enter_on_exec(runtime: &Path, command: &mut std::process::Command) -> io::Result<()> {
    use std::os::unix::process::CommandExt;
    let mut members = fs::OpenOptions::new()
        .write(true)
        .open(group(runtime).join("cgroup.procs"))?;
    // Only the child moves. A single write is async-signal-safe before exec.
    unsafe {
        command.pre_exec(move || {
            use std::io::Write;
            if members.write(b"0\n")? != 2 {
                return Err(io::Error::from_raw_os_error(5));
            }
            Ok(())
        });
    }
    Ok(())
}

fn install(runtime: &Path, panel: Panel) -> io::Result<()> {
    create(&group(runtime), panel, attach)
}
fn create(
    path: &Path,
    panel: Panel,
    attach: impl FnOnce(&Path, Panel) -> io::Result<()>,
) -> io::Result<()> {
    fs::create_dir(path)?;
    if let Err(err) = attach(path, panel) {
        fs::remove_dir(path)?;
        return Err(err);
    }
    Ok(())
}

#[cfg(not(all(target_os = "linux", target_arch = "aarch64", target_endian = "little")))]
fn attach(_: &Path, _: Panel) -> io::Result<()> {
    Err(io::Error::other("requires little-endian Linux ARM64"))
}

#[cfg(any(
    test,
    all(target_os = "linux", target_arch = "aarch64", target_endian = "little")
))]
mod policy {
    use super::Panel;
    // Linux UAPI bpf_insn. R0 starts at deny. Each failed comparison jumps
    // directly to EXIT. Only a complete match reaches the allow instruction.
    const DENY: u64 = 0xb7;
    const ALLOW: u64 = (1 << 32) | DENY;
    const EXIT: u64 = 0x95;
    fn load(offset: u16) -> u64 {
        0x1261 | (u64::from(offset) << 16)
    } // r2 = *(u32 *)(r1 + offset)
    fn check(fields: &[(u16, u32)], ports: Option<[u16; 2]>) -> Vec<u64> {
        let mut code = vec![DENY];
        for &(offset, value) in fields {
            code.push(load(offset));
            code.push(0x0256 | (u64::from(value) << 32)); // jne r2, value, exit
        }
        if let Some([http, https]) = ports {
            code.push(load(24)); // bpf_sock_addr.user_port in network order
            code.push(0x10215 | (u64::from(http.to_be()) << 32)); // jeq skips HTTPS test
            code.push(0x0256 | (u64::from(https.to_be()) << 32));
        }
        code.extend([ALLOW, EXIT]);
        let last = code.len() - 1;
        for (i, ins) in code.iter_mut().enumerate() {
            if *ins & 255 == 0x56 {
                *ins |= ((last - i - 1) as u64) << 16;
            }
        }
        code
    }

    // Match UDP or TCP by socket type. Restrict protocols separately on
    // connect so that the health check can only use TCP for HTTP.
    fn dns_socket() -> Vec<u64> {
        vec![
            DENY,
            load(8),
            0x0000000100010215,
            0x0000000200040256,
            load(12),
            0x0000000600010215,
            0x0000001100010256,
            ALLOW,
            EXIT,
        ]
    }

    fn helper(panel: Panel) -> Vec<(u32, u32, Vec<u64>)> {
        let deny = || vec![DENY, EXIT];
        let port = |p: u16| u32::from(p.to_be());
        let localhost = u32::from_ne_bytes([127, 0, 0, 1]);
        let mut hooks = vec![
            (9, 2, deny()),
            (18, 8, deny()),
            (18, 9, deny()),
            (18, 10, deny()),
            (18, 11, deny()),
            (18, 14, deny()),
            (18, 15, deny()),
        ];
        match panel {
            Panel::Local => {
                hooks.push((8, 0, deny()));
                hooks.push((8, 1, deny()));
            }
            Panel::Dns | Panel::Health => {
                hooks[0].2 = dns_socket();
                hooks[1].2 = check(&[(4, 0), (24, 0)], None);
                hooks[3].2 = check(&[(4, localhost)], Some([53, 53]));
                hooks[5].2 = hooks[3].2.clone();
                if matches!(panel, Panel::Health) {
                    // Accept 53 or (80 and TCP).
                    hooks[3].2 = vec![
                        DENY,
                        load(4),
                        0x60256 | (u64::from(localhost) << 32),
                        load(24),
                        0x30215 | (u64::from(port(53)) << 32),
                        0x30256 | (u64::from(port(80)) << 32),
                        load(36),
                        0x0000000600010256,
                        ALLOW,
                        EXIT,
                    ];
                } else {
                    hooks[2].2 = check(&[(8, 0), (12, 0), (16, 0), (20, 0), (24, 0)], None);
                    hooks[4].2 = check(
                        &[(8, 0), (12, 0), (16, 0), (20, 1u32.to_be()), (24, port(53))],
                        None,
                    );
                    hooks[6].2 = hooks[4].2.clone();
                }
            }
            Panel::Vendor(ip) => {
                hooks[0].2 = check(&[(4, 2), (8, 1), (12, 6)], None);
                hooks[3].2 = check(
                    &[(4, u32::from_ne_bytes(ip.octets())), (24, port(443))],
                    None,
                );
            }
            Panel::Dhcp(index) => {
                hooks[0].2 = check(&[(4, 2), (8, 2), (12, 17)], None);
                hooks[1].2 = check(&[(4, 0), (24, port(68))], None);
                hooks[5].2 = check(&[(4, u32::MAX), (24, port(67))], None);
                // __sk_buff.ifindex on output and ingress_ifindex on input
                hooks.push((8, 1, dhcp_packet(40, index, [0, 68, 0, 67])));
                hooks.push((8, 0, dhcp_packet(36, index, [0, 67, 0, 68])));
            }
            _ => unreachable!(),
        }
        hooks
    }

    // Read the IPv4 header and UDP ports relative to the network header
    // even when the kernel already advanced skb->data to the UDP header.
    fn dhcp_packet(offset: u16, index: u32, ports: [u8; 4]) -> Vec<u64> {
        vec![
            DENY,
            load(offset),
            0x000e0256 | (u64::from(index) << 32), // ingress_ifindex
            0x02b7,
            0xa3bf,
            0xffffffe800000307, // r2=0, r3=fp-24
            0x00000018000004b7,
            0x00000001000005b7, // 24 bytes, BPF_HDR_START_NET
            0x0000004400000085,
            0x02bf,
            DENY,
            0x00050256, // skb_load_bytes_relative, require success
            0xffe8a271,
            0x0000004500030256, // IPv4 without options
            0xfffca261,
            (u64::from(u32::from_ne_bytes(ports)) << 32) | 0x10256,
            ALLOW,
            EXIT,
        ]
    }

    pub fn programs(panel: Panel) -> Vec<(u32, u32, Vec<u64>)> {
        let (v4, v6, ports) = match panel {
            Panel::Trial => (
                u32::from_ne_bytes([127, 0, 0, 1]),
                1u32.to_be(),
                [18086, 18087],
            ),
            other @ (Panel::Local
            | Panel::Health
            | Panel::Dns
            | Panel::Vendor(_)
            | Panel::Dhcp(_)) => return helper(other),
            Panel::Main => (0, 0, [80, 443]), // existing wildcard listeners in nginx-boot.conf.in
        };
        // (program type, expected attach type, instructions) from linux/bpf.h.
        // bpf_sock.type/protocol and bpf_sock_addr.user_ip4/user_ip6.
        vec![
            (9, 2, check(&[(8, 1), (12, 6)], None)), // SOCK_STREAM and IPPROTO_TCP
            (18, 8, check(&[(4, v4)], Some(ports))),
            (
                18,
                9,
                check(&[(8, 0), (12, 0), (16, 0), (20, v6)], Some(ports)),
            ),
            (18, 10, vec![DENY, EXIT]), // connect4
            (18, 11, vec![DENY, EXIT]), // connect6
            (18, 14, vec![DENY, EXIT]), // UDP sendmsg4
            (18, 15, vec![DENY, EXIT]), // UDP sendmsg6
        ]
    }

    #[cfg(test)]
    mod tests {
        use super::*;
        // Execute the emitted instructions, including their branch offsets.
        fn allows(code: &[u64], fields: &[(usize, u32)]) -> bool {
            let (mut pc, mut r0, mut r2) = (0, false, 0);
            loop {
                let ins = code[pc];
                pc += 1;
                let off = ((ins >> 16) & 65535) as usize;
                let value = (ins >> 32) as u32;
                match ins as u16 {
                    0xb7 => r0 = value == 1,
                    0x1261 => r2 = fields.iter().find(|p| p.0 == off).map_or(0, |p| p.1),
                    0x0256 => {
                        if r2 != value {
                            pc += off
                        }
                    }
                    0x0215 => {
                        if r2 == value {
                            pc += off
                        }
                    }
                    0x95 => return r0,
                    _ => panic!("unexpected instruction"),
                }
            }
        }
        fn permits(policy: Panel, hook: u32, fields: &[(usize, u32)]) -> bool {
            let hooks = programs(policy);
            allows(&hooks.iter().find(|p| p.1 == hook).unwrap().2, fields)
        }
        #[test]
        fn local_helpers_cannot_open_or_use_ip() {
            for (_, _, code) in programs(Panel::Local) {
                assert!(!allows(&code, &[(4, 2), (8, 1), (12, 6)]));
            }
        }
        #[test]
        fn resolver_and_health_are_loopback_only() {
            for policy in [Panel::Dns, Panel::Health] {
                for (kind, proto, ok) in
                    [(1, 6, true), (2, 17, true), (3, 17, false), (1, 132, false)]
                {
                    assert_eq!(permits(policy, 2, &[(8, kind), (12, proto)]), ok);
                }
                for hook in [10, 14] {
                    for port in [53u16, 80, 443] {
                        let field = (24, u32::from(port.to_be()));
                        for proto in [6, 17] {
                            assert_eq!(
                                permits(policy, hook, &[(4, 0x0100007f), field, (36, proto)]),
                                port == 53
                                    || matches!(policy, Panel::Health)
                                        && hook == 10
                                        && proto == 6
                                        && port == 80
                            );
                            assert!(!permits(
                                policy,
                                hook,
                                &[(4, 0x0200007f), field, (36, proto)]
                            ));
                        }
                    }
                }
                for hook in [11, 15] {
                    let field = (24, u32::from(53u16.to_be()));
                    assert_eq!(
                        permits(policy, hook, &[(20, 1u32.to_be()), field]),
                        matches!(policy, Panel::Dns)
                    );
                    assert!(!permits(policy, hook, &[(8, 1), (20, 1u32.to_be()), field]));
                }
            }
        }
        #[test]
        fn vendor_address_and_dhcp_broadcast_are_exact() {
            let vendor = Panel::Vendor([8, 8, 8, 200].into());
            let dhcp = Panel::Dhcp(2);
            for (policy, hook, addr, port) in [
                (vendor, 10, 0xc8080808, 443u16),
                (dhcp, 8, 0, 68),
                (dhcp, 14, u32::MAX, 67),
            ] {
                let field = (24, u32::from(port.to_be()));
                assert!(permits(policy, hook, &[(4, addr), field]));
                assert!(!permits(policy, hook, &[(4, addr ^ 1), field]));
                assert!(!permits(
                    policy,
                    hook,
                    &[(4, addr), (24, u32::from((port + 1).to_be()))]
                ));
            }
            for (kind, proto) in [(1, 6), (2, 17)] {
                let fields = [(4, 2), (8, kind), (12, proto)];
                assert_eq!(permits(vendor, 2, &fields), kind == 1);
                assert_eq!(permits(dhcp, 2, &fields), kind == 2);
            }
            for policy in [vendor, dhcp] {
                assert!(!permits(policy, 2, &[(4, 10), (8, 1), (12, 6)]));
                for hook in [9, 11, 15] {
                    assert!(!permits(policy, hook, &[]));
                }
            }
            assert!(!permits(dhcp, 10, &[]));
            for hook in [0, 1] {
                assert!(!permits(dhcp, hook, &[(36, 3), (40, 3)]));
            }
        }
        #[test]
        fn panel_allows_only_tcp_and_denies_active_connections() {
            for panel in [Panel::Trial, Panel::Main] {
                let p = programs(panel);
                assert_eq!(
                    p.iter().map(|v| (v.0, v.1)).collect::<Vec<_>>(),
                    [
                        (9, 2),
                        (18, 8),
                        (18, 9),
                        (18, 10),
                        (18, 11),
                        (18, 14),
                        (18, 15)
                    ]
                );
                assert!(allows(&p[0].2, &[(8, 1), (12, 6)]));
                for pair in [(2, 17), (3, 6), (1, 132)] {
                    assert!(!allows(&p[0].2, &[(8, pair.0), (12, pair.1)]));
                }
                for (_, _, code) in &p[3..] {
                    assert!(!allows(code, &[]));
                }
            }
        }
        #[test]
        fn panel_rejects_other_addresses_and_ports() {
            for (panel, ip4, ip6, ports) in [
                (Panel::Trial, 0x0100007f, 0x01000000, [18086, 18087]),
                (Panel::Main, 0, 0, [80, 443]),
            ] {
                let p = programs(panel);
                for port in [0u16, 80, 443, 18086, 18087, 8080, 65535] {
                    let port_field = (24, u32::from(port.to_be()));
                    assert_eq!(
                        allows(&p[1].2, &[(4, ip4), port_field]),
                        ports.contains(&port)
                    );
                    assert_eq!(
                        allows(&p[2].2, &[(20, ip6), port_field]),
                        ports.contains(&port)
                    );
                    assert!(!allows(&p[1].2, &[(4, ip4 ^ 1), port_field]));
                    for offset in [8, 12, 16, 20] {
                        assert!(!allows(&p[2].2, &[(offset, 1), (20, ip6), port_field]));
                    }
                }
            }
        }
    }
}

#[cfg(all(target_os = "linux", target_arch = "aarch64", target_endian = "little"))]
fn attach(path: &Path, panel: Panel) -> io::Result<()> {
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    unsafe extern "C" {
        fn syscall(n: isize, ...) -> isize;
    }
    fn bpf(op: i32, attr: &[u64; 18], hook: u32) -> io::Result<i32> {
        // ARM64 __NR_bpf. All buffers referenced by the attributes remain live.
        let rc = unsafe { syscall(280, op, attr.as_ptr(), std::mem::size_of_val(attr)) };
        if rc < 0 {
            return Err(io::Error::other(format!(
                "BPF command {op} hook {hook}: {}",
                io::Error::last_os_error()
            )));
        }
        Ok(rc as i32)
    }
    let group = fs::File::open(path)?;
    for (kind, hook, code) in policy::programs(panel) {
        let mut load = [0u64; 18];
        load[0] = u64::from(kind) | ((code.len() as u64) << 32);
        load[1] = code.as_ptr() as u64;
        load[2] = c"GPL".as_ptr() as u64;
        load[8] = u64::from(hook) << 32;
        let program = unsafe { OwnedFd::from_raw_fd(bpf(5, &load, hook)?) };
        let mut attach = [0u64; 18];
        attach[0] = group.as_raw_fd() as u64 | ((program.as_raw_fd() as u64) << 32);
        attach[1] = u64::from(hook);
        bpf(8, &attach, hook)?; // BPF_PROG_ATTACH, no override
    }
    Ok(())
}
