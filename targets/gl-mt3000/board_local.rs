//! The trial owns one temporary dnsmasq fragment. The service accepts
//! no uploaded data, paths, host names or addresses from the request.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

const DIR: &str = "/tmp/dnsmasq.d";
const FILE: &str = "/tmp/dnsmasq.d/cannotlah-local.conf";
const CONFIG: &str = "/var/etc/dnsmasq.conf.cfg01411c";
const HOST: &str = "host-record=lab.invalid,192.0.2.1\n";
const LAB: &str = "dhcp-host=02:11:22:33:44:55,192.168.8.45,lab\n";
const EDIT: &str = "dhcp-host=02:11:22:33:44:55,192.168.8.23,Changed\n";

const EXISTING: &str = "dhcp-host=02:11:22:33:44:22,192.168.8.22,Existing\n";
const CHANGED: &str = "dhcp-host=02:11:22:33:44:22,192.168.8.23,Changed\n";

fn fragment(stage: u8) -> io::Result<String> {
    match stage {
        84 | 87 | 123 => Ok(HOST.into()),
        85 => Ok(format!("{HOST}{LAB}")),
        121 => Ok(format!("{HOST}{EXISTING}")),
        122 => Ok(format!("{HOST}{CHANGED}")),
        86 => Ok(format!("{HOST}{EDIT}")),
        _ => Err(invalid_input("unknown DNS stage")),
    }
}

pub(super) fn service_pid() -> io::Result<u32> {
    let out = Command::new("/rom/bin/ubus")
        .env_clear()
        .args(["-S", "call", "service", "list", r#"{"name":"dnsmasq"}"#])
        .output()?;
    if !out.status.success() || out.stdout.len() > 65536 {
        return Err(invalid_data("service unavailable"));
    }
    let data: Value = serde_json::from_slice(&out.stdout)?;
    let s = &data["dnsmasq"]["instances"]["cfg01411c"];
    if s["command"][0] != "/usr/sbin/dnsmasq"
        || s["command"][1] != "-C"
        || s["command"][2] != CONFIG
        || s["running"] != true
        || s["respawn"]["timeout"] != 5
        || s["respawn"]["retry"] != -1
    {
        return Err(invalid_data("unexpected DNS instance"));
    }
    s["pid"]
        .as_u64()
        .and_then(|p| u32::try_from(p).ok())
        .filter(|p| *p > 1)
        .ok_or_else(|| invalid_data("missing DNS process"))
}

fn safe_file(path: &Path, limit: u64) -> io::Result<String> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o022 != 0 || m.len() > limit {
        return Err(invalid_data("unexpected DNS file"));
    }
    fs::read_to_string(path)
}

fn conflict(body: &str) -> bool {
    let lower = body.to_ascii_lowercase();
    [
        "lab.invalid",
        "02:11:22:33:44:55",
        "02:11:22:33:44:22",
        "192.168.8.22",
        "192.168.8.45",
        "192.168.8.23",
    ]
    .iter()
    .any(|s| lower.contains(s))
        || lower
            .split(|c: char| c.is_whitespace() || c == ',' || c == '=')
            .any(|s| matches!(s, "lab" | "changed" | "existing"))
}

fn current(work: &Path) -> io::Result<(u8, u32)> {
    root_owned_dir(Path::new(DIR))?;
    for entry in fs::read_dir(DIR)? {
        if entry?.path() != Path::new(FILE) {
            return Err(invalid_data("foreign DNS fragment"));
        }
    }
    let marker = work.join("local.progress");
    if !marker.try_exists()? && !Path::new(FILE).try_exists()? {
        return Ok((0, 0));
    }
    // Only the literal retained host can start a new reservation sequence.
    // A prior reservation never grants edit or removal authority.
    if !marker.try_exists()? && safe_file(Path::new(FILE), 256)? == HOST {
        return Ok((84, 0));
    }
    let progress = safe_file(&marker, 32)?;
    let (step, pid) = progress
        .split_once(' ')
        .ok_or_else(|| invalid_data("missing DNS stage"))?;
    let step = step.parse().map_err(invalid_data)?;
    if !matches!(step,84..=87 | 121..=123) || safe_file(Path::new(FILE), 256)? != fragment(step)? {
        return Err(invalid_data("foreign DNS content"));
    }
    Ok((step, pid.parse().map_err(invalid_data)?))
}

const EXPECTED: &str = "conf-file=/etc/dnsmasq.conf
dhcp-authoritative
domain-needed
localise-queries
read-ethers
enable-ubus=dnsmasq
expand-hosts
bind-dynamic
local-service
filter-AAAA
edns-packet-max=1232
domain=lan
local=/lan/
addn-hosts=/tmp/hosts
dhcp-leasefile=/tmp/dhcp.leases
dhcp-script=/usr/lib/dnsmasq/dhcp-script.sh
script-arp
resolv-file=/tmp/resolv.conf.d/resolv.conf.auto
dhcp-broadcast=tag:needs-broadcast
conf-dir=/tmp/dnsmasq.d
user=dnsmasq
group=dnsmasq
dhcp-ignore-names=tag:dhcp_bogus_hostname
conf-file=/usr/share/dnsmasq/dhcpbogushostname.conf
bogus-priv
conf-file=/usr/share/dnsmasq/rfc6761.conf
dhcp-range=set:lan,192.168.8.100,192.168.8.249,255.255.255.0,12h
enable-ra
quiet-ra";

fn expected_config(config: &str) -> bool {
    !conflict(config)
        && config
            .lines()
            .filter(|s| !s.is_empty() && !s.starts_with('#') && !s.starts_with("dhcp-host="))
            .eq(EXPECTED.lines())
}
fn profile() -> io::Result<bool> {
    root_owned_dir(Path::new("/tmp/etc"))?;
    root_owned_dir(Path::new("/tmp/hosts"))?;
    let config = safe_file(Path::new(CONFIG), 16384)?;
    if !expected_config(&config)
        || uci_live_get("network.lan.ipaddr")? != "192.168.8.1"
        || uci_live_get("network.lan.netmask")? != "255.255.255.0"
    {
        return Ok(false);
    }
    for f in [
        "/etc/dnsmasq.conf",
        "/etc/ethers",
        "/usr/lib/dnsmasq/dhcp-script.sh",
        "/usr/share/dnsmasq/dhcpbogushostname.conf",
        "/usr/share/dnsmasq/rfc6761.conf",
        "/usr/sbin/dnsmasq",
    ] {
        if fs::read(f)? != fs::read(format!("/rom{f}"))? {
            return Ok(false);
        }
    }
    for f in ["/etc/hosts", "/tmp/dhcp.leases", "/etc/config/dhcp"] {
        if conflict(&fs::read_to_string(f)?) {
            return Ok(false);
        }
    }
    for f in fs::read_dir("/tmp/hosts")? {
        if conflict(&safe_file(&f?.path(), 65536)?) {
            return Ok(false);
        }
    }
    Ok(true)
}

fn transition(old: u8, stage: u8) -> bool {
    matches!(
        (old, stage),
        (0, 84) | (84, 85) | (85, 86) | (86, 87) | (84 | 87, 121) | (121, 122) | (122, 123)
    )
}

pub(super) fn edit(work: &Path, stage: u8) -> io::Result<bool> {
    let (old, prev) = current(work)?;
    if !transition(old, stage) || !profile()? {
        return Ok(false);
    }
    let pid = service_pid()?;
    if prev == pid {
        return Ok(false);
    }
    let tmp = work.join("local.pending");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .open(&tmp)?;
    file.write_all(fragment(stage)?.as_bytes())?;
    drop(file);
    if current(work)? != (old, prev) {
        return Ok(false);
    }
    if old == 0 {
        fs::hard_link(&tmp, FILE)?;
        fs::remove_file(&tmp)?;
    } else {
        fs::rename(&tmp, FILE)?;
    }
    let mut mark = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&tmp)?;
    write!(mark, "{stage} {pid}")?;
    drop(mark);
    fs::rename(tmp, work.join("local.progress"))?;
    if current(work)? != (stage, pid)
        || !Command::new("/rom/usr/sbin/dnsmasq")
            .env_clear()
            .args(["--test", "-C", CONFIG])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?
            .success()
        || service_pid()? != pid
    {
        return Ok(false);
    }
    // procd supervises exactly this instance and starts a fresh process after five seconds.
    Ok(Command::new("/rom/bin/ubus")
        .env_clear()
        .args([
            "call",
            "service",
            "signal",
            r#"{"name":"dnsmasq","instance":"cfg01411c","signal":15}"#,
        ])
        .stdout(Stdio::null())
        .status()?
        .success())
}

pub(super) fn read(work: &Path) -> io::Result<Option<Value>> {
    let (stage, pid) = current(work)?;
    if stage == 0 || !matches!(service_pid(),Ok(active) if active!=pid) {
        return Ok(Some(json!({"ready":false})));
    }
    let (ip, name) = match stage {
        85 => ("192.168.8.45", "lab"),
        86 | 122 => ("192.168.8.23", "Changed"),
        121 => ("192.168.8.22", "Existing"),
        _ => ("", ""),
    };
    Ok(Some(
        json!({"ready":true,"stage":stage,"host":"lab.invalid","address":"192.0.2.1","reservation":ip,"name":name}),
    ))
}

#[test]
fn only_trial_records() {
    assert!(transition(84, 121) && transition(121, 122) && transition(122, 123));
    for step in [0, 84, 85, 86, 87, 123] {
        assert!(!transition(step, 122) && !transition(step, 123));
    }
    assert!(conflict("02:11:22:33:44:22") && conflict("192.168.8.22"));
    assert_eq!(fragment(123).unwrap(), HOST);
    assert_eq!(fragment(122).unwrap(), format!("{HOST}{CHANGED}"));
    assert!(expected_config(EXPECTED));
    assert!(!expected_config(&format!(
        "{EXPECTED}\nconf-file=/tmp/extra"
    )));
    assert!(!expected_config(&format!(
        "{EXPECTED}\ndhcp-host=02:11:22:33:44:55"
    )));
    assert!(!expected_config(
        &EXPECTED.replace("group=dnsmasq", "group=root")
    ));
    assert!(fragment(83).is_err() && fragment(88).is_err());
    assert_eq!(fragment(84).unwrap(), fragment(87).unwrap());
    for code in 84..=87 {
        let body = fragment(code).unwrap();
        assert!(conflict(&body));
        assert!(
            body.lines()
                .all(|l| l == HOST.trim() || l == LAB.trim() || l == EDIT.trim())
        );
    }
    assert!(conflict("02:11:22:33:44:55"));
    assert!(conflict("192.168.8.23"));
    assert!(conflict("LAB.INVALID"));
    assert!(!conflict("192.168.8.1 router"));
}
