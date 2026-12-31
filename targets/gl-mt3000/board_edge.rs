//! Dedicated GL-MT3000 runtime checks. Only constants reach kernel controls.
use super::*;

const BLOCK: &str = "/proc/gl-black_white_list/list";
const EMPTY: &str = "SW : enable\nMode  : black\nDebug : 0\nID\tMAC\n";
const VERSION: &str = "/proc/sys/net/ipv4/conf/all/force_igmp_version";
const SNOOP: &str = "/sys/class/net/br-lan/bridge/multicast_snooping";
const PLAN: &str = r#"create table inet cl_trial_wan
add chain inet cl_trial_wan input_lab { type filter hook input priority -5; }
add rule inet cl_trial_wan input_lab iifname "eth0" tcp dport { 22, 443 } drop
add rule inet cl_trial_wan input_lab iifname "eth0" icmp type echo-request drop
add rule inet cl_trial_wan input_lab iifname "eth0" icmpv6 type echo-request drop
add rule inet cl_trial_wan input_lab iifname "sta1" tcp dport { 22, 443 } drop
add rule inet cl_trial_wan input_lab iifname "sta1" icmp type echo-request drop
add rule inet cl_trial_wan input_lab iifname "sta1" icmpv6 type echo-request drop
"#;
const BEFORE: &str = "port_forward.cl_trial_web=redirect
port_forward.cl_trial_web.dest='lan'
port_forward.cl_trial_web.dest_ip='192.168.8.45'
port_forward.cl_trial_web.dest_port='80'
port_forward.cl_trial_web.enabled='0'
port_forward.cl_trial_web.name='GL-CLNew'
port_forward.cl_trial_web.proto='tcp'
port_forward.cl_trial_web.src='wan'
port_forward.cl_trial_web.src_dport='8081'
port_forward.cl_trial_web.target='DNAT'
";
const DMZ: &str = "port_forward.cl_trial_dmz=redirect
port_forward.cl_trial_dmz.name='GL-DMZ'
port_forward.cl_trial_dmz.enabled='0'
port_forward.cl_trial_dmz.src='wan'
port_forward.cl_trial_dmz.dest='lan'
port_forward.cl_trial_dmz.dest_ip='192.168.8.88'
port_forward.cl_trial_dmz.proto='all'
port_forward.cl_trial_dmz.target='DNAT'
";

fn redirects() -> io::Result<String> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", "port_forward"])
        .output()?;
    if !out.status.success() || out.stdout.len() > 2048 {
        return Err(invalid_data("unexpected redirects"));
    }
    String::from_utf8(out.stdout).map_err(invalid_data)
}

fn wan() -> io::Result<bool> {
    let out = Command::new("/rom/usr/sbin/nft")
        .env_clear()
        .args(["list", "table", "inet", "cl_trial_wan"])
        .output()?;
    let s = String::from_utf8(out.stdout).map_err(invalid_data)?;
    Ok(out.status.success()
        && s.contains("hook input")
        && s.matches(" drop").count() == 6
        && s.matches("iifname \"eth0\"").count() == 3
        && s.matches("iifname \"sta1\"").count() == 3
        && s.matches("tcp dport { 22, 443 } drop").count() == 2
        && s.matches("icmp type echo-request drop").count() == 2
        && s.matches("icmpv6 type echo-request drop").count() == 2
        && !s.contains(" accept\n"))
}

fn blocked(s: &str) -> bool {
    let Some(rest) = s.strip_prefix(EMPTY) else {
        return false;
    };
    let mut fields = rest.split_whitespace();
    fields
        .next()
        .is_some_and(|v| v.trim_end_matches('.').parse::<u32>().is_ok())
        && fields
            .next()
            .is_some_and(|v| v.eq_ignore_ascii_case("02:11:22:33:44:56"))
        && fields.next().is_none()
}

pub(super) fn retained_redirect() -> io::Result<bool> {
    Ok(redirects()? == format!("{BEFORE}{DMZ}"))
}

pub(super) fn read(code: u8) -> io::Result<Value> {
    match code {
        100 if retained_redirect()? => {
            Ok(json!({"enabled":false,"priority":true,"dest_ip":"192.168.8.88"}))
        }
        101 if wan()?
            && uci_live_get("wan-access.@main[0].whitelist")? == "0"
            && preferences::stock("/etc/config/wan-access")? =>
        {
            Ok(
                json!({"ssh":false,"https":false,"ping":false,"enable_whitelist":false,"whitelist":[]}),
            )
        }
        102 if fs::read_to_string(VERSION)?.trim() == "2"
            && fs::read_to_string(SNOOP)?.trim() == "1" =>
        {
            Ok(json!({"enable":true,"version":2}))
        }
        103 if blocked(&fs::read_to_string(BLOCK)?)
            && flag("gl-black_white_list.global.enable")?
            && uci_live_get("gl-black_white_list.global.mode")? == "black" =>
        {
            Ok(json!({"mode":"black","mac":"02:11:22:33:44:56"}))
        }
        _ => Err(invalid_data("unconfirmed network setting")),
    }
}

fn send(mut cmd: Command, data: &str) -> io::Result<bool> {
    let mut child = cmd
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let sent = child.stdin.take().unwrap().write_all(data.as_bytes());
    let status = child.wait()?;
    sent?;
    Ok(status.success())
}

pub(super) fn edit(work: &Path, code: u8) -> io::Result<bool> {
    if uci_live_get("network.wan.device")? != "eth0"
        || uci_live_get("network.lan.device")? != "br-lan"
        || uci_live_get("firewall.@zone[1].name")? != "wan"
        || uci_live_get("firewall.@zone[1].input")? != "DROP"
    {
        return Ok(false);
    }
    match code {
        96 if redirects()? == BEFORE => {
            let delta = work.join("uci-delta");
            root_owned_dir(&delta)?;
            if delta.join("port_forward").try_exists()? {
                return Ok(false);
            }
            let mut cmd = Command::new("/sbin/uci");
            cmd.args(["-q", "-t"]).arg(delta).arg("batch");
            let mut batch = String::new();
            for line in DMZ.lines() {
                batch.push_str(&format!("set {line}\n"))
            }
            batch.push_str("commit port_forward\n");
            if !send(cmd, &batch)? {
                return Ok(false);
            }
        }
        97 if uci_live_get("wan-access.@main[0].whitelist")? == "0"
            && uci_live_get("firewall.@zone[1].network")? == "wan wan6 wwan" =>
        {
            let mut cmd = Command::new("/rom/usr/sbin/nft");
            cmd.args(["-f", "-"]);
            if !send(cmd, PLAN)? {
                return Ok(false);
            }
        }
        98 if fs::read_to_string(VERSION)?.trim() == "0"
            && fs::read_to_string(SNOOP)?.trim() == "0"
            && fs::read_to_string("/sys/class/net/br-lan/bridge/multicast_igmp_version")?
                .trim()
                == "2" =>
        {
            fs::OpenOptions::new()
                .write(true)
                .open(VERSION)?
                .write_all(b"2\n")?;
            fs::OpenOptions::new()
                .write(true)
                .open(SNOOP)?
                .write_all(b"1\n")?;
        }
        99 if fs::read_to_string(BLOCK)? == EMPTY
            && uci_live_get("gl-black_white_list.global.mode")? == "black"
            && flag("gl-black_white_list.global.enable")?
            && !fs::read_to_string("/tmp/dhcp.leases")?.contains("02:11:22:33:44:56") =>
        {
            fs::OpenOptions::new()
                .write(true)
                .open("/proc/gl-black_white_list/control")?
                .write_all(b"add 02:11:22:33:44:56\n")?;
        }
        _ => return Ok(false),
    }
    read(code + 4)?;
    Ok(true)
}

#[test]
fn no_opening() {
    assert_eq!(PLAN.matches(" drop").count(), 6);
    assert!(!PLAN.contains("accept") && !PLAN.contains("delete"));
    assert!(DMZ.contains(".enabled='0'") && !DMZ.contains(".enabled='1'"));
    assert!(!blocked(EMPTY));
    assert!(blocked(&format!("{EMPTY}0\t02:11:22:33:44:56\n")));
    assert!(!blocked(&format!("{EMPTY}0\t02:11:22:33:44:55\n")));
    assert!(!blocked(&format!("{EMPTY}0\t02:11:22:33:44:56\nextra")));
}
