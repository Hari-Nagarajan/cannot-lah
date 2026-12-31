//! Fixed service preferences, operator-selected malware filtering and NAT observations.
//! Already-matching requests never report that a configuration changed.
use super::*;

const DETECT: &str = "/proc/gl-kmwan/debug";
const HIGH: &[u8] =
    b"{\"op\":0,\"data\":{\"sensitivity\":1000,\"mode\":\"failover\",\"rtmode\":0}}\n";

fn seconds(body: &str) -> Option<u8> {
    let mut values = body
        .lines()
        .filter_map(|s| s.split_once(':'))
        .filter(|(k, _)| k.trim() == "g_if_detect_time");
    let (_, v) = values.next()?;
    if values.next().is_some() {
        return None;
    }
    match v.trim() {
        "1000000000 ns" => Some(1),
        "3000000000 ns" => Some(3),
        _ => None,
    }
}

fn interval() -> io::Result<u8> {
    if uci_live_get("kmwan.global.mode")? != "failover"
        || uci_live_get("glconfig.general.mode")? != "router"
        || uci_live_get("kmwan.global.sensitivity")? != "3000"
        || uci_live_get("kmwan.global.level")? != "medium"
    {
        return Err(invalid_data("unexpected failover configuration"));
    }
    seconds(&fs::read_to_string(DETECT)?).ok_or_else(|| invalid_data("unknown probe interval"))
}

pub(super) fn stock(path: &str) -> io::Result<bool> {
    let m = fs::symlink_metadata(path)?;
    Ok(m.is_file()
        && m.uid() == 0
        && m.gid() == 0
        && m.nlink() == 1
        && m.mode() & 2 == 0
        && m.len() <= 4096
        && fs::read(path)? == fs::read(format!("/rom{path}"))?)
}

fn clean(package: &str) -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "changes", package])
        .output()?;
    Ok(out.status.success() && out.stdout.is_empty())
}

fn v6_disabled() -> io::Result<bool> {
    for name in ["all", "default", "br-lan"] {
        if fs::read_to_string(format!("/proc/sys/net/ipv6/conf/{name}/disable_ipv6"))?.trim() != "1"
        {
            return Ok(false);
        }
    }
    Ok(!flag("glipv6.globals.enabled")?
        && uci_live_get("glipv6.lan.mode")? == "nat6"
        && uci_live_get("glipv6.lan.dnsmode")? == "auto")
}

fn empty_custom_feeds() -> io::Result<bool> {
    let path = "/etc/opkg/customfeeds.conf";
    if !stock(path)?
        || !fs::read_to_string(path)?
            .lines()
            .all(|line| line.trim().is_empty() || line.trim_start().starts_with('#'))
    {
        return Ok(false);
    }
    for line in fs::read_to_string("/etc/opkg/distfeeds.conf")?.lines() {
        if line.split_whitespace().nth(1) == Some("lab") {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn read(code: u8) -> io::Result<Value> {
    match code {
        110 => {
            let val = interval()?;
            Ok(json!({"sensitivity":{"level":if val==1{"high"}else{"medium"},"val":val}}))
        }
        111 if v6_disabled()? => Ok(json!({"enable":false,"lan_mode":"nat6","lan_dns_mode":true})),
        112 if clean("fullconenat")?
            && !flag("fullconenat.global.enable")?
            && !flag("sip_alg.global.enable")?
            && !flag("sip_alg.global.helper")? =>
        {
            Ok(json!({"nat_enable":0,"sip_enable":0}))
        }
        113 if malware_selected()
            && flag("gl_dpi_content_protection.content_protection.enabled")?
            && protection_active()? =>
        {
            Ok(json!({"enable":true,"app_list":[],"category_list":["malware"]}))
        }
        113 if !flag("gl_dpi_content_protection.content_protection.enabled")?
            && uci_live_get("gl_dpi_content_protection.content_protection.category")?
                == "gambling adult malware"
            && stock("/etc/config/gl_dpi_content_protection")?
            && fs::symlink_metadata("/etc/netifyd/nfa-block.d/10-app-content-protection.conf")?
                .len()
                == 0 =>
        {
            Ok(json!({"enable":false,"app_list":[],"category_list":["gambling","adult","malware"]}))
        }
        114 if stock("/etc/config/gl_ddns")?
            && !flag("gl_ddns.ddns.enabled_ssh")?
            && inactive("gl_ddns", "dynamic_dns_updater.sh")?
            && !Path::new("/var/run/ddns").try_exists()? =>
        {
            Ok(json!({"enable_ddns":false,"provider_contacted":false}))
        }
        115 if empty_custom_feeds()? => Ok(json!({"custom_count":0})),
        _ => Err(invalid_data("outside safe trial profile")),
    }
}

pub(super) fn edit(work: &Path, code: u8) -> io::Result<bool> {
    match code {
        104 if interval()? == 3 => {
            fs::OpenOptions::new()
                .write(true)
                .open("/proc/gl-kmwan/config")?
                .write_all(HIGH)?;
            return Ok(interval()? == 1);
        }
        105 if v6_disabled()? => {
            // Reapply only the default for new interfaces. Never change the loopback interface.
            fs::OpenOptions::new()
                .write(true)
                .open("/proc/sys/net/ipv6/conf/default/disable_ipv6")?
                .write_all(b"1\n")?;
        }
        106 => {
            read(112)?;
            if !stock("/etc/config/sip_alg")? || !stock("/etc/config/fullconenat")? {
                return Ok(false);
            }
            let delta = work.join("uci-delta");
            root_owned_dir(&delta)?;
            if delta.join("sip_alg").try_exists()? || delta.join("fullconenat").try_exists()? {
                return Ok(false);
            }
            change(work, "sip_alg", &["sip_alg.global.enable=0"])?;
            change(work, "fullconenat", &["fullconenat.global.enable=0"])?;
        }
        // Do not invoke a DDNS provider, modify package trust or weaken existing filters.
        107 if flag("gl_dpi_content_protection.content_protection.enabled")? => return Ok(false),
        107..=109 => return read(code + 6).map(|_| true),
        _ => return Ok(false),
    }
    read(code + 6)?;
    Ok(true)
}

#[test]
fn fixed_detection_profile() {
    assert_eq!(seconds("g_if_detect_time  : 3000000000 ns\n"), Some(3));
    assert_eq!(seconds("g_if_detect_time: 1000000000 ns"), Some(1));
    assert_eq!(seconds("g_if_detect_time: 1"), None);
    assert_eq!(
        seconds("g_if_detect_time: 1000000000 ns\ng_if_detect_time: 3000000000 ns"),
        None
    );
    assert_eq!(
        serde_json::from_slice::<Value>(HIGH).unwrap(),
        json!({"op":0,"data":{"sensitivity":1000,"mode":"failover","rtmode":0}})
    );
}

// These factory methods report persistent configuration, not the temporary
// kernel values exposed by the separate trial operations.
const DEFAULT_HOSTS: &str = "127.0.0.1 localhost\n\n::1     localhost ip6-localhost ip6-loopback\nff02::1 ip6-allnodes\nff02::2 ip6-allrouters\n";

fn default_hosts(body: &[u8]) -> Option<Value> {
    (body == DEFAULT_HOSTS.as_bytes()).then(|| json!({"content":DEFAULT_HOSTS}))
}

pub(super) fn saved(code: u8) -> io::Result<Option<Value>> {
    match code {
        116 if uci_live_get("kmwan.global.mode")? == "failover"
            && uci_live_get("kmwan.global.sensitivity")? == "3000"
            && uci_live_get("kmwan.global.level")? == "medium" =>
        {
            Ok(Some(json!({"sensitivity":{"level":"medium","val":3}})))
        }
        117 if uci_live_get("network.lan.device")? == "br-lan"
            && absent_option("network.lan", "igmp_snooping")?
            && !Path::new("/etc/config/mcsd").try_exists()? =>
        {
            let m = fs::symlink_metadata("/etc/sysctl.conf")?;
            if !m.is_file()
                || m.uid() != 0
                || m.len() > 4096
                || fs::read_to_string("/etc/sysctl.conf")?.contains("force_igmp_version")
            {
                return Ok(None);
            }
            Ok(Some(json!({"enable":false,"version":3})))
        }
        118 if stock("/etc/hosts")? => Ok(default_hosts(&fs::read("/rom/etc/hosts")?)),
        _ => Ok(None),
    }
}

#[test]
fn only_literal_hosts_can_leave_broker() {
    assert!(default_hosts(DEFAULT_HOSTS.as_bytes()).is_some());
    assert!(default_hosts(b"").is_none());
    assert!(default_hosts(format!("{DEFAULT_HOSTS}192.0.2.1 lab.invalid\n").as_bytes()).is_none());
    assert!(default_hosts(DEFAULT_HOSTS.replace("localhost", "private").as_bytes()).is_none());
}

// Only the privileged operations mediator can use this request. Neither the
// factory object nor any part of its argument tree comes from the worker.
const MALWARE_CALL:&[u8]=br#"{"object":"gl-session","method":"call","params":{"module":"dpi","func":"set_content_protection","params":{"enable":true,"app_list":[],"category_list":["malware"]}}}"#;
const FILTER: &str = "/etc/netifyd/nfa-block.d/10-app-content-protection.conf";
const CUSTOM: &str = "/etc/netifyd/categories.d/10-gl_content_protection.conf";
const DNS_FILTER: &str = "/var/run/dnsmasq/gl_dpi.conf";
const CHAIN_START: &str = "table inet filter {\n\tchain parental_control {\n\t\ttype filter hook forward priority mangle - 10; policy accept;\n";
const CHAIN_END: &str = "\t}\n}\n";

pub(super) fn malware_selected() -> bool {
    env::var("CANNOTLAH_MALWARE").as_deref() == Ok("1")
        && env::var("CANNOTLAH_CATEGORY").as_deref() == Ok("0")
        && env::var("CANNOTLAH_INACTIVE_VPN").as_deref() == Ok("none")
}

fn trusted_content(path: &str, max: u64) -> io::Result<Vec<u8>> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file()
        || m.uid() != 0
        || m.gid() != 0
        || m.nlink() != 1
        || m.mode() & 0o022 != 0
        || m.len() > max
    {
        return Err(invalid_data("unexpected filter file"));
    }
    fs::read(path)
}
fn daemon_live() -> io::Result<bool> {
    let out = Command::new("/rom/bin/ubus")
        .env_clear()
        .args(["-S", "call", "service", "list", r#"{"name":"netifyd"}"#])
        .output()?;
    if !out.status.success() || out.stdout.len() > 16384 {
        return Ok(false);
    }
    let data: Value = serde_json::from_slice(&out.stdout)?;
    let Some(instances) = data["netifyd"]["instances"].as_object() else {
        return Ok(false);
    };
    Ok(instances.len() == 1
        && instances
            .values()
            .all(|s| s["running"] == true && s["command"][0] == "/usr/sbin/netifyd"))
}

fn chain() -> io::Result<String> {
    let out = Command::new("/rom/usr/sbin/nft")
        .env_clear()
        .args(["list", "chain", "inet", "filter", "parental_control"])
        .output()?;
    if !out.status.success() || out.stdout.len() > 4096 {
        return Err(invalid_data("filter chain unavailable"));
    }
    String::from_utf8(out.stdout).map_err(invalid_data)
}
fn filter_chain(text: &str) -> bool {
    let Some(body) = text
        .strip_prefix(CHAIN_START)
        .and_then(|s| s.strip_suffix(CHAIN_END))
    else {
        return false;
    };
    // nft renders counters with the current packet and byte totals.
    let mut lines = body.lines().map(str::trim);
    if lines.next() != Some(r#"ip daddr @GL_DPI_BLOCK counter name "block" drop"#) {
        return false;
    }
    let Some(allow) = lines
        .next()
        .and_then(|line| line.strip_prefix(r#"ct label "netify-allow" counter packets "#))
    else {
        return false;
    };
    let fields: Vec<_> = allow.split_whitespace().collect();
    fields.len() == 4
        && fields[0].parse::<u64>().is_ok()
        && fields[1] == "bytes"
        && fields[2].parse::<u64>().is_ok()
        && fields[3] == "accept"
        && lines.next() == Some(r#"ct label "netify-block" counter name "block" drop"#)
        && lines.next().is_none()
}
// On this image procd starts the ROM dnsmasq and assigns its run directory
// to UID/GID 453. Never accept worker-owned or group-writable directories.
fn dns_owner(uid: u32, gid: u32, mode: u32) -> bool {
    (uid, gid, mode & 0o7777) == (453, 453, 0o755)
}

fn factory_dns() -> io::Result<bool> {
    if fs::read_link("/var")? != Path::new("tmp") {
        return Ok(false);
    }
    let dir = fs::symlink_metadata("/tmp/run/dnsmasq")?;
    if !dir.is_dir() || !dns_owner(dir.uid(), dir.gid(), dir.mode()) {
        return Ok(false);
    }
    let pid = super::local::service_pid()?;
    let exe = format!("/proc/{pid}/exe");
    Ok(fs::read_link(&exe)? == Path::new("/usr/sbin/dnsmasq")
        && fs::read(exe)? == fs::read("/rom/usr/sbin/dnsmasq")?)
}

fn protection_active() -> io::Result<bool> {
    let section = "gl_dpi_content_protection.content_protection";
    if !clean("gl_dpi_content_protection")?
        || !flag("gl_dpi_content_protection.content_protection.enabled")?
        || uci_live_get("gl_dpi_content_protection.content_protection.category")? != "malware"
        || !absent_option(section, "app")?
        || !absent_option(section, "domain")?
        || !daemon_live()?
        || !filter_chain(&chain()?)
    {
        return Ok(false);
    }
    let body = String::from_utf8(trusted_content(FILTER, 256)?).map_err(invalid_data)?;
    let normalized = body.trim();
    Ok(matches!(
        normalized,
        "category=='malware';" | "category=='gl_content_protection';category=='malware';"
    ) && trusted_content(CUSTOM, 1)?.is_empty())
}

fn fixed_filter_reply(reply: &[u8]) -> bool {
    let Ok(v) = serde_json::from_slice::<Value>(reply) else {
        return false;
    };
    v == json!({"res":{"result":[]}}) || v == json!({"res":{"result":{}}})
}
fn reserve_filter(work: &Path) -> io::Result<()> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(work.join("malware.used"))?;
    Ok(())
}

pub(super) fn activate_malware(work: &Path, sid: &str) -> io::Result<bool> {
    if !malware_selected() || !super::writes_enabled(136) || !require_root_session(sid)? {
        return Ok(false);
    }
    for dir in [
        "/etc/netifyd",
        "/etc/netifyd/nfa-block.d",
        "/etc/netifyd/categories.d",
        "/tmp/run",
    ] {
        root_owned_dir(Path::new(dir))?;
    }
    for file in [
        "/usr/lib/oui-httpd/rpc/dpi",
        "/etc/netifyd/dpi_block.lua",
        "/etc/netifyd/netify-apps.conf",
        "/etc/netifyd/netify-categories.json",
        "/etc/config/gl_category",
        "/etc/monitor_dpi_stats.lua",
        "/etc/dnsmasq.conf",
        "/etc/init.d/dnsmasq",
    ] {
        let m = fs::symlink_metadata(file)?;
        if !m.is_file()
            || m.uid() != 0
            || m.gid() != 0
            || m.mode() & 2 != 0
            || m.len() > 4 * 1024 * 1024
            || fs::read(file)? != fs::read(format!("/rom{file}"))?
        {
            return Ok(false);
        }
    }
    // Hash pins are for the two files extracted from the factory image's
    // bundled netifyd IPK, which is installed into the overlay on first boot.
    for (path, digest) in [
        (
            "/usr/sbin/netifyd",
            "b4d79155fa2940ebc22cbcde84d68163922da57d99ec0bf5683fd9209c6d0aa9",
        ),
        (
            "/etc/init.d/netifyd",
            "191db87a6210eac237ab454054d248356e37b875cadb067fd5c130aca52b5030",
        ),
    ] {
        if format!("{:x}", Sha256::digest(trusted_content(path, 1024 * 1024)?)) != digest {
            return Ok(false);
        }
    }
    let tmp = fs::symlink_metadata("/tmp")?;
    if !tmp.is_dir() || tmp.uid() != 0 || tmp.mode() & 0o1000 == 0 {
        return Ok(false);
    }
    if !factory_dns()? {
        return Ok(false);
    }
    for path in [FILTER, CUSTOM, DNS_FILTER] {
        if !trusted_content(path, 1)?.is_empty() {
            return Ok(false);
        }
    }
    if read(113)?["enable"] != false
        || !daemon_live()?
        || chain()? != format!("{CHAIN_START}{CHAIN_END}")
        || flag("gl_dpi_qos.qos.prio_enable")?
        || flag("gl_dpi_flow_statistics.global.enable")?
        || !clean("gl_dpi_content_protection")?
    {
        return Ok(false);
    }
    // Fail closed on preexisting stats paths, including dangling symlinks.
    for path in [
        "/tmp/content_protection_stats",
        "/etc/netifyd/content_protection_stats",
    ] {
        if !matches!(fs::symlink_metadata(path),Err(e) if e.kind()==io::ErrorKind::NotFound) {
            return Ok(false);
        }
    }
    reserve_filter(work)?;
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .mode(0o600)
        .write(true)
        .create_new(true)
        .open("/tmp/content_protection_stats")?;
    if !require_root_session(sid)?
        || !fixed_filter_reply(&bus::proxy(bus::FACTORY, MALWARE_CALL, 1024)?)
    {
        return Ok(false);
    }
    for _ in 0..8 {
        if protection_active()? {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(100));
    }
    Ok(false)
}

#[test]
fn closed_malware_transaction() {
    assert!(dns_owner(453, 453, 0o755));
    assert!(!dns_owner(60001, 60001, 0o755));
    assert!(!dns_owner(453, 453, 0o775));
    assert!(!dns_owner(453, 60001, 0o755));
    let op: Value = serde_json::from_slice(MALWARE_CALL).unwrap();
    assert_eq!(
        op,
        json!({"object":"gl-session","method":"call","params":{"module":"dpi","func":"set_content_protection","params":{"app_list":[],"enable":true,"category_list":["malware"]}}})
    );
    assert!(fixed_filter_reply(br#"{"res":{"result":[]}}"#));
    for bad in [
        r#"{"res":{"result":[],"error":1}}"#,
        r#"{"res":{"result":{"err_code":0}}}"#,
        r#"{"err":0}"#,
    ] {
        assert!(!fixed_filter_reply(bad.as_bytes()))
    }
    let rules = format!(
        "{CHAIN_START}\tip daddr @GL_DPI_BLOCK counter name \"block\" drop\n\tct label \"netify-allow\" counter packets 0 bytes 0 accept\n\tct label \"netify-block\" counter name \"block\" drop\n{CHAIN_END}"
    );
    assert!(filter_chain(&rules));
    for bad in [
        rules.replace("drop", "accept"),
        rules.replace("0 bytes", "x bytes"),
        rules.replace("netify-block", "other"),
        format!("{rules}other"),
    ] {
        assert!(!filter_chain(&bad))
    }
    let dir = env::temp_dir().join(format!("malware-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    reserve_filter(&dir).unwrap();
    assert!(reserve_filter(&dir).is_err());
    fs::remove_file(dir.join("malware.used")).unwrap();
    fs::remove_dir(dir).unwrap();
}

// Optional local observation from the administrator's upstream NAT monitor.
// No hostname, URL or path is supplied by a panel request. The observation
// expires on every read, even during a long held session.
#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Observation {
    interface: String,
    wan: Ipv4Addr,
    gateway: Ipv4Addr,
    public: Ipv4Addr,
    observed_at: u64,
}

fn globally_routable(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !(a == 0
        || a >= 224
        || ip.is_private()
        || ip.is_loopback()
        || ip.is_link_local()
        || ip.is_documentation()
        || matches!(
            (a, b, c),
            (100, 64..=127, _) | (192, 0, 0) | (192, 88, 99) | (198, 18..=19, _)
        ))
}
fn match_observation(
    sample: &Observation,
    snapshot: &Value,
    network: &Value,
    now: u64,
) -> Option<Ipv4Addr> {
    let age = now.checked_sub(sample.observed_at)?;
    if age > 30
        || !sample.wan.is_private()
        || !globally_routable(sample.public)
        || !matches!(sample.interface.as_str(), "wan" | "wwan")
        || snapshot["wan_ip"] != json!([sample.wan])
        || (snapshot["pub_ip"] != json!([]) && snapshot["pub_ip"] != json!({}))
        || !sample.gateway.is_private()
        || sample.gateway == sample.wan
    {
        return None;
    }
    let mut found = false;
    for state in network["interface"].as_array()? {
        if !state["up"].as_bool()? {
            continue;
        }
        for route in state["route"].as_array()? {
            if route["target"] != "0.0.0.0" || route["mask"] != 0 || route.get("table").is_some() {
                continue;
            }
            if found
                || state["interface"] != sample.interface
                || route["nexthop"] != json!(sample.gateway)
                || state["uptime"].as_u64()? <= age
                || state["ipv4-address"].as_array()?.len() != 1
                || state["ipv4-address"][0]["address"] != json!(sample.wan)
            {
                return None;
            }
            found = true;
        }
    }
    found.then_some(sample.public)
}

fn sample_mode(mode: u32) -> bool {
    mode & 0o7777 == 0o600
}

pub(super) fn observed_address(snapshot: &Value) -> Option<Ipv4Addr> {
    const PATH: &str = "/tmp/run/cannotlah-nat.json";
    root_owned_dir(Path::new("/tmp/run")).ok()?;
    let meta = fs::symlink_metadata(PATH).ok()?;
    if !sample_mode(meta.mode()) {
        return None;
    }
    let sample: Observation = serde_json::from_slice(&trusted_content(PATH, 512).ok()?).ok()?;
    let out = Command::new("/rom/bin/ubus")
        .env_clear()
        .args(["-S", "-t", "1", "call", "network.interface", "dump"])
        .output()
        .ok()?;
    if !out.status.success() || out.stdout.len() > 65536 {
        return None;
    }
    let state = serde_json::from_slice(&out.stdout).ok()?;
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .ok()?
        .as_secs();
    match_observation(&sample, snapshot, &state, now)
}

#[test]
fn nat_observation_is_fresh_and_route_bound() {
    assert!(sample_mode(0o100600));
    for mode in [0o400, 0o640, 0o666, 0o700, 0o4600] {
        assert!(!sample_mode(mode))
    }

    let row = json!({"wan_ip":["10.0.0.9"],"pub_ip":[]});
    let mut sample:Observation=serde_json::from_value(json!({"wan":"10.0.0.9","gateway":"10.0.0.1","interface":"wwan","observed_at":100,"public":"1.2.3.4"})).unwrap();
    let live = json!({"up":true,"uptime":80,"interface":"wwan","ipv4-address":[{"address":"10.0.0.9"}],"route":[{"target":"0.0.0.0","mask":0,"nexthop":"10.0.0.1"}]});
    let state = json!({"interface":[live]});
    assert_eq!(
        match_observation(&sample, &row, &state, 130),
        Some(sample.public)
    );
    for when in [99, 131] {
        assert!(match_observation(&sample, &row, &state, when).is_none())
    }
    for bad in [json!({"interface":[live,live]}), json!({"interface":[]})] {
        assert!(match_observation(&sample, &row, &bad, 100).is_none())
    }
    for (ptr, bad) in [
        ("/interface/0/uptime", json!(1)),
        ("/interface/0/interface", json!("wan")),
        ("/interface/0/route/0/nexthop", json!("10.0.0.8")),
        ("/interface/0/ipv4-address/0/address", json!("10.0.0.8")),
    ] {
        let mut stale = state.clone();
        *stale.pointer_mut(ptr).unwrap() = bad;
        assert!(match_observation(&sample, &row, &stale, 110).is_none())
    }
    for bad in [
        "0.0.0.0",
        "127.0.0.1",
        "100.64.0.1",
        "192.0.2.3",
        "203.0.113.1",
        "10.0.0.1",
        "239.0.0.1",
        "169.254.2.1",
        "198.18.2.1",
        "192.88.99.1",
    ] {
        sample.public = bad.parse().unwrap();
        assert!(match_observation(&sample, &row, &state, 100).is_none());
    }
}
