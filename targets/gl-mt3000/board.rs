//! Closed operations for the opt-in, loopback-only board trial.
use super::*;
#[path = "board_edge.rs"]
mod edge;
#[path = "board_firewall.rs"]
mod firewall;
#[path = "board_groups.rs"]
mod groups;
#[path = "board_local.rs"]
mod local;
#[path = "board_parent.rs"]
mod parent;
#[path = "board_preferences.rs"]
mod preferences;

const READS: [&str; 17] = [
    "ovpn-client.get_config_list",
    "wg-client.get_config_list",
    "ovpn-client.get_group_list",
    "wg-client.get_group_list",
    "ovpn-server.get_config",
    "wg-server.get_config",
    "ovpn-server.get_setting",
    "wg-server.get_setting",
    "ovpn-server.get_user_list",
    "wg-server.get_peer_list",
    "plugins.get_config",
    "plugins.get_list",
    "plugins.get_package_info",
    "plugins.get_repository_status",
    "ddns.get_status",
    "zerotier.get_status",
    "network.get_available_address_list",
];

pub(super) fn valid(code: u8, group: u32) -> bool {
    match code {
        0 | 1 => (1..=i32::MAX as u32).contains(&group),
        2..=39 | 41..=136 => group == 0,
        40 => (1..=128).contains(&group),
        _ => false,
    }
}

pub(super) fn request(data: &[u8]) -> Option<(String, u8, u32)> {
    let value: Value = serde_json::from_slice(data).ok()?;
    let params = value.get("params")?.as_object()?;
    let sid = params.get("sid")?.as_str()?;
    let code = u8::try_from(params.get("code")?.as_u64()?).ok()?;
    let group = u32::try_from(params.get("group")?.as_u64()?).ok()?;
    (params.len() == 3 && valid_sid(sid) && valid(code, group)).then(|| (sid.into(), code, group))
}

fn project(snapshot: &Value, code: u8, group: u32) -> Option<Value> {
    let row = snapshot.get(*READS.get(code as usize)?)?;
    if code < 2 {
        let list = row
            .get(group.to_string())
            .cloned()
            .unwrap_or_else(|| json!([]));
        return Some(if code == 0 {
            json!({"clients":list})
        } else {
            json!({"peers":list,"auth_type":0})
        });
    }
    Some(row.clone())
}

fn switch_function() -> io::Result<String> {
    let existing = uci_live_get("switch-button.@main[0]")?;
    if existing != "main" {
        return Err(invalid_data("unexpected hardware switch section"));
    }
    let value = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "get", "switch-button.@main[0].func"])
        .output()?;
    if !value.status.success() {
        let config = fs::read_to_string("/etc/config/switch-button")?;
        if config.trim() == "config main" {
            return Ok("none".into());
        }
        return Err(invalid_data("unrecognized switch configuration"));
    }
    let name = String::from_utf8(value.stdout).map_err(invalid_data)?;
    match name.trim() {
        "none" | "led" | "repeater" | "tor" | "adguardhome" | "wifi" => Ok(name.trim().into()),
        _ => Err(invalid_data("unsupported switch assignment")),
    }
}

fn set_switch(work: &Path, led: bool) -> io::Result<Value> {
    let file = Path::new("/etc/config/switch-button");
    let meta = fs::symlink_metadata(file)?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.mode() & 0o022 != 0
        || meta.len() > 1024
        || !matches!(switch_function()?.as_str(), "led" | "none")
    {
        return Err(invalid_input("unsafe switch configuration"));
    }
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    let pending = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "changes", "switch-button"])
        .output()?;
    if !pending.status.success() || !pending.stdout.is_empty() {
        return Err(invalid_input("pending switch changes"));
    }
    let setting = if led {
        "switch-button.@main[0].func=led"
    } else {
        "switch-button.@main[0].func=none"
    };
    for args in [&["set", setting], &["commit", "switch-button"]] {
        let ok = Command::new("/sbin/uci")
            .env_clear()
            .args(["-q", "-t"])
            .arg(&delta)
            .args(args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !ok.success() {
            return Err(io::Error::other("switch write failed"));
        }
    }
    switch_reply(led, &switch_function()?)
}

fn switch_reply(led: bool, actual: &str) -> io::Result<Value> {
    if actual != if led { "led" } else { "none" } {
        return Err(invalid_data("switch readback mismatch"));
    }
    Ok(json!({"func":actual}))
}

fn timer() -> io::Result<Value> {
    let week = uci_live_get("gl_timer.led.week")?
        .split_whitespace()
        .map(|d| d.parse::<u8>().map_err(invalid_data))
        .collect::<io::Result<Vec<_>>>()?;
    if week.len() > 7 || week.iter().any(|d| *d > 6) {
        return Err(invalid_data("invalid LED days"));
    }
    Ok(json!({
        "enable":uci_live_get("gl_timer.led.enable")?=="1",
        "turnon_hour":uci_live_get("gl_timer.led.turnon_hour")?,
        "turnon_min":uci_live_get("gl_timer.led.turnon_min")?,
        "turnoff_hour":uci_live_get("gl_timer.led.turnoff_hour")?,
        "turnoff_min":uci_live_get("gl_timer.led.turnoff_min")?,
        "week":week
    }))
}

const SENSOR: &str = "/sys/devices/virtual/thermal/thermal_zone0/temp";

fn fan_config() -> io::Result<Value> {
    let temperature = uci_live_get("glfan.globals.temperature")?
        .parse::<u8>()
        .map_err(invalid_data)?;
    let warn = uci_live_get("glfan.globals.warn_temperature")?
        .parse::<u8>()
        .map_err(invalid_data)?;
    Ok(json!({"temperature":temperature,"warn_temperature":warn}))
}

fn fan_matches(service: &Value, temp: &str) -> bool {
    let instance = &service["gl_fan"]["instances"]["instance1"];
    instance["running"] == true
        && instance["command"] == json!(["/usr/bin/gl_fan", "-T", SENSOR, "-D", "1000", "-t", temp])
}

fn fan_running(temp: &str) -> io::Result<bool> {
    let out = Command::new("/bin/ubus")
        .env_clear()
        .args(["-S", "call", "service", "list", r#"{"name":"gl_fan"}"#])
        .output()?;
    if !out.status.success() || out.stdout.len() > 16384 {
        return Ok(false);
    }
    Ok(fan_matches(&serde_json::from_slice(&out.stdout)?, temp))
}

fn switch_sync() -> io::Result<Value> {
    let gpio = fs::read_to_string("/sys/kernel/debug/gpio")?;
    let state = gpio
        .lines()
        .find(|s| s.trim_start().starts_with("gpio-512 ") && s.contains("|switch "))
        .ok_or_else(|| invalid_data("missing switch"))?;
    let on = match state.split_whitespace().rev().nth(1) {
        Some("lo") => false,
        Some("hi") => true,
        _ => return Err(invalid_data("invalid switch")),
    };
    let led = match uci_live_get("gl_led.global.led_enable")?.as_str() {
        "1" => true,
        "0" => false,
        _ => return Err(invalid_data("invalid LED state")),
    };
    Ok(json!({"sync_status":u8::from(on==led)}))
}

fn usb2() -> io::Result<bool> {
    if fs::read_to_string("/proc/gl-hw-info/usb3-bus-dev")?.trim() != "2-1" {
        return Err(invalid_data("unexpected USB bus"));
    }
    let value = fs::read_to_string("/sys/bus/usb/devices/usb2/2-0:1.0/usb2-port1/disable")?;
    match value.trim() {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(invalid_data("unexpected port mode")),
    }
}

// Invoked by the operations mediator only. The script and argument come
// exclusively from this table. Never dispatch panel strings to an interpreter.
fn factory_action(code: u8) -> io::Result<()> {
    let (script, action) = match code {
        91 => ("/rom/etc/init.d/parental_control", "start"),
        92 | 94 => ("/rom/etc/init.d/parental_control", "restart"),
        22 => ("/rom/etc/init.d/gl_led", "turnoff"),
        24 => ("/rom/etc/init.d/usb3_disable", "start"),
        36 | 37 => ("/rom/etc/init.d/gl_fan", "reload"),
        26 | 27 | 79 | 124 => ("/rom/etc/init.d/gl_timer", "restart"),
        _ => return Err(invalid_input("unknown board action")),
    };
    let status = Command::new("/usr/bin/timeout")
        .args(["5", "/bin/sh", "/rom/etc/rc.common", script, action])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(io::Error::other("board service apply failed"));
    }
    Ok(())
}

fn change(work: &Path, package: &str, settings: &[&str]) -> io::Result<()> {
    if !matches!(
        package,
        "sip_alg"
            | "fullconenat"
            | "ovpnserver"
            | "wireguard_server"
            | "tor"
            | "tailscale"
            | "repeater"
            | "adguardhome"
            | "gl_timer"
            | "glconfig"
            | "glfan"
            | "gl_dpi_flow_statistics"
            | "sqm"
            | "gl_dpi_qos"
    ) {
        return Err(invalid_input("invalid board package"));
    }
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    for value in settings {
        let ok = Command::new("/sbin/uci")
            .env_clear()
            .args(["-q", "-t"])
            .arg(&delta)
            .args(["set", value])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !ok.success() {
            return Err(io::Error::other("board edit failed"));
        }
    }
    let ok = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "-t"])
        .arg(&delta)
        .args(["commit", package])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !ok.success() {
        return Err(io::Error::other("board commit failed"));
    }
    Ok(())
}

const TIPS: [&str; 2] = ["/tmp/chan_prompt_flag", "/tmp/popup_prompt_flag"];

fn marker_ok(file: bool, uid: u32, nlink: u64, len: u64, mode: u32) -> bool {
    file && uid == 0 && nlink == 1 && len == 0 && mode & 0o7133 == 0
}

fn prompt_state() -> io::Result<[bool; 2]> {
    let root = fs::symlink_metadata("/tmp")?;
    if !root.is_dir() || root.uid() != 0 || root.mode() & 0o1000 == 0 {
        return Err(invalid_input("unsafe temporary directory"));
    }
    let mut enabled = [true; 2];
    for (i, path) in TIPS.iter().enumerate() {
        match fs::symlink_metadata(path) {
            Ok(m) if marker_ok(m.is_file(), m.uid(), m.nlink(), m.len(), m.mode()) => {
                enabled[i] = false
            }
            Err(e) if e.kind() == io::ErrorKind::NotFound => (),
            _ => return Err(invalid_input("unsafe prompt marker")),
        }
    }
    Ok(enabled)
}

fn dismiss(code: u8) -> io::Result<bool> {
    use std::os::unix::fs::OpenOptionsExt;
    let selected = match code {
        43 => [true, false],
        44 => [false, true],
        45 => [true, true],
        _ => return Ok(false),
    };
    let mut expected = prompt_state()?;
    for (i, path) in TIPS.iter().enumerate() {
        if selected[i] && expected[i] {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            expected[i] = false;
        }
    }
    Ok(prompt_state()? == expected)
}

// A queue on br-lan faces the clients. Its egress is their download.
fn rates(queue_up: &str, queue_down: &str) -> io::Result<(u8, u8)> {
    match (queue_up, queue_down) {
        ("0", "0") => Ok((0, 0)),
        ("42000", "55000") => Ok((55, 42)), // earlier trial
        ("55000", "42000") => Ok((42, 55)),
        _ => Err(invalid_input("unexpected queue rates")),
    }
}

fn sqm() -> io::Result<(u8, u8)> {
    if uci_live_get("sqm.eth1")? != "queue"
        || uci_live_get("sqm.eth1.enabled")? != "0"
        || uci_live_get("sqm.eth1.interface")? != "br-lan"
        || uci_live_get("sqm.eth1.qdisc")? != "cake"
    {
        return Err(invalid_input("unexpected SQM profile"));
    }
    rates(
        &uci_live_get("sqm.eth1.upload")?,
        &uci_live_get("sqm.eth1.download")?,
    )
}

const CATEGORIES: [&str; 8] = [
    "meeting",
    "education",
    "work",
    "webpage",
    "game",
    "social_entertainment",
    "shopping",
    "other",
];

fn qos_profile(config: &str) -> io::Result<(&'static str, &'static str)> {
    // Disabled factory QoS keeps all categories in the middle class.

    let mut fixed = vec![
        "gl_dpi_qos.qos=dpi",
        "gl_dpi_qos.qos.prio_enable='0'",
        "gl_dpi_qos.qos.prio_mode='1'",
        "gl_dpi_qos.priority_high=dpi",
        "gl_dpi_qos.priority_middle=dpi",
        "gl_dpi_qos.priority_low=dpi",
    ];
    let category = format!(
        "gl_dpi_qos.priority_middle.category='{}'",
        CATEGORIES.join("' '")
    );
    fixed.push(&category);
    let mut fields = config.lines().collect::<Vec<_>>();
    for field in fixed {
        let Some(index) = fields.iter().position(|v| *v == field) else {
            return Err(invalid_input("unexpected QoS profile"));
        };
        fields.swap_remove(index);
    }
    fields.sort_unstable();
    match fields.as_slice() {
        ["gl_dpi_qos.qos.download='0'", "gl_dpi_qos.qos.upload='0'"] => Ok(("", "")),
        ["gl_dpi_qos.qos.download='42'", "gl_dpi_qos.qos.upload='23'"] => Ok(("23", "42")),
        _ => Err(invalid_input("unexpected QoS rates")),
    }
}

fn qos() -> io::Result<(&'static str, &'static str)> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", "gl_dpi_qos"])
        .output()?;
    if !out.status.success() || out.stdout.len() > 1024 {
        return Err(invalid_input("unexpected QoS settings"));
    }
    qos_profile(std::str::from_utf8(&out.stdout).map_err(invalid_data)?)
}

fn statistics() -> io::Result<String> {
    if uci_live_get("gl_dpi_flow_statistics.global.enable")? != "0"
        || uci_live_get("gl_dpi_flow_statistics.global.type")? != "app"
    {
        return Err(invalid_input("statistics collection must be disabled"));
    }
    let time = uci_live_get("gl_dpi_flow_statistics.global.time")?;
    if !matches!(time.as_str(), "day" | "week") {
        return Err(invalid_input("unsupported statistics interval"));
    }
    Ok(time)
}

fn inactive(name: &str, process: &str) -> io::Result<bool> {
    let output = Command::new("/rom/bin/ubus")
        .env_clear()
        .args([
            "-S",
            "call",
            "service",
            "list",
            &json!({"name":name}).to_string(),
        ])
        .output()?;
    Ok(output.status.success()
        && output.stdout.len() < 16
        && serde_json::from_slice::<Value>(&output.stdout)? == json!({})
        && Command::new("/rom/bin/pidof")
            .env_clear()
            .arg(process)
            .stdout(Stdio::null())
            .status()?
            .code()
            == Some(1))
}

fn flag(field: &str) -> io::Result<bool> {
    match uci_live_get(field)?.as_str() {
        "1" => Ok(true),
        "0" => Ok(false),
        _ => Err(invalid_data("unexpected preference flag")),
    }
}

fn preference(code: u8) -> io::Result<Value> {
    let week = "0 1 2 3 4 5 6";
    match code {
        80 if !flag("tor.global.enable")?
            && inactive("tor", "tor")?
            && uci_live_get("tor.global.countries")? == "all" =>
        {
            Ok(json!({"enable":false,"manual":flag("tor.global.manual")?,"countries":[]}))
        }
        81 if !flag("adguardhome.config.enabled")? && inactive("adguardhome", "AdGuardHome")? => {
            Ok(json!({"enabled":false,"dns_enabled":flag("adguardhome.config.dns_enabled")?}))
        }
        82 if !flag("tailscale.settings.enabled")?
            && inactive("tailscale", "tailscaled")?
            && absent_option("tailscale.settings", "run_exit_node")?
            && uci_live_get("network.lan.ipaddr")? == "192.168.8.1"
            && uci_live_get("network.lan.netmask")? == "255.255.255.0" =>
        {
            Ok(
                json!({"enabled":false,"lan_enabled":flag("tailscale.settings.lan_enabled")?,"wan_enabled":flag("tailscale.settings.wan_enabled")?,"run_exit_node":false,"lan_ip":"192.168.8.0/24","masq":flag("tailscale.settings.masq")?}),
            )
        }
        83 if uci_live_get("repeater.@main[0]")? == "main" => Ok(
            json!({"auto":flag("repeater.@main[0].auto")?,"smart_reconnect":flag("repeater.@main[0].smart_reconnect")?}),
        ),
        29 if uci_live_get("gl_timer.reboot.hour")? == "03"
            && uci_live_get("gl_timer.reboot.week")? == week =>
        {
            let minute = uci_live_get("gl_timer.reboot.min")?;
            let enabled = flag("gl_timer.reboot.enable")?;
            if minute == "15" || (!enabled && minute == "00") {
                return Ok(
                    json!({"enable":enabled,"hour":"03","min":minute,"week":[0,1,2,3,4,5,6]}),
                );
            }
            Err(invalid_data("unexpected reboot timer"))
        }
        30 if uci_live_get("gl_timer.screen.week")? == week
            && uci_live_get("gl_timer.screen.turnoff_hour")? == "22"
            && uci_live_get("gl_timer.screen.turnon_hour")? == "07"
            && uci_live_get("gl_timer.screen.turnon_min")? == "00" =>
        {
            let minute = uci_live_get("gl_timer.screen.turnoff_min")?;
            let enabled = flag("gl_timer.screen.enable")?;
            if matches!((enabled, minute.as_str()), (false, "00") | (true, "15")) {
                return Ok(
                    json!({"enable":enabled,"turnon_hour":"07","turnon_min":"00","turnoff_hour":"22","turnoff_min":minute,"week":[0,1,2,3,4,5,6]}),
                );
            }
            Err(invalid_data("unexpected screen timer"))
        }
        _ => Err(invalid_data("unsupported preference state")),
    }
}

fn absent_option(section: &str, field: &str) -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", section])
        .output()?;
    Ok(out.status.success()
        && out.stdout.len() < 1024
        && !std::str::from_utf8(&out.stdout)
            .map_err(invalid_data)?
            .lines()
            .any(|s| s.starts_with(&format!("{section}.{field}="))))
}

fn screen_jobs(body: &str) -> bool {
    body.lines().eq([
        "00 07 * * 0,1,2,3,4,5,6 gl_timer_control_screen turnon",
        "15 22 * * 0,1,2,3,4,5,6 gl_timer_control_screen turnoff",
    ])
}

#[test]
fn only_expected_screen_jobs() {
    let jobs = "00 07 * * 0,1,2,3,4,5,6 gl_timer_control_screen turnon\n15 22 * * 0,1,2,3,4,5,6 gl_timer_control_screen turnoff\n";
    assert!(screen_jobs(jobs));
    assert!(!screen_jobs(&jobs.replace("15 22", "00 22")));
    assert!(!screen_jobs(&format!("{jobs}extra\n")));
}

// Only recognize the two dormant overlay modem jobs with their commands absent.
// The other inputs must match the immutable image or the exact active timers.
const REBOOT_JOB: &str = "15 03 * * 0,1,2,3,4,5,6 reboot\n";

fn cron_input(name: &str, body: &str) -> bool {
    let periods = "* * * * *";
    match name {
        "modem_status_monitor" => body == "* * * * * /usr/bin/modem_network_recover_detection.sh\n",
        "modem_sim_status_monitor" => {
            let script = "/usr/bin/modem_sim_status_check.sh";
            let mut lines = body.lines();
            for delay in [0, 10, 20, 30, 40, 50] {
                let want = if delay == 0 {
                    format!("{periods} {script}")
                } else {
                    format!("{periods} sleep {delay}; {script}")
                };
                let Some(line) = lines.next() else {
                    return false;
                };
                if !line
                    .split_ascii_whitespace()
                    .eq(want.split_ascii_whitespace())
                {
                    return false;
                }
            }
            lines.next().is_none() && body.ends_with('\n')
        }
        "led" => {
            body == "00 07 * * 0,1,2,3,4,5,6 /etc/init.d/gl_led turnon\n15 22 * * 0,1,2,3,4,5,6 /etc/init.d/gl_led turnoff\n"
        }
        "screen" => screen_jobs(body) && body.ends_with('\n'),
        "reboot" => body == REBOOT_JOB,
        _ => false,
    }
}

fn cron_file(path: &Path) -> io::Result<String> {
    let m = fs::symlink_metadata(path)?;
    if !m.is_file()
        || m.uid() != 0
        || m.gid() != 0
        || m.mode() & 2 != 0
        || m.nlink() != 1
        || m.len() > 4096
    {
        return Err(invalid_data("unexpected schedule file"));
    }
    fs::read_to_string(path)
}

fn scheduler(enabled: bool) -> io::Result<bool> {
    let base = Path::new("/etc/gl_crontabs/crontabs.d");
    let active = Path::new("/tmp/gl_crontabs/crontabs.d");
    for dir in [base, active] {
        root_owned_dir(dir.parent().unwrap())?;
        root_owned_dir(dir)?;
    }
    if fs::read_dir(base)?.count() != 4
        || fs::read_dir(active)?.count() != 6 + usize::from(enabled)
        || fs::read_dir(active.parent().unwrap())?.count() != 2
    {
        return Ok(false);
    }
    for path in [
        "/usr/bin/modem_sim_status_check.sh",
        "/usr/bin/modem_network_recover_detection.sh",
    ] {
        if !matches!(fs::symlink_metadata(path),Err(e) if e.kind()==io::ErrorKind::NotFound) {
            return Ok(false);
        }
    }
    let mut whole = String::new();
    for name in [
        "auto_timezone",
        "aw_arp_scan",
        "led",
        "modem_sim_status_monitor",
        "modem_status_monitor",
        "reboot",
        "screen",
    ] {
        if name == "reboot" && !enabled {
            continue;
        }
        let body = cron_file(&active.join(name))?;
        if !matches!(name, "led" | "screen" | "reboot") && cron_file(&base.join(name))? != body {
            return Ok(false);
        }
        if matches!(name, "auto_timezone" | "aw_arp_scan") {
            if cron_file(&Path::new("/rom/etc/gl_crontabs/crontabs.d").join(name))? != body {
                return Ok(false);
            }
        } else if !cron_input(name, &body) {
            return Ok(false);
        }
        whole.push_str(&body);
    }
    if cron_file(Path::new("/tmp/gl_crontabs/root"))? != whole {
        return Ok(false);
    }
    let out = Command::new("/rom/bin/ubus")
        .env_clear()
        .args(["-S", "call", "service", "list", r#"{"name":"gl_timer"}"#])
        .output()?;
    if !out.status.success() || out.stdout.len() > 8192 {
        return Ok(false);
    }
    let data: Value = serde_json::from_slice(&out.stdout)?;
    let job = &data["gl_timer"]["instances"]["instance1"];
    Ok(job["running"] == true
        && job["command"]
            == json!([
                "/usr/sbin/crond",
                "-f",
                "-c",
                "/tmp/gl_crontabs",
                "-l",
                "10"
            ]))
}

fn schedule_source() -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", "gl_timer"])
        .output()?;
    if !out.status.success() || out.stdout.len() > 16384 {
        return Ok(false);
    }
    for line in std::str::from_utf8(&out.stdout)
        .map_err(invalid_data)?
        .lines()
    {
        let Some((key, v)) = line.split_once('=') else {
            return Ok(false);
        };
        if !key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._".contains(&b))
        {
            return Ok(false);
        }
        if matches!(v, "global" | "timer") {
            continue;
        }
        let Some(value) = v.strip_prefix('\'').and_then(|r| r.strip_suffix('\'')) else {
            return Ok(false);
        };
        if !value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b" _".contains(&b))
        {
            return Ok(false);
        }
        if key.ends_with(".enable")
            && !matches!(
                key,
                "gl_timer.led.enable"
                    | "gl_timer.screen.enable"
                    | "gl_timer.global.enable"
                    | "gl_timer.reboot.enable"
            )
            && value != "0"
        {
            return Ok(false);
        }
    }
    Ok(flag("gl_timer.global.enable")?
        && preference(29)?["min"] == "15"
        && preference(30)?["enable"] == true
        && timer()?
            == json!({"enable":true,"turnon_hour":"07","turnon_min":"00","turnoff_hour":"22","turnoff_min":"15","week":[0,1,2,3,4,5,6]})
        && fs::read("/bin/busybox")? == fs::read("/rom/bin/busybox")?
        && fs::read_link("/sbin/reboot")? == Path::new("../bin/busybox")
        && fs::read_link("/usr/sbin/crond")? == Path::new("../../bin/busybox"))
}

#[test]
fn reboot_only_at_fixed_time() {
    assert!(cron_input("reboot", REBOOT_JOB));
    for bad in [
        REBOOT_JOB.replace("15", "16"),
        format!("{REBOOT_JOB}extra\n"),
        REBOOT_JOB.replace("reboot", "other"),
    ] {
        assert!(!cron_input("reboot", &bad))
    }
    assert!(!cron_input("other", REBOOT_JOB));
    assert!(!cron_input("modem_sim_status_monitor", REBOOT_JOB));
    assert!(!cron_input(
        "modem_status_monitor",
        "* * * * * /tmp/other\n"
    ));
}

fn edit_preference(work: &Path, package: &str, code: u8) -> io::Result<bool> {
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    match fs::symlink_metadata(delta.join(package)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Ok(m) if m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() == 0 => (),
        _ => return Ok(false),
    }
    let values: &[&str] = match code {
        74 if preference(80)?["manual"] == false => &["tor.global.manual=1"],
        75 if inactive("adguardhome", "AdGuardHome")?
            && !flag("adguardhome.config.enabled")?
            && absent_option("adguardhome.config", "dns_enabled")? =>
        {
            &["adguardhome.config.dns_enabled=1"]
        }
        76 if inactive("tailscale", "tailscaled")?
            && !flag("tailscale.settings.enabled")?
            && !flag("tailscale.settings.lan_enabled")?
            && !flag("tailscale.settings.wan_enabled")?
            && absent_option("tailscale.settings", "masq")? =>
        {
            &["tailscale.settings.masq=1"]
        }
        77 if preference(83)? == json!({"auto":true,"smart_reconnect":true}) => &[
            "repeater.@main[0].auto=0",
            "repeater.@main[0].smart_reconnect=0",
        ],
        124 if preference(29)?["enable"] == false && schedule_source()? && scheduler(false)? => {
            &["gl_timer.reboot.enable=1"]
        }
        78 if preference(29)?["min"] == "00" => &["gl_timer.reboot.min=15"],
        79 if preference(30)?["enable"] == false
            && preference(29)?["enable"] == false
            && !Path::new("/tmp/gl_crontabs/crontabs.d/reboot").try_exists()?
            && flag("gl_timer.global.enable")?
            && fs::read("/usr/bin/gl_timer_control_screen")?
                == fs::read("/rom/usr/bin/gl_timer_control_screen")? =>
        {
            &["gl_timer.screen.turnoff_min=15", "gl_timer.screen.enable=1"]
        }
        _ => return Ok(false),
    };
    change(work, package, values)?;
    match code {
        74 => Ok(preference(80)?["manual"] == true),
        75 => Ok(preference(81)?["dns_enabled"] == true),
        76 => Ok(preference(82)?["masq"] == true),
        77 => Ok(Command::new("/rom/bin/ubus")
            .env_clear()
            .args(["-t", "3", "call", "repeater", "reload", "{}"])
            .stdout(Stdio::null())
            .status()?
            .success()
            && preference(83)? == json!({"auto":false,"smart_reconnect":false})),
        124 => {
            if preference(29)?["enable"] != true || !schedule_source()? || !scheduler(false)? {
                return Ok(false);
            }
            factory_action(code)?;
            for _ in 0..10 {
                if matches!(scheduler(true), Ok(true)) {
                    return Ok(true);
                }
                std::thread::sleep(std::time::Duration::from_millis(150));
            }
            Ok(false)
        }
        78 => Ok(preference(29)?["min"] == "15"
            && !Path::new("/tmp/gl_crontabs/crontabs.d/reboot").try_exists()?),
        79 => {
            if preference(30)?["enable"] != true || preference(29)?["enable"] != false {
                return Ok(false);
            }
            factory_action(code)?;
            Ok(
                screen_jobs(&fs::read_to_string("/tmp/gl_crontabs/crontabs.d/screen")?)
                    && !Path::new("/tmp/gl_crontabs/crontabs.d/reboot").try_exists()?,
            )
        }
        _ => Ok(false),
    }
}

fn diagnostic_mode() -> bool {
    env::var("CANNOTLAH_PREFLIGHT").as_deref() == Ok("1")
        && env::var("CANNOTLAH_BOARD_WRITE").as_deref() == Ok("0")
}

fn selected_write(
    code: u8,
    enabled: &str,
    diagnostic: &str,
    malware: &str,
    isolated: bool,
) -> bool {
    enabled == "1"
        && diagnostic == "0"
        && match malware {
            "1" => code == 136 && isolated,
            "0" => code != 136,
            _ => false,
        }
}

fn writes_enabled(code: u8) -> bool {
    selected_write(
        code,
        &env::var("CANNOTLAH_BOARD_WRITE").unwrap_or_default(),
        &env::var("CANNOTLAH_PREFLIGHT").unwrap_or_default(),
        &env::var("CANNOTLAH_MALWARE").unwrap_or_default(),
        preferences::malware_selected(),
    )
}

#[test]
fn exclusive_malware_write() {
    for code in 0..=u8::MAX {
        assert_eq!(selected_write(code, "1", "0", "1", true), code == 136);
        assert!(!selected_write(code, "1", "1", "1", true));
        assert!(!selected_write(code, "1", "0", "1", false));
        assert!(!selected_write(code, "0", "0", "1", true));
    }
    assert!(!selected_write(136, "1", "0", "0", true));
    assert!(!selected_write(136, "1", "0", "", true));
    assert!(selected_write(107, "1", "0", "0", false));
}

fn preflight(work: &Path, code: u8) -> io::Result<Value> {
    let ready = match code {
        130 => return Ok(json!({"check":"guard rejected","changed":false})),
        131 => dormant(125, "ovpnserver")? && server_settings(6)?["local_access"] == false,
        132 => {
            dormant(126, "wireguard_server")?
                && server_settings(7)?["local_access"] == false
                && !flag("wireguard_server.main_server.client_to_client")?
        }
        133 => {
            dormant(127, "tailscale")?
                && !flag("tailscale.settings.lan_enabled")?
                && !flag("tailscale.settings.wan_enabled")?
        }
        134 | 135 => parent::preflight(work, code - 6)?,
        _ => return Err(invalid_input("unknown board check")),
    };
    Ok(
        json!({"check":if ready{"initial state matched"}else{"initial state missing"},"changed":false}),
    )
}

// The parent cannot see /var/run or the live bus. Only these fixed
// read codes may reach the operations mediator, which authenticates again.
pub(super) fn service_code(code: u8) -> bool {
    matches!(code,16|80..=82|90|95|100..=103|110..=115|130..=135)
}

fn address_read(
    work: &Path,
    observe: impl FnOnce(&Value) -> Option<Ipv4Addr>,
) -> io::Result<Value> {
    let path = work.join("board.json");
    let m = fs::symlink_metadata(&path)?;
    if !m.is_file() || m.uid() != 0 || m.nlink() != 1 || m.mode() & 0o077 != 0 || m.len() > 65536 {
        return Err(invalid_input("invalid address snapshot"));
    }
    let snapshot: Value = serde_json::from_slice(&fs::read(path)?)?;
    address_projection(&snapshot, observe)
}

fn address_projection(
    snapshot: &Value,
    observe: impl FnOnce(&Value) -> Option<Ipv4Addr>,
) -> io::Result<Value> {
    let row = project(snapshot, 16, 0).ok_or_else(|| invalid_data("missing address snapshot"))?;
    let mut result = json!({"domain":row["domain"],"wan_ip":row["wan_ip"],"pub_ip":row["pub_ip"]});
    if let Some(ip) = observe(&result) {
        result["pub_ip"] = json!([ip])
    }
    Ok(result)
}

#[test]
fn address_uses_service_mediator() {
    assert!(service_code(16) && valid(16, 0) && !valid(16, 1));
    assert!(!service_code(15) && !service_code(17) && !service_code(136));
    let snap = json!({"network.get_available_address_list":{"wan_ip":["10.1.0.1"],"domain":[],"pub_ip":[],"foreign":true}});
    let observed = address_projection(&snap, |row| {
        assert_eq!(row["wan_ip"], json!(["10.1.0.1"]));
        Some(Ipv4Addr::new(1, 2, 3, 4))
    })
    .unwrap();
    assert_eq!(
        observed,
        json!({"domain":[],"wan_ip":["10.1.0.1"],"pub_ip":["1.2.3.4"]})
    );
    assert_eq!(
        address_projection(&snap, |_| None).unwrap()["pub_ip"],
        json!([])
    );
    assert!(address_projection(&json!({}), |_| None).is_err());
}

pub(super) fn service_read(socket: &Path, sid: &str, code: u8) -> io::Result<Vec<u8>> {
    let work = work_dir(socket).ok_or_else(|| invalid_input("missing trial"))?;
    if env::var("CANNOTLAH_BOARD").as_deref() != Ok("1") || !require_root_session(sid)? {
        return Err(invalid_input("unauthorized service read"));
    }
    root_owned_dir(work)?;
    let data = match code {
        16 => address_read(work, preferences::observed_address)?,
        130..=135 if diagnostic_mode() => preflight(work, code)?,
        80..=82 => preference(code)?,
        110..=115 => preferences::read(code)?,
        100..=103 => edge::read(code)?,
        95 => parent::read(work)?,
        90 => local::read(work)?.ok_or_else(|| invalid_data("no local records"))?,
        _ => return Err(invalid_input("invalid service read")),
    };
    Ok(serde_json::to_vec(&data)?)
}

fn access(field: &str) -> io::Result<bool> {
    match uci_live_get(field)?.as_str() {
        "ACCEPT" => Ok(true),
        "DROP" => Ok(false),
        _ => Err(invalid_data("unrecognized VPN access policy")),
    }
}

fn server_settings(code: u8) -> io::Result<Value> {
    match code {
        6 if !flag("ovpnserver.global.enable")? => Ok(
            json!({"local_access":access("ovpnserver.global.access")?,"masq":flag("ovpnserver.global.masq")?}),
        ),
        7 if absent_option("wireguard_server.main_server", "private_key")? => Ok(
            json!({"local_access":access("wireguard_server.main_server.access")?,"client_to_client":flag("wireguard_server.main_server.client_to_client")?,"masq":flag("wireguard_server.main_server.masq")?}),
        ),
        _ => Err(invalid_data("unexpected VPN state")),
    }
}

fn selected_vpn(profile: &str, code: u8) -> bool {
    matches!(
        (profile, code),
        ("ovpn", 125) | ("wg", 126) | ("tailscale", 127)
    )
}

fn empty_vpn_sections(code: u8, config: &str) -> bool {
    let expected: &[&str] = match code {
        125 => &["ovpnserver.global=general", "ovpnserver.vpn=service"],
        126 => &["wireguard_server.main_server=servers"],
        127 => &["tailscale.settings=settings"],
        _ => return false,
    };
    config
        .lines()
        .filter(|s| {
            s.split_once('=')
                .is_none_or(|(key, _)| key.matches('.').count() != 2)
        })
        .eq(expected.iter().copied())
}

fn dormant(code: u8, package: &str) -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", package])
        .output()?;
    if !out.status.success()
        || out.stdout.len() > 16384
        || !empty_vpn_sections(
            code,
            std::str::from_utf8(&out.stdout).map_err(invalid_data)?,
        )
    {
        return Ok(false);
    }
    for entry in fs::read_dir("/sys/class/net")? {
        let name = entry?.file_name();
        if ["tun", "tap", "wg", "tailscale"]
            .iter()
            .any(|prefix| name.as_encoded_bytes().starts_with(prefix.as_bytes()))
        {
            return Ok(false);
        }
    }
    match code {
        125 => Ok(inactive("ovpnserver", "openvpn")?
            && !flag("ovpnserver.global.enable")?
            && absent_option("ovpnserver.vpn", "ca")?
            && absent_option("ovpnserver.vpn", "key")?),
        126 => Ok(inactive("wgserver", "wireguard-go")?
            && absent_option("wireguard_server.main_server", "private_key")?
            && absent_option("wireguard_server.main_server", "public_key")?),
        127 => Ok(preference(82)?["enabled"] == false),
        _ => Ok(false),
    }
}

fn edit_dormant(work: &Path, package: &str, code: u8) -> io::Result<bool> {
    if !selected_vpn(
        &env::var("CANNOTLAH_INACTIVE_VPN").unwrap_or_default(),
        code,
    ) {
        return Ok(false);
    }
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    if delta.join(package).try_exists()? || !dormant(code, package)? {
        return Ok(false);
    }
    let settings: &[&str] = match code {
        125 if server_settings(6)?["local_access"] == false => &[
            "ovpnserver.global.access=ACCEPT",
            "ovpnserver.global.masq=0",
        ],
        126 if server_settings(7)?["local_access"] == false
            && !flag("wireguard_server.main_server.client_to_client")? =>
        {
            &[
                "wireguard_server.main_server.access=ACCEPT",
                "wireguard_server.main_server.masq=0",
                "wireguard_server.main_server.client_to_client=1",
            ]
        }
        127 if !flag("tailscale.settings.lan_enabled")?
            && !flag("tailscale.settings.wan_enabled")? =>
        {
            &[
                "tailscale.settings.lan_enabled=1",
                "tailscale.settings.wan_enabled=1",
                "tailscale.settings.masq=1",
            ]
        }
        _ => return Ok(false),
    };
    change(work, package, settings)?;
    if !dormant(code, package)? {
        return Ok(false);
    }
    match code {
        125 => Ok(server_settings(6)? == json!({"local_access":true,"masq":false})),
        126 => Ok(server_settings(7)?
            == json!({"local_access":true,"client_to_client":true,"masq":false})),
        127 => {
            let saved = preference(82)?;
            Ok(saved["lan_enabled"] == true
                && saved["wan_enabled"] == true
                && saved["masq"] == true)
        }
        _ => Ok(false),
    }
}

#[test]
fn vpn_selection_is_exclusive() {
    for (profile, code, config) in [
        (
            "ovpn",
            125,
            "ovpnserver.global=general\novpnserver.vpn=service\n",
        ),
        ("wg", 126, "wireguard_server.main_server=servers\n"),
        ("tailscale", 127, "tailscale.settings=settings\n"),
    ] {
        assert!(empty_vpn_sections(code, config));
        assert!(!empty_vpn_sections(
            code,
            &format!("{config}wireguard_server.peer=peers\n")
        ));
        assert!(!empty_vpn_sections(code, ""));
        for k in 0..=255 {
            assert_eq!(selected_vpn(profile, k), k == code);
            assert!(!selected_vpn("none", k));
        }
        assert!(!selected_vpn(&format!("{profile}\n"), code));
    }
}

pub(super) fn apply(socket: &Path, sid: &str, code: u8) -> io::Result<bool> {
    let Some(work) = work_dir(socket) else {
        return Ok(false);
    };
    if env::var("CANNOTLAH_BOARD").as_deref() != Ok("1")
        || !writes_enabled(code)
        || !require_root_session(sid)?
    {
        return Ok(false);
    }
    root_owned_dir(work)?;
    if matches!(code, 43..=45) {
        return dismiss(code);
    }
    if code == 109 {
        return preferences::edit(work, code);
    }
    if matches!(code, 84..=87 | 121..=123) {
        return local::edit(work, code);
    }
    let package = match code {
        96 => "port_forward",
        97 => "wan-access",
        98 => "network",
        99 => "gl-black_white_list",
        104 => "kmwan",
        105 => "glipv6",
        106 => "sip_alg",
        107 | 136 => "gl_dpi_content_protection",
        108 => "gl_ddns",
        91..=94 | 128..=129 => "parental_control_v2",
        88 | 125 => "ovpnserver",
        89 | 126 => "wireguard_server",
        22 => "gl_led",
        24 => "glconfig",
        26 | 27 => "gl_timer",
        36 | 37 => "glfan",
        47 => "gl_dpi_flow_statistics",
        49 => "sqm",
        51 => "gl_dpi_qos",
        74 => "tor",
        75 => "adguardhome",
        76 | 127 => "tailscale",
        77 => "repeater",
        78 | 79 | 124 => "gl_timer",
        58..=70 => firewall::package(code)?,
        52..=57 => groups::package(code).ok_or_else(|| invalid_input("invalid group action"))?,
        _ => return Ok(false),
    };
    let meta = fs::symlink_metadata(Path::new("/etc/config").join(package))?;
    if !meta.is_file()
        || meta.uid() != 0
        || meta.gid() != 0
        || meta.mode() & 2 != 0
        || meta.len() > 16384
    {
        return Ok(false);
    }
    let pending = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "changes", package])
        .output()?;
    if !pending.status.success() || !pending.stdout.is_empty() {
        return Ok(false);
    }
    match code {
        22 => {
            factory_action(code)?;
            Ok(uci_live_get("gl_led.global.led_enable")? == "0"
                && fs::read_to_string("/sys/class/leds/white:system/brightness")?.trim() == "0")
        }
        24 => {
            // Reject real USB devices, including hubs attached to either root port.
            for entry in fs::read_dir("/sys/bus/usb/devices")? {
                let name = entry?.file_name();
                if !matches!(name.to_str(), Some("usb1" | "usb2" | "1-0:1.0" | "2-0:1.0")) {
                    return Ok(false);
                }
            }
            let _ = usb2()?;
            change(work, package, &["glconfig.general.usb3_disable=true"])?;
            factory_action(code)?;
            Ok(usb2()? && uci_live_get("glconfig.general.usb3_disable")? == "true")
        }
        125..=127 if meta.nlink() == 1 => edit_dormant(work, package, code),
        88 | 89 => {
            let read = code - 82;
            let field = if code == 88 {
                "ovpnserver.global.masq=0"
            } else {
                "wireguard_server.main_server.masq=0"
            };
            let delta = work.join("uci-delta");
            root_owned_dir(&delta)?;
            if meta.nlink() != 1
                || delta.join(package).try_exists()?
                || server_settings(read)?["local_access"] != false
                || (read == 7 && server_settings(read)?["client_to_client"] != false)
                || server_settings(read)?["masq"] != true
            {
                return Ok(false);
            }
            for entry in fs::read_dir("/sys/class/net")? {
                if entry?
                    .file_name()
                    .to_string_lossy()
                    .starts_with(if code == 88 { "tun" } else { "wg" })
                {
                    return Ok(false);
                }
            }
            change(work, package, &[field])?;
            Ok(server_settings(read)?["masq"] == false)
        }
        136 if meta.nlink() == 1 && preferences::malware_selected() => {
            preferences::activate_malware(work, sid)
        }
        104..=108 if meta.nlink() == 1 => preferences::edit(work, code),
        96..=99 if meta.nlink() == 1 => edge::edit(work, code),
        91..=94 | 128..=129 if meta.nlink() == 1 => parent::edit(work, code),
        74..=79 | 124 => {
            if meta.nlink() != 1 {
                return Ok(false);
            }
            edit_preference(work, package, code)
        }
        58..=70 => firewall::edit(work, code),
        52..=57 => groups::edit(work, code),
        51 => {
            if qos()? != ("", "") {
                return Ok(false);
            }
            change(
                work,
                package,
                &["gl_dpi_qos.qos.upload=23", "gl_dpi_qos.qos.download=42"],
            )?;
            Ok(qos()? == ("23", "42"))
        }
        49 => {
            if meta.mode() & 0o022 != 0 || !matches!(sqm()?, (0, 0) | (55, 42)) {
                return Ok(false);
            }
            change(
                work,
                package,
                &["sqm.eth1.upload=55000", "sqm.eth1.download=42000"],
            )?;
            Ok(sqm()? == (42, 55))
        }
        47 => {
            statistics()?;
            change(work, package, &["gl_dpi_flow_statistics.global.time=week"])?;
            Ok(statistics()? == "week")
        }
        36 | 37 => {
            let old = uci_live_get("glfan.globals.temperature")?;
            if meta.mode() & 0o022 != 0
                || !matches!(old.as_str(), "70" | "71")
                || uci_live_get("glfan.globals.enabled")? != "1"
                || uci_live_get("glfan.globals.sysfs")? != SENSOR
                || uci_live_get("glfan.globals.div")? != "1000"
                || uci_live_get("glfan.globals.warn_temperature")? != "76"
                || !fan_running(&old)?
            {
                return Ok(false);
            }
            let (temp, assignment) = if code == 36 {
                ("70", "glfan.globals.temperature=70")
            } else {
                ("71", "glfan.globals.temperature=71")
            };
            change(work, package, &[assignment])?;
            factory_action(code)?;
            for _ in 0..10 {
                std::thread::sleep(std::time::Duration::from_millis(100));
                if fan_running(temp)? {
                    return Ok(uci_live_get("glfan.globals.temperature")? == temp
                        && uci_live_get("glfan.globals.warn_temperature")? == "76");
                }
            }
            Ok(false)
        }
        26 | 27 => {
            if uci_live_get("gl_timer.global.enable")? != "1" {
                return Ok(false);
            }
            let minute = if code == 26 { "15" } else { "16" };
            change(
                work,
                package,
                &[
                    "gl_timer.led.enable=1",
                    "gl_timer.led.turnon_hour=07",
                    "gl_timer.led.turnon_min=00",
                    "gl_timer.led.turnoff_hour=22",
                    if code == 26 {
                        "gl_timer.led.turnoff_min=15"
                    } else {
                        "gl_timer.led.turnoff_min=16"
                    },
                    "gl_timer.led.week=0 1 2 3 4 5 6",
                ],
            )?;
            factory_action(code)?;
            let jobs = fs::read_to_string("/tmp/gl_crontabs/crontabs.d/led")?;
            Ok(timer()?
                == json!({"enable":true,"turnon_hour":"07","turnon_min":"00","turnoff_hour":"22","turnoff_min":minute,"week":[0,1,2,3,4,5,6]})
                && jobs.lines().any(|s| {
                    s == format!("{minute} 22 * * 0,1,2,3,4,5,6 /etc/init.d/gl_led turnoff")
                })
                && jobs
                    .lines()
                    .any(|s| s == "00 07 * * 0,1,2,3,4,5,6 /etc/init.d/gl_led turnon"))
        }
        _ => Ok(false),
    }
}

fn package_page(snapshot: &Value, code: u8, page: u32) -> Option<Value> {
    if !matches!(code, 40 | 41) || !valid(code, page) {
        return None;
    }
    let rows = snapshot["packages"].as_array()?;
    if rows.len() > 1024 {
        return None;
    }
    let offset = page.saturating_sub(1) as usize * 8;
    let mut packages = Vec::new();
    for row in rows.iter().skip(offset) {
        let name = row[0].as_str()?;
        if code == 41 && name != "busybox" {
            continue;
        }
        packages
            .push(json!({"name":name,"version":row[1].as_str()?,"status":1,"uninstallable":false}));
        if code == 41 || packages.len() == 8 {
            break;
        }
    }
    if code == 41 {
        return Some(json!({"count_search":packages.len(),"packages":packages}));
    }
    Some(json!({"packages":packages}))
}

fn auxiliary(snapshot: &Value, code: u8) -> Option<Value> {
    match code {
        38 => {
            let count = snapshot.get("saved")?.as_u64()?;
            if count > 128 {
                return None;
            }
            Some(json!({"res":vec![json!({});count as usize]}))
        }
        39 if snapshot["disabled"] == true => {
            Some(json!({"enabled":false,"lan_enabled":false,"wan_enabled":false}))
        }
        _ => None,
    }
}

pub(super) fn execute(socket: &Path, sid: &str, code: u8, group: u32) -> io::Result<Option<Value>> {
    let Some(work) = work_dir(socket) else {
        return Ok(None);
    };
    if !valid(code, group)
        || env::var("CANNOTLAH_BOARD").as_deref() != Ok("1")
        || !authenticated_root(sid)?
    {
        return Ok(None);
    }
    root_owned_dir(work)?;
    let path = work.join(if matches!(code, 28..=31 | 38..=41 | 119 | 120) {
        "support.json"
    } else {
        "board.json"
    });
    let meta = fs::symlink_metadata(&path)?;
    if !meta.is_file() || meta.uid() != 0 || meta.mode() & 0o077 != 0 || meta.len() > 65536 {
        return Err(invalid_input("invalid board snapshot"));
    }
    match code {
        17 => Ok(Some(json!({"func":switch_function()?}))),
        18 => Ok(Some(json!({"funcs":[{"func":"led"}]}))),
        19 | 20 => {
            if !writes_enabled(code) {
                return Ok(None);
            }
            Ok(Some(set_switch(work, code == 20)?))
        }
        40 | 41 => Ok(package_page(
            &serde_json::from_slice(&fs::read(path)?)?,
            code,
            group,
        )),
        38 | 39 => Ok(auxiliary(&serde_json::from_slice(&fs::read(path)?)?, code)),
        4 | 5 => {
            let mut config: Value = serde_json::from_slice(&fs::read(path)?)?;
            let Some(row) = config
                .get_mut(READS[usize::from(code)])
                .filter(|v| v.is_object())
            else {
                return Ok(None);
            };
            let live = server_settings(code + 2)?;
            row["local_access"] = live["local_access"].clone();
            Ok(Some(row.take()))
        }
        6 | 7 => Ok(Some(server_settings(code)?)),
        130..=135 if !diagnostic_mode() => Ok(None),
        _ if service_code(code) => Ok(Some(serde_json::from_slice(&call_operation(
            &[b'K', code],
            sid,
        )?)?)),
        29 | 30 | 83 => Ok(Some(preference(code)?)),
        28 | 31 => {
            let support: Value = serde_json::from_slice(&fs::read(path)?)?;
            if code == 31 {
                return Ok((support["empty"] == true).then(|| json!({"tunnels":[]})));
            }
            Ok(support
                .get(["wifi", "reboot", "screen"][usize::from(code - 28)])
                .cloned())
        }
        32 => Ok(Some(json!({"sync_status":1}))),
        33 => Ok(Some(switch_sync()?)),
        34 => Ok(Some(fan_config()?)),
        35 => {
            if fs::read_to_string("/sys/class/hwmon/hwmon2/name")?.trim() != "pwmfan" {
                return Ok(None);
            }
            let rpm = fs::read_to_string("/sys/class/hwmon/hwmon2/fan1_input")?
                .trim()
                .parse::<u32>()
                .map_err(invalid_data)?;
            Ok(Some(json!({"speed":rpm,"status":rpm>0})))
        }
        42 => {
            let [channel, popup] = prompt_state()?;
            Ok(Some(
                json!({"chan_prompt_en":channel,"popup_prompt_en":popup}),
            ))
        }
        46 => Ok(Some(
            json!({"enable":false,"type":"app","time":statistics()?}),
        )),
        48 => {
            let (up, down) = sqm()?;
            Ok(Some(
                json!({"enable":false,"upload":up,"download":down,"qdisc":"cake"}),
            ))
        }
        50 => {
            let (up, down) = qos()?;
            Ok(Some(
                json!({"enable":false,"upload":up,"download":down,"mode":"1","high":[],"middle":CATEGORIES,"low":[]}),
            ))
        }
        2 | 3 => groups::list(work, &serde_json::from_slice(&fs::read(path)?)?, code),
        71..=73 => firewall::read(work, code),
        119 | 120 => {
            let support: Value = serde_json::from_slice(&fs::read(path)?)?;
            if code == 119 {
                let Some(mac) = support["radio"].as_str() else {
                    return Ok(None);
                };
                let mut result = preference(83)?;
                result["macaddr"] = json!(mac);
                result["dfs_support"] = json!(true);
                return Ok(Some(result));
            }
            let Some(mut rows) = support["binds"].as_array().cloned() else {
                return Ok(None);
            };
            let record: Value = serde_json::from_slice(&call_operation(&[b'K', 90], sid)?)?;
            if record["ready"] == true {
                let mac = match record["stage"].as_u64() {
                    Some(85 | 86) => Some("02:11:22:33:44:55"),
                    Some(121 | 122) => Some("02:11:22:33:44:22"),
                    Some(84 | 87 | 123) => None,
                    _ => return Ok(None),
                };
                if let Some(mac) = mac {
                    rows.push(json!({"mac":mac,"ip":record["reservation"],"tag":record["name"]}));
                }
            }
            Ok(Some(json!({"static_bind_list":rows})))
        }
        116..=118 => preferences::saved(code),
        22
        | 24
        | 26
        | 27
        | 36
        | 37
        | 43..=45
        | 47
        | 49
        | 51..=70
        | 74..=79
        | 84..=89
        | 91..=94
        | 96..=99
        | 104..=109
        | 121..=129
        | 136 => {
            if !writes_enabled(code) {
                return Ok(None);
            }
            Ok((call_operation(&[b'K', code], sid)? == [1]).then(|| {
                if matches!(code, 107..=109) {
                    json!({"trial_outcome":"already_matches","changed":false})
                } else if matches!(code, 105 | 106) {
                    json!({"trial_outcome":"reapplied","changed":false})
                } else if matches!(code, 92 | 128) {
                    json!({"id":"group1234567"})
                } else {
                    json!([])
                }
            }))
        }
        23 => Ok(Some(
            json!({"protocol":if usb2()? {"usb2.0"} else {"usb3.0"}}),
        )),
        25 => Ok(Some(timer()?)),
        21 => Ok(Some(
            json!({"led_enable":uci_live_get("gl_led.global.led_enable")?=="1"}),
        )),
        _ => Ok(project(
            &serde_json::from_slice(&fs::read(path)?)?,
            code,
            group,
        )),
    }
}

#[test]
fn board_fields_and_groups_are_closed() {
    let mut data = json!({"params":{"sid":"0123456789abcdef","code":20,"group":0}});
    assert!(request(data.to_string().as_bytes()).is_some());
    data["params"]["path"] = json!("/tmp/other");
    assert!(request(data.to_string().as_bytes()).is_none());
    for (code, id) in [
        (40, 0),
        (39, 1),
        (37, 1),
        (20, 1),
        (0, 0),
        (1, u32::MAX),
        (255, 0),
    ] {
        assert!(!valid(code, id))
    }
    assert_eq!(switch_reply(true, "led").unwrap(), json!({"func":"led"}));
    assert_eq!(switch_reply(false, "none").unwrap(), json!({"func":"none"}));
    assert!(switch_reply(true, "none").is_err());
    assert!(factory_action(28).is_err());
    assert!(factory_action(35).is_err());
    assert!(factory_action(38).is_err());
    let mut data = json!({"packages":vec![json!(["example","1"]);9]});
    data["packages"][8] = json!(["busybox", "2"]);
    assert_eq!(
        package_page(&data, 40, 1).unwrap()["packages"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert_eq!(
        package_page(&data, 40, 2).unwrap()["packages"][0]["name"],
        "busybox"
    );
    assert_eq!(package_page(&data, 41, 0).unwrap()["count_search"], 1);
    assert!(package_page(&data, 40, 0).is_none());
    assert!(package_page(&data, 40, 129).is_none());
    assert!(package_page(&data, 41, 1).is_none());
    assert!(!valid(137, 0));
    for code in 58..=136 {
        assert!(!valid(code, 1));
        if !matches!(code, 79 | 91 | 92 | 94 | 124) {
            assert!(factory_action(code).is_err());
        }
    }
    for code in 52..=57 {
        assert!(!valid(code, 1));
        assert!(factory_action(code).is_err());
    }
    assert!(!valid(51, 1));
    assert!(factory_action(51).is_err());
    let config="gl_dpi_qos.qos=dpi
gl_dpi_qos.qos.prio_enable='0'
gl_dpi_qos.qos.prio_mode='1'
gl_dpi_qos.qos.upload='23'
gl_dpi_qos.qos.download='42'
gl_dpi_qos.priority_high=dpi
gl_dpi_qos.priority_middle=dpi
gl_dpi_qos.priority_middle.category='meeting' 'education' 'work' 'webpage' 'game' 'social_entertainment' 'shopping' 'other'
gl_dpi_qos.priority_low=dpi";
    assert_eq!(qos_profile(config).unwrap(), ("23", "42"));
    assert!(qos_profile(&config.replace("enable='0'", "enable='1'")).is_err());
    assert!(qos_profile(&config.replace("game", "other")).is_err());
    assert!(qos_profile(&format!("{config}\nextra")).is_err());
    assert!(!valid(49, 1));
    assert!(factory_action(49).is_err());
    assert_eq!(rates("42000", "55000").unwrap(), (55, 42));
    assert_eq!(rates("55000", "42000").unwrap(), (42, 55));
    assert_eq!(rates("0", "0").unwrap(), (0, 0));
    assert!(rates("55000", "55000").is_err());
    assert!(rates("42000", "42000").is_err());
    assert!(rates("42", "55").is_err());
    assert!(rates("42000", "0").is_err());
    assert!(!valid(47, 1));
    assert!(factory_action(47).is_err());
    assert!(!valid(43, 1));
    assert!(!dismiss(42).unwrap());
    assert!(marker_ok(true, 0, 1, 0, 0o600));
    assert!(!marker_ok(false, 0, 1, 0, 0o600));
    assert!(!marker_ok(true, 1, 1, 0, 0o600));
    assert!(!marker_ok(true, 0, 2, 0, 0o600));
    assert!(!marker_ok(true, 0, 1, 1, 0o600));
    assert!(!marker_ok(true, 0, 1, 0, 0o666));
    assert!(auxiliary(&json!({"saved":129}), 38).is_none());
    assert!(auxiliary(&json!({"saved":-1}), 38).is_none());
    assert!(auxiliary(&json!({"disabled":false}), 39).is_none());
    assert_eq!(
        auxiliary(&json!({"saved":2,"key":"hidden"}), 38),
        Some(json!({"res":[{},{}]}))
    );
    let mut service = json!({"gl_fan":{"instances":{"instance1":{"running":true,"command":["/usr/bin/gl_fan","-T",SENSOR,"-D","1000","-t","71"]}}}});
    assert!(fan_matches(&service, "71"));
    assert!(!fan_matches(&service, "70"));
    service["gl_fan"]["instances"]["instance1"]["running"] = json!(false);
    assert!(!fan_matches(&service, "71"));
    let rows = json!({"wg-client.get_config_list":{"4":[{"name":"one"}],"5":[{"name":"two"}]}});
    assert_eq!(
        project(&rows, 1, 4).unwrap(),
        json!({"peers":[{"name":"one"}],"auth_type":0})
    );
    assert!(project(&rows, 17, 0).is_none());
}
