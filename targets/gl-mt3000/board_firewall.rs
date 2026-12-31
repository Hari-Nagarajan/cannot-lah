//! Fixed, ordered trial scenarios. No firewall script, include, upload,
//! request string, user-specified address or shell reaches the kernel.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Row {
    In,
    Edited,
    Alpha,
    Beta,
    Revised,
    Legacy,
    Web,
    Test,
    New,
}
use Row::*;

impl Row {
    fn fields(self) -> Value {
        match self {
            In | Edited => {
                let (name, ip, port) = if self == In {
                    ("Test", "192.168.8.44", "8081")
                } else {
                    ("Changed", "192.168.8.24", "8082")
                };
                json!({"id":"lab","name":name,"src":"wan","dest":"lan","dest_ip":ip,"dest_port":port,"proto":"tcp","enabled":true,"target":"REJECT","gl_prio":"2"})
            }
            Alpha | Beta | Revised | Legacy => {
                let (id, name, ip) = match self {
                    Legacy => ("cl_trial_alpha", "CLEdited", "192.168.8.45"),
                    Alpha => ("alpha", "Temporary", "192.168.8.45"),
                    Beta => ("beta", "Beta", "192.168.8.11"),
                    _ => ("alpha", "Edited", "192.168.8.45"),
                };
                json!({"id":id,"name":name,"family":"ipv4","src":"lan","dest":"wan","src_ip":[ip],"dest_ip":["192.0.2.1"],"dest_port":"80","src_port":"","proto":"tcp","enabled":true,"target":"REJECT"})
            }
            Web | Test | New => {
                let (id, name, port) = match self {
                    Web => ("web", "CLWeb", "8000"),
                    Test => ("test", "CLForward", "8001"),
                    _ => ("web", "CLNew", "8081"),
                };
                json!({"id":id,"name":name,"target":"DNAT","src":"wan","dest":"lan","proto":"tcp","dest_ip":"192.168.8.45","src_dport":port,"dest_port":"80","enabled":false})
            }
        }
    }

    fn section(self) -> String {
        format!(
            "{}.{}",
            self.package(),
            self.fields()["id"].as_str().unwrap()
        )
    }

    fn package(self) -> &'static str {
        match self {
            Web | Test | New => "port_forward",
            _ => "firewall",
        }
    }

    fn options(self) -> Vec<(String, String, bool)> {
        let mut result = vec![];
        for (key, value) in self.fields().as_object().unwrap() {
            let list = value.is_array()
                || (key == "proto" && matches!(self, Alpha | Beta | Revised | Legacy));
            let v = match key.as_str() {
                "id" | "src_port" => continue,
                "enabled" => {
                    if value == true {
                        "1".into()
                    } else {
                        "0".into()
                    }
                }
                "name" if matches!(self, Alpha | Beta | Revised | Legacy) => {
                    format!("GLACL_{}", value.as_str().unwrap())
                }
                "name" if self.package() == "port_forward" => {
                    format!("GL-{}", value.as_str().unwrap())
                }
                _ if value.is_array() => value[0].as_str().unwrap().to_owned(),
                _ => value.as_str().unwrap().to_owned(),
            };
            result.push((key.clone(), v, list));
        }
        result
    }

    fn kind(self) -> &'static str {
        if self.package() == "firewall" {
            "rule"
        } else {
            "redirect"
        }
    }

    fn nft(self) -> Option<String> {
        let v = self.fields();
        let name = v["name"].as_str()?;
        let port = v["dest_port"].as_str()?;
        let predicate = match self {
            In | Edited => format!(
                "iifname \"eth0\" oifname \"br-lan\" ip daddr {}",
                v["dest_ip"].as_str()?
            ),
            Alpha | Beta | Revised | Legacy => format!(
                "iifname \"br-lan\" oifname \"eth0\" ip saddr {} ip daddr 192.0.2.1",
                v["src_ip"][0].as_str()?
            ),
            _ => return None,
        };
        Some(format!(
            "{predicate} tcp dport {port} reject comment \"{name}\""
        ))
    }
}

fn rows(stage: u8) -> Option<&'static [Row]> {
    Some(match stage {
        0 | 60 => &[],
        58 => &[In],
        59 => &[Edited],
        61 => &[Alpha],
        62 => &[Alpha, Beta],
        63 => &[Beta, Alpha],
        64 => &[Beta, Revised],
        65 => &[Revised],
        66 => &[Web],
        67 => &[Web, Test],
        68 => &[Test, Web],
        69 => &[Test, New],
        70 => &[New],
        _ => return None,
    })
}

pub(super) fn package(code: u8) -> io::Result<&'static str> {
    match code {
        58..=65 | 71 | 72 => Ok("firewall"),
        66..=70 | 73 => Ok("port_forward"),
        _ => Err(invalid_input("unexpected rule action")),
    }
}

fn marker(package: &str) -> io::Result<&'static str> {
    match package {
        "firewall" => Ok("deny.progress"),
        "port_forward" => Ok("forward.progress"),
        _ => Err(invalid_input("unknown firewall profile")),
    }
}

fn progress(work: &Path, p: &str) -> io::Result<(u8, String)> {
    let path = work.join(marker(p)?);
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok((0, String::new())),
        Ok(m)
            if m.is_file()
                && m.uid() == 0
                && m.nlink() == 1
                && m.mode() & 0o077 == 0
                && m.len() < 4096 => {}
        _ => return Err(invalid_input("invalid firewall marker")),
    }
    let stored = fs::read_to_string(path)?;
    let (header, body) = stored
        .split_once('\n')
        .ok_or_else(|| invalid_data("missing progress"))?;
    let stage = header.parse::<u8>().map_err(invalid_data)?;
    if rows(stage).is_none() || package(stage)? != p {
        return Err(invalid_data("foreign rule stage"));
    }
    Ok((stage, body.into()))
}

fn matches_config(raw: &str, wanted: &[Row], p: &str) -> bool {
    let mut expected = Vec::new();
    let mut actual = Vec::new();
    let mut order = Vec::new();
    for row in wanted {
        let s = row.section();
        expected.push(format!("{s}={}", row.kind()));
        for (key, value, _) in row.options() {
            expected.push(format!("{s}.{key}='{value}'"));
        }
    }
    for line in raw.lines() {
        let Some(rest) = line.strip_prefix(&format!("{p}.")) else {
            return false;
        };
        let section = rest.split(['=', '.']).next().unwrap_or("");
        if section.starts_with("cl_trial_")
            || matches!(section, "lab" | "alpha" | "beta" | "test" | "web")
        {
            if !rest.split('=').next().unwrap_or("").contains('.') {
                order.push(line.split('=').next().unwrap_or("").to_owned());
            }
            actual.push(line.to_owned());
        } else if p == "port_forward" || line.contains("cl_trial_") {
            return false;
        }
    }
    actual.sort();
    expected.sort();
    actual == expected && order == wanted.iter().map(|x| x.section()).collect::<Vec<_>>()
}

const INCLUDES: [(&str, &str, &str); 8] = [
    ("@include[0]", "/etc/firewall.user", ""),
    ("nat6", "/etc/firewall.nat6", "reload=1"),
    ("portal_ttl", "/etc/firewall-portal.user", "reload=1"),
    (
        "dns_order",
        "/etc/firewall.dns_order",
        "type=script reload=1 enabled=1",
    ),
    ("security", "/etc/firewall.security", "type=script reload=1"),
    (
        "@include[5]",
        "/etc/netifyd/nftables-init",
        "enabled=1 type=script reload=1 fw4_compatible=1",
    ),
    ("glblock", "/usr/bin/gl_block.sh", "type=script reload=1"),
    ("@include[7]", "/etc/firewall.pf", "type=script reload=0"),
];

fn include_lines() -> Vec<String> {
    let mut lines = Vec::new();
    for (name, path, flags) in INCLUDES {
        lines.push(format!("firewall.{name}=include"));
        lines.push(format!("firewall.{name}.path='{path}'"));
        for flag in flags.split_whitespace() {
            let (k, v) = flag.split_once('=').unwrap();
            lines.push(format!("firewall.{name}.{k}='{v}'"));
        }
    }
    lines.sort();
    lines
}

fn known_includes(raw: &str) -> bool {
    let mut lines = Vec::new();
    for line in raw.lines() {
        let Some((key, value)) = line.split_once('=') else {
            return false;
        };
        let section = key
            .strip_prefix("firewall.")
            .unwrap_or("")
            .split('.')
            .next()
            .unwrap_or("");
        if value == "include"
            || key.ends_with(".path")
            || INCLUDES.iter().any(|(name, _, _)| section == *name)
        {
            lines.push(line.to_owned());
        }
    }
    lines.sort();
    lines == include_lines()
}

fn factory_includes() -> io::Result<bool> {
    for (_, path, _) in INCLUDES {
        let rom = format!("/rom{path}");
        match (fs::symlink_metadata(path), fs::symlink_metadata(&rom)) {
            (Err(a), Err(b))
                if a.kind() == io::ErrorKind::NotFound && b.kind() == io::ErrorKind::NotFound => {}
            (Ok(a), Ok(b))
                if a.is_file()
                    && b.is_file()
                    && a.uid() == 0
                    && a.gid() == 0
                    && a.mode() & 2 == 0
                    && a.len() == b.len()
                    && b.len() <= 65536 =>
            {
                if fs::read(path)? != fs::read(&rom)? {
                    return Ok(false);
                }
            }
            _ => return Ok(false),
        }
    }
    Ok(true)
}

#[test]
fn refuse_foreign_includes() {
    let config = include_lines().join("\n");
    assert!(known_includes(&config));
    let reload = "firewall.glblock.reload='1'";
    assert!(config.lines().any(|s| s == reload));
    assert!(!known_includes(
        &config.replace(reload, "firewall.glblock.reload='0'")
    ));
    assert!(!known_includes(&config.replace(&format!("{reload}\n"), "")));
    assert!(!known_includes(&format!(
        "{config}\nfirewall.extra=include"
    )));
    assert!(!known_includes(
        &config.replace("/etc/firewall.user", "/tmp/other")
    ));
    assert!(!known_includes(
        &config.replace("fw4_compatible='1'", "fw4_compatible='0'")
    ));
    assert!(!known_includes(&format!(
        "{config}\nfirewall.nat6.extra='1'"
    )));
    assert!(!known_includes(&format!(
        "{config}\nfirewall.extra.path='/tmp/other'"
    )));
}

fn checked_config(p: &str, wanted: &[Row]) -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", p])
        .output()?;
    if p == "firewall"
        && (!known_includes(std::str::from_utf8(&out.stdout).map_err(invalid_data)?)
            || !factory_includes()?)
    {
        return Ok(false);
    }
    // A retained table is read-only. Require the matching UCI row as well.
    let mut full = Vec::new();
    if p == "firewall" {
        let prior = table("cl_trial_deny")?;
        if !prior.is_empty() {
            let Some(legacy) = retained_rows(72, &prior) else {
                return Ok(false);
            };
            full.extend_from_slice(legacy);
        }
    }
    full.extend_from_slice(wanted);
    Ok(out.status.success()
        && out.stdout.len() < 32768
        && matches_config(
            std::str::from_utf8(&out.stdout).map_err(invalid_data)?,
            &full,
            p,
        ))
}

// One table outside fw4, with only interface-specific forward rejections.
// The firmware can also reconstruct the persistent UCI records on reboot.
fn kernel() -> io::Result<String> {
    table("cl_board_deny")
}

fn table(name: &str) -> io::Result<String> {
    let run = |args: &[&str]| -> io::Result<String> {
        let out = Command::new("/rom/usr/sbin/nft")
            .env_clear()
            .args(args)
            .output()?;
        if !out.status.success() || out.stdout.len() > 8192 {
            return Err(invalid_data("nft read failed"));
        }
        String::from_utf8(out.stdout).map_err(invalid_data)
    };
    if !run(&["list", "tables"])?
        .lines()
        .any(|s| s == format!("table inet {name}"))
    {
        return Ok(String::new());
    }
    run(&["list", "table", "inet", name])
}

fn input(program: &mut Command, body: &str) -> io::Result<()> {
    let mut child = program
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let result = child.stdin.take().unwrap().write_all(body.as_bytes());
    let status = child.wait()?;
    result?;
    if !status.success() {
        return Err(invalid_data("fixed ruleset edit failed"));
    }
    Ok(())
}

fn install(old: &str, after: &[Row]) -> io::Result<String> {
    let mut plan = String::new();
    if !old.is_empty() {
        plan.push_str("delete table inet cl_board_deny\n");
    }
    if !after.is_empty() {
        plan.push_str("create table inet cl_board_deny\nadd chain inet cl_board_deny filter_lab { type filter hook forward priority -5; }\n");
    }
    for row in after {
        let rule = row
            .nft()
            .ok_or_else(|| invalid_input("redirect not permitted"))?;
        plan.push_str(&format!("add rule inet cl_board_deny filter_lab {rule}\n"));
    }
    if kernel()? != old {
        return Err(invalid_data("foreign nft state"));
    }
    input(Command::new("/rom/usr/sbin/nft").args(["-f", "-"]), &plan)?;
    let actual = kernel()?;
    let names = actual
        .lines()
        .filter_map(|s| {
            s.split_once(" comment ")
                .map(|(_, name)| name.trim_matches('"'))
        })
        .collect::<Vec<_>>();
    let expected = after
        .iter()
        .map(|r| r.fields()["name"].as_str().unwrap().to_owned())
        .collect::<Vec<_>>();
    if names != expected
        || actual.matches(" reject").count() != after.len()
        || actual.is_empty() != after.is_empty()
    {
        return Err(invalid_data("deny readback failed"));
    }
    Ok(actual)
}

pub(super) fn edit(work: &Path, code: u8) -> io::Result<bool> {
    let p = package(code)?;
    let (stage, prior) = progress(work, p)?;
    let required = match code {
        58 | 66 => 0,
        59..=65 | 67..=70 => code - 1,
        _ => return Ok(false),
    };
    if stage != required
        || uci_live_get("network.lan.device")? != "br-lan"
        || uci_live_get("network.wan.device")? != "eth0"
        || uci_live_get("network.lan.ipaddr")? != "192.168.8.1"
        || uci_live_get("firewall.@defaults[0].forward")? != "REJECT"
    {
        return Ok(false);
    }
    let before = rows(stage).unwrap();
    let after = rows(code).unwrap();
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    match fs::symlink_metadata(delta.join(p)) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Ok(m) if m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() == 0 => (),
        _ => return Ok(false),
    }
    if p == "port_forward"
        && !checked_config(
            "firewall",
            rows(progress(work, "firewall")?.0)
                .ok_or_else(|| invalid_data("unknown rule stage"))?,
        )?
    {
        return Ok(false);
    }
    if !checked_config(p, before)? || (p == "firewall" && kernel()? != prior) {
        return Ok(false);
    }
    let mut changes = String::new();
    for r in before {
        changes.push_str(&format!("delete {}\n", r.section()));
    }
    for r in after {
        let s = r.section();
        changes.push_str(&format!("set {s}={}\n", r.kind()));
        for (k, v, list) in r.options() {
            let op = if list { "add_list" } else { "set" };
            changes.push_str(&format!("{op} {s}.{k}={v}\n"));
        }
    }
    changes.push_str(&format!("commit {p}\n"));
    input(
        Command::new("/sbin/uci")
            .args(["-q", "-t"])
            .arg(&delta)
            .arg("batch"),
        &changes,
    )?;
    if !checked_config(p, after)? {
        return Ok(false);
    }
    let actual = if p == "firewall" {
        install(&prior, after)?
    } else {
        String::new()
    };
    let temp = work.join("pending-rule-stage");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .mode(0o600)
        .create_new(true)
        .open(&temp)?;
    write!(file, "{code}\n{actual}")?;
    fs::rename(temp, work.join(marker(p)?))?;
    Ok(true)
}

// A previous trial may have left its final deny and disabled redirect.
// This branch does not recreate a progress marker or authorize an edit.
const RETAINED: &str = "table inet cl_trial_deny {
\tchain filter_lab {
\t\ttype filter hook forward priority filter - 5; policy accept;
\t\tiifname \"br-lan\" oifname \"eth0\" ip saddr 192.168.8.45 ip daddr 192.0.2.1 tcp dport 80 reject with icmp port-unreachable comment \"CLEdited\"
\t}
}
";

fn retained_rows(code: u8, actual: &str) -> Option<&'static [Row]> {
    match code {
        71 | 72 if actual == RETAINED => Some(&[Legacy]),
        _ => None,
    }
}

#[test]
fn retained_deny_requires_exact_chain() {
    assert_eq!(retained_rows(72, RETAINED), Some(&[Legacy][..]));
    assert!(retained_rows(73, RETAINED).is_none());
    assert!(retained_rows(71, &RETAINED.replace("reject", "accept")).is_none());
    assert!(retained_rows(72, &RETAINED.replace(".45", ".46")).is_none());
    assert!(retained_rows(72, &format!("{RETAINED}unexpected")).is_none());
}

pub(super) fn read(work: &Path, code: u8) -> io::Result<Option<Value>> {
    let p = package(code)?;
    let (stage, prior) = progress(work, p)?;
    if stage == 0 && code == 73 && edge::retained_redirect()? {
        let mut entry = New.fields();
        entry["id"] = json!("cl_trial_web");
        return Ok(Some(json!({"trial_rules":[entry],"count":1})));
    }
    let list = if stage == 0 && p == "firewall" && checked_config(p, &[Revised])? {
        let expected = RETAINED
            .replace("cl_trial_deny", "cl_board_deny")
            .replace("CLEdited", "Edited");
        if kernel()? != expected {
            return Ok(None);
        }
        &[Revised][..]
    } else {
        let current = rows(stage).ok_or_else(|| invalid_input("invalid rule stage"))?;
        if !checked_config(p, current)? || (p == "firewall" && kernel()? != prior) {
            return Ok(None);
        }
        current
    };
    let legacy = if code == 72 && table("cl_trial_deny")? == RETAINED {
        Some(Legacy.fields())
    } else {
        None
    };
    let entries = list
        .iter()
        .filter(|r| {
            matches!(
                (code, **r),
                (71, In | Edited) | (72, Alpha | Beta | Revised | Legacy) | (73, Web | Test | New)
            )
        })
        .map(|r| r.fields())
        .collect::<Vec<_>>();
    Ok(Some(
        json!({"trial_rules":entries,"count":entries.len(),"retained":legacy}),
    ))
}

#[test]
fn fixed_deny_only() {
    for code in 58..=70 {
        for r in rows(code).unwrap() {
            if code >= 66 {
                assert_eq!(r.fields()["enabled"], false);
                assert!(r.nft().is_none());
            } else {
                assert!(r.nft().unwrap().contains(" reject "));
                assert_eq!(r.fields()["target"], "REJECT");
            }
            assert_eq!(package(code).unwrap(), r.package());
        }
    }
    assert!(!matches_config(
        "firewall.cl_trial_lab=rule",
        &[],
        "firewall"
    ));
    assert!(!matches_config(
        "port_forward.other=redirect",
        &[],
        "port_forward"
    ));
    assert!(!matches_config(
        "firewall.cl_trial_beta=rule",
        &[Alpha, Beta],
        "firewall"
    ));
    for name in ["lab", "alpha", "beta", "test", "web"] {
        assert!(!matches_config(
            &format!("firewall.{name}=rule"),
            &[],
            "firewall"
        ));
    }
    for stage in 58..=70 {
        assert!(!rows(stage).unwrap().contains(&Legacy));
    }
    assert!(rows(71).is_none());
}
