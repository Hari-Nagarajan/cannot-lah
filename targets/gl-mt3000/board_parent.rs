//! A single synthetic client, with a fixed drop or separately selected category rule.
//! Neither a command nor a UCI value comes from a browser string.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

const BASE: &str = "parental_control_v2.global=global
parental_control_v2.global.enable='0'
parental_control_v2.global.init='1'
parental_control_v2.global.drop_anonymous='0'
parental_control_v2.global.auto_update='0'
parental_control_v2.global.log_level='2'
parental_control_v2.global.src_dev='br-lan' 'br-guest' 'br-iot'
parental_control_v2.drop=rule
parental_control_v2.drop.name='drop_all'
parental_control_v2.drop.action='DROP'
parental_control_v2.accept=rule
parental_control_v2.accept.name='accept_all'
parental_control_v2.accept.action='ACCEPT'
";
const GROUP: &str = "parental_control_v2.group1234567=group
parental_control_v2.group1234567.name='Test'
parental_control_v2.group1234567.enabled='1'
parental_control_v2.group1234567.schedules_enabled='0'
parental_control_v2.group1234567.schedules_days='everyday'
parental_control_v2.group1234567.macs='02:11:22:33:44:55'
parental_control_v2.group1234567.default_rule='drop'
";

const RULE: &str = "parental_control_v2.rule1234567=rule
parental_control_v2.rule1234567.manual='1'
parental_control_v2.rule1234567.action='POLICY_DROP'
parental_control_v2.rule1234567.category='gambling'
";
const OUTPUT: &str = "/tmp/rule1234567.conf";

fn expected(stage: u8) -> io::Result<String> {
    let enabled = BASE.replace(".enable='0'", ".enable='1'");
    let active = enabled.replace(".init='1'", ".init='0'");
    match stage {
        0 => Ok(BASE.into()),
        91 => Ok(enabled),
        92 => Ok(active + GROUP),
        93 => Ok(active + &GROUP.replace("'Test'", "'Edited'")),
        94 => Ok(active),
        128 => Ok(active + &GROUP.replace("'drop'", "'rule1234567'") + RULE),
        129 => Ok(expected(128)?.replace("'Test'", "'Edited'")),
        _ => Err(invalid_input("unknown parental control stage")),
    }
}

fn checked(stage: u8) -> io::Result<bool> {
    let out = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "show", "parental_control_v2"])
        .output()?;
    Ok(out.status.success() && out.stdout == expected(stage)?.as_bytes())
}

fn factory() -> io::Result<bool> {
    for file in [
        "/usr/bin/clean_client_conntrack",
        "/usr/share/libubox/jshn.sh",
        "/lib/functions.sh",
        "/lib/functions/parental_control.sh",
        "/etc/rc.common",
        "/lib/functions/procd.sh",
        "/etc/apps.conf",
        "/etc/categories.json",
        "/lib/modules/6.6.110/parental_control.ko",
        "/etc/config/parental_control_apps",
        "/etc/init.d/parental_control",
        "/usr/bin/apps_domain_list.lua",
        "/usr/bin/pc_schedule",
    ] {
        let m = fs::symlink_metadata(file)?;
        if !m.is_file()
            || m.uid() != 0
            || m.gid() != 0
            || m.mode() & 2 != 0
            || m.len() > 16 * 1024 * 1024
            || fs::read(file)? != fs::read(format!("/rom{file}"))?
        {
            return Ok(false);
        }
    }
    Ok(true)
}

fn stage(work: &Path) -> io::Result<u8> {
    let path = work.join("parent.progress");
    match fs::symlink_metadata(&path) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(0),
        Ok(m)
            if m.is_file()
                && m.uid() == 0
                && m.mode() & 0o077 == 0
                && m.nlink() == 1
                && m.len() == 1 => {}
        _ => return Err(invalid_data("foreign parental marker")),
    }
    let step = fs::read(path)?[0];
    if !matches!(step, 91..=94 | 128 | 129) {
        return Err(invalid_data("bad parental stage"));
    }
    Ok(step)
}

const GROUP_HEADER: &str = "ID\tRule_ID\tMACs";
const RULE_HEADER: &str = "ID\tAction\tRefer_count\tAPPs";
const BLACKLIST_HEADER: &str = "Black List:\nID\tName\tProto\tSport\tDport\tHost_url\tRequest_url\tDataDictionary\n=======================================================\n";
fn base_rules() -> String {
    format!(
        "{RULE_HEADER}\naccept\t1\t0\t[ ]\n{BLACKLIST_HEADER}\ndrop\t0\t0\t[ ]\n{BLACKLIST_HEADER}\n"
    )
}

fn category_empty(groups: &str, rules: &str) -> bool {
    groups.trim_end() == GROUP_HEADER && rules == base_rules()
}

const ACTIVE_GROUP: &str = "group1234567\trule1234567\t[ 02:11:22:33:44:55 ]";
const RULE_ROW: &str = "rule1234567\t2\t1\t[ ]";
const SEPARATOR: &str = "=======================================================\n";
fn category_loaded(groups: &str, rules: &str, output: &Value) -> bool {
    if groups != format!("{GROUP_HEADER}\n{ACTIVE_GROUP}\n") {
        return false;
    }
    let Some(entries) = output["data"]["rules"][0]["blacklist"].as_array() else {
        return false;
    };
    if entries.is_empty()
        || entries.len() > 4096
        || *output
            != json!({"op":1,"data":{"rules":[{"id":"rule1234567","action":2,"blacklist":entries}]}})
    {
        return false;
    }
    let mut pending = std::collections::BTreeSet::new();
    for entry in entries {
        let Some(domain) = entry
            .as_str()
            .and_then(|s| s.strip_prefix("tcp;;;"))
            .and_then(|s| s.strip_suffix(";;"))
        else {
            return false;
        };
        if domain.is_empty()
            || domain.len() > 253
            || !domain.bytes().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'-' | b'_')
            })
            || !pending.insert(domain)
        {
            return false;
        }
    }
    // The kernel prints the domain list before the two built-in rules.
    // Its rows have a signed sentinel and an empty sixth field.
    let Some(header) = BLACKLIST_HEADER.strip_suffix(SEPARATOR) else {
        return false;
    };
    let base = base_rules();
    let Some(tail) = base.strip_prefix(&format!("{RULE_HEADER}\n")) else {
        return false;
    };
    let Some(rows) = rules
        .strip_prefix(&format!("{RULE_HEADER}\n{RULE_ROW}\n{header}"))
        .and_then(|block| block.strip_suffix(&format!("{SEPARATOR}\n{tail}")))
    else {
        return false;
    };
    for row in rows.lines() {
        let Some(domain) = row
            .strip_prefix("-1\tdomain_list\t0\t0\t")
            .and_then(|r| r.strip_suffix('\t'))
        else {
            return false;
        };
        if !pending.remove(domain) {
            return false;
        }
    }
    pending.is_empty()
}

fn reserve_outputs(paths: &[&Path]) -> io::Result<()> {
    let mut created: Vec<(&Path, fs::File)> = Vec::new();
    for path in paths {
        match fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
        {
            Ok(file) => created.push((path, file)),
            Err(e) => {
                for (name, file) in created {
                    let ours = file.metadata()?;
                    let current = fs::symlink_metadata(name)?;
                    if ours.dev() == current.dev()
                        && ours.ino() == current.ino()
                        && current.len() == 0
                    {
                        fs::remove_file(name)?;
                    }
                }
                return Err(e);
            }
        }
    }
    Ok(())
}

fn category_output() -> io::Result<bool> {
    let m = fs::symlink_metadata(OUTPUT)?;
    Ok(m.is_file()
        && m.uid() == 0
        && m.nlink() == 1
        && m.mode() & 0o077 == 0
        && m.len() > 0
        && m.len() <= 16 * 1024 * 1024)
}

fn running(step: u8) -> io::Result<bool> {
    let out = Command::new("/rom/bin/ubus")
        .env_clear()
        .args([
            "-S",
            "call",
            "service",
            "list",
            r#"{"name":"parental_control"}"#,
        ])
        .output()?;
    if !out.status.success() || out.stdout.len() > 8192 {
        return Ok(false);
    }
    let service: Value = serde_json::from_slice(&out.stdout)?;
    let instance = &service["parental_control"]["instances"]["instance1"];
    let proc = Path::new("/proc/parental-control/group");
    if step == 0 {
        return Ok(service == json!({"parental_control":{}})
            && !proc.try_exists()?
            && !Path::new("/sys/module/parental_control").try_exists()?);
    }
    if instance["running"] != true
        || instance["command"] != json!(["/usr/bin/pc_schedule"])
        || !proc.try_exists()?
    {
        return Ok(false);
    }
    let table = fs::read_to_string(proc)?;
    if step == 94 {
        return Ok(category_empty(
            &table,
            &fs::read_to_string("/proc/parental-control/rule")?,
        ));
    }
    if matches!(step, 128 | 129) {
        return Ok(category_output()?
            && category_loaded(
                &table,
                &fs::read_to_string("/proc/parental-control/rule")?,
                &serde_json::from_slice(&fs::read(OUTPUT)?)?,
            ));
    }
    Ok(table.contains("group1234567") == matches!(step, 92 | 93))
}

pub(super) fn read(work: &Path) -> io::Result<Value> {
    let step = stage(work)?;
    // A later read-only trial can recognize the exact empty post-test profile.
    // Never infer ownership or edit permissions from this read.
    let step = if step == 0 && checked(94)? { 94 } else { step };
    if !checked(step)? || !running(step)? {
        return Err(invalid_data("unconfirmed parental state"));
    }
    let groups = if matches!(step, 128 | 129) {
        json!([{"apps":[],"blacklist":[],"category":["gambling"],"enabled":true,"id":"group1234567","macs":["02:11:22:33:44:55"],"name":if step==128{"Test"}else{"Edited"},"schedules_days":"everyday","schedules_enabled":false}])
    } else if matches!(step, 92 | 93) {
        json!([{"name":if step==92{"Test"}else{"Edited"},"id":"group1234567","macs":["02:11:22:33:44:55"],"enabled":true,"default_rule":"drop"}])
    } else {
        json!([])
    };
    Ok(
        json!({"enable":step!=0,"init":matches!(step,0|91),"groups":groups,"count":if matches!(step,92|93|128|129){1}else{0}}),
    )
}

fn batch(code: u8) -> io::Result<&'static str> {
    match code {
        91 => Ok("set parental_control_v2.global.enable=1\n"),
        92 => Ok("set parental_control_v2.global.init=0
set parental_control_v2.group1234567=group
set parental_control_v2.group1234567.name=Test
set parental_control_v2.group1234567.enabled=1
set parental_control_v2.group1234567.schedules_enabled=0
set parental_control_v2.group1234567.schedules_days=everyday
add_list parental_control_v2.group1234567.macs=02:11:22:33:44:55
set parental_control_v2.group1234567.default_rule=drop
"),
        128 => Ok("set parental_control_v2.group1234567=group
set parental_control_v2.group1234567.name=Test
set parental_control_v2.group1234567.enabled=1
set parental_control_v2.group1234567.schedules_enabled=0
set parental_control_v2.group1234567.schedules_days=everyday
add_list parental_control_v2.group1234567.macs=02:11:22:33:44:55
set parental_control_v2.group1234567.default_rule=rule1234567
set parental_control_v2.rule1234567=rule
set parental_control_v2.rule1234567.manual=1
set parental_control_v2.rule1234567.action=POLICY_DROP
add_list parental_control_v2.rule1234567.category=gambling
"),
        93 | 129 => Ok("set parental_control_v2.group1234567.name=Edited\n"),
        94 => Ok("delete parental_control_v2.group1234567\n"),
        _ => Err(invalid_input("unknown parental edit")),
    }
}

fn prior_stage(category: bool, prev: u8, code: u8) -> Option<u8> {
    match (category, prev, code) {
        (true, 0, 128) => Some(94),
        (true, 128, 129) => Some(128),
        (false, 0, 91) | (false, 91, 92) | (false, 92, 93) | (false, 93, 94) => Some(prev),
        _ => None,
    }
}

pub(super) fn preflight(work: &Path, code: u8) -> io::Result<bool> {
    let Some(prev) = prior_stage(true, stage(work)?, code) else {
        return Ok(false);
    };
    if code == 128 {
        for name in [OUTPUT, "/tmp/apps.conf", "/tmp/blacklist.conf"] {
            if !matches!(fs::symlink_metadata(name),Err(e) if e.kind()==io::ErrorKind::NotFound) {
                return Ok(false);
            }
        }
    }
    Ok(checked(prev)? && running(prev)? && factory()?)
}

pub(super) fn edit(work: &Path, code: u8) -> io::Result<bool> {
    let category = env::var("CANNOTLAH_CATEGORY").as_deref() == Ok("1");
    let Some(prev) = prior_stage(category, stage(work)?, code) else {
        return Ok(false);
    };
    if (category && env::var("CANNOTLAH_INACTIVE_VPN").as_deref() != Ok("none"))
        || !checked(prev)?
        || !factory()?
        || !running(prev)?
    {
        return Ok(false);
    }
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    match fs::symlink_metadata(delta.join("parental_control_v2")) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Ok(m) if m.is_file() && m.uid() == 0 && m.nlink() == 1 && m.len() == 0 => (),
        _ => return Ok(false),
    }
    if code == 128 {
        let tmp = fs::symlink_metadata("/tmp")?;
        if !tmp.is_dir() || tmp.uid() != 0 || tmp.mode() & 0o1000 == 0 {
            return Ok(false);
        }
        // Reserve the factory generator's fixed outputs in the sticky directory.
        // Existing names, including dangling links, stop the trial.
        reserve_outputs(&[
            Path::new(OUTPUT),
            Path::new("/tmp/apps.conf"),
            Path::new("/tmp/blacklist.conf"),
        ])?;
    }
    let mut child = Command::new("/sbin/uci")
        .env_clear()
        .args(["-q", "-t"])
        .arg(delta)
        .arg("batch")
        .stdin(Stdio::piped())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()?;
    let result = child
        .stdin
        .take()
        .unwrap()
        .write_all(format!("{}commit parental_control_v2\n", batch(code)?).as_bytes());
    let status = child.wait()?;
    result?;
    if !status.success() || !checked(code)? {
        return Ok(false);
    }
    let pending = work.join("parent.pending");
    let mut marker = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&pending)?;
    marker.write_all(&[code])?;
    drop(marker);
    fs::rename(pending, work.join("parent.progress"))?;
    if !matches!(code, 93 | 129) {
        factory_action(if code == 128 { 92 } else { code })?
    }
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(100));
        if running(code)? {
            return checked(code);
        }
    }
    Ok(false)
}

#[test]
fn closed_group_transitions() {
    assert!(batch(90).is_err() && batch(95).is_err());
    assert!(expected(91).unwrap().contains(".enable='1'"));
    assert_eq!(
        expected(92).unwrap().replace("'Test'", "'Edited'"),
        expected(93).unwrap()
    );
    assert!(expected(93).unwrap().contains("default_rule='drop'"));
    assert!(!expected(94).unwrap().contains("group1234567"));
    assert_eq!(
        batch(94).unwrap(),
        "delete parental_control_v2.group1234567\n"
    );
}

#[test]
fn category_requires_selection_and_own_group() {
    assert_eq!(prior_stage(true, 0, 128), Some(94));
    assert_eq!(prior_stage(true, 128, 129), Some(128));
    for (previous, code) in [(0, 128), (128, 129)] {
        assert_eq!(prior_stage(false, previous, code), None);
    }
    for (previous, code) in [
        (0, 129),
        (128, 128),
        (128, 94),
        (93, 94),
        (0, 91),
        (129, 129),
    ] {
        assert_eq!(prior_stage(true, previous, code), None);
    }
    assert!(batch(128).unwrap().contains("category=gambling"));
    assert_eq!(batch(129).unwrap(), batch(93).unwrap());
    assert!(expected(129).unwrap().ends_with(RULE));
    let empty = format!("{GROUP_HEADER}\n\n");
    let base = base_rules();
    assert!(category_empty(&empty, &base));
    assert!(!category_empty(&format!("{empty}foreign"), &base));
    assert!(!category_empty(&empty, &format!("{base}foreign")));
    let g = format!("{GROUP_HEADER}\n{ACTIVE_GROUP}\n");
    let header = BLACKLIST_HEADER.strip_suffix(SEPARATOR).unwrap();
    let tail = base.strip_prefix(&format!("{RULE_HEADER}\n")).unwrap();
    let first = "-1\tdomain_list\t0\t0\tone.invalid\t\n";
    let second = "-1\tdomain_list\t0\t0\ttwo.invalid\t\n";
    let r = format!("{RULE_HEADER}\n{RULE_ROW}\n{header}{second}{first}{SEPARATOR}\n{tail}");
    let output = json!({"op":1,"data":{"rules":[{"id":"rule1234567","action":2,"blacklist":["tcp;;;one.invalid;;","tcp;;;two.invalid;;"]}]}});
    assert!(category_loaded(&g, &r, &output));
    for bad in [
        r.replace(first, ""),
        r.replace(first, second),
        r.replace("one.invalid", "other.invalid"),
        r.replace("-1\t", "1\t"),
        r.replace(RULE_ROW, "rule1234567\t1\t1\t[ ]"),
        format!("{r}{RULE_ROW}"),
        format!("{r}foreign"),
        r.replace("drop\t0", "drop\t1"),
    ] {
        assert!(!category_loaded(&g, &bad, &output));
    }
    for bad in [
        g.replace(":55", ":55,02:11:22:33:44:66"),
        g.replace(":55", ":66"),
        format!("{g}other"),
    ] {
        assert!(!category_loaded(&bad, &r, &output));
    }
    let mut extra = output.clone();
    extra["data"]["rules"][0]["app"] = json!(true);
    assert!(!category_loaded(&g, &r, &extra));
    let mut duplicate = output;
    duplicate["data"]["rules"][0]["blacklist"][1] = json!("tcp;;;one.invalid;;");
    assert!(!category_loaded(&g, &r, &duplicate));
}

#[test]
fn reservation_conflict_preserves_foreign_file() {
    let dir = env::temp_dir().join(format!("category-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let a = dir.join("a");
    let b = dir.join("b");
    fs::write(&b, "foreign").unwrap();
    assert!(reserve_outputs(&[&a, &b]).is_err());
    assert!(!a.exists());
    assert_eq!(fs::read(&b).unwrap(), b"foreign");
    fs::remove_file(b).unwrap();
    fs::remove_dir(dir).unwrap();
}
