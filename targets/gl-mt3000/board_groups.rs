//! Empty display groups only. Never import profiles, read keys into a reply,
//! configure a tunnel, or use a browser value as a UCI path or argument.
use super::*;
use std::os::unix::fs::OpenOptionsExt;

struct Folder {
    package: &'static str,
    section: &'static str,
    id: u32,
    marker: &'static str,
}

const OPEN: Folder = Folder {
    package: "ovpnclient",
    section: "ovpnclient.cannotlah_lab",
    id: 24621,
    marker: "created-ovpn",
};
const WG: Folder = Folder {
    package: "wireguard",
    section: "wireguard.group_4621",
    id: 4621,
    marker: "created-wg",
};

fn folder(code: u8) -> Option<&'static Folder> {
    match code {
        2 | 52..=54 => Some(&OPEN),
        3 | 55..=57 => Some(&WG),
        _ => None,
    }
}

pub(super) fn package(code: u8) -> Option<&'static str> {
    folder(code).map(|f| f.package)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum State {
    Absent,
    Lab,
    Changed,
}

impl Folder {
    fn fields(&self, name: &str) -> Vec<String> {
        let s = self.section;
        let mut fields = vec![
            format!("{s}=groups"),
            format!("{s}.group_type=2"),
            format!("{s}.group_name={name}"),
        ];
        if self.package == "ovpnclient" {
            fields.push(format!("{s}.group_id={}", self.id));
        }
        fields
    }

    fn parse(&self, config: &str) -> Option<State> {
        let mut found = Vec::new();
        let id = self.id.to_string();
        for line in config.lines() {
            let (key, value) = line.split_once('=')?;
            if key == self.section
                || key
                    .strip_prefix(self.section)
                    .is_some_and(|v| v.starts_with('.'))
            {
                let value = if value == "groups" {
                    value
                } else {
                    value.strip_prefix('\'')?.strip_suffix('\'')?
                };
                found.push(format!("{key}={value}"));
            } else if line.contains(&id)
                || (key.ends_with(".group_name") && matches!(value, "'Lab'" | "'Changed'"))
                || (key.matches('.').count() == 1
                    && !matches!(value, "providers" | "groups" | "proxy"))
            {
                return None;
            }
        }
        if found.is_empty() {
            return Some(State::Absent);
        }
        found.sort();
        for (name, state) in [("Lab", State::Lab), ("Changed", State::Changed)] {
            let mut expected = self.fields(name);
            expected.sort();
            if found == expected {
                return Some(state);
            }
        }
        None
    }

    fn current(&self) -> io::Result<State> {
        let out = Command::new("/sbin/uci")
            .env_clear()
            .args(["-q", "show", self.package])
            .output()?;
        if !out.status.success() || out.stdout.len() > 16384 {
            return Err(invalid_input("profile group read failed"));
        }
        self.parse(std::str::from_utf8(&out.stdout).map_err(invalid_data)?)
            .ok_or_else(|| invalid_input("profile group collision or reference"))
    }
}

fn created(work: &Path, f: &Folder) -> io::Result<bool> {
    match fs::symlink_metadata(work.join(f.marker)) {
        Ok(m)
            if m.is_file()
                && m.uid() == 0
                && m.mode() & 0o777 == 0o600
                && m.nlink() == 1
                && m.len() == 0 =>
        {
            Ok(true)
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(false),
        _ => Err(invalid_data("invalid group creation marker")),
    }
}

pub(super) fn list(work: &Path, snapshot: &Value, code: u8) -> io::Result<Option<Value>> {
    let f = folder(code).ok_or_else(|| invalid_input("invalid group read"))?;
    let Some(mut reply) = project(snapshot, code, 0) else {
        return Ok(None);
    };
    let groups = &mut reply["groups"];
    if groups.as_object().is_some_and(|m| m.is_empty()) {
        *groups = json!([])
    }
    let entries = groups
        .as_array_mut()
        .ok_or_else(|| invalid_data("invalid group list"))?;
    if created(work, f)? {
        let name = match f.current()? {
            State::Absent => return Err(invalid_data("missing trial group")),
            State::Lab => "Lab",
            State::Changed => "Changed",
        };
        entries.push(json!({"group_id":f.id,"group_name":name,"group_type":2}));
    }
    Ok(Some(reply))
}

fn revoke_before_removal(work: &Path, f: &Folder, after: State) -> io::Result<()> {
    if after == State::Absent {
        // Fail closed even if UCI commits but the subsequent read fails.
        fs::remove_file(work.join(f.marker))?;
    }
    Ok(())
}

pub(super) fn edit(work: &Path, code: u8) -> io::Result<bool> {
    let Some(f) = folder(code) else {
        return Ok(false);
    };
    let (before, after) = match code {
        52 | 55 => (State::Absent, State::Lab),
        53 | 56 => (State::Lab, State::Changed),
        54 | 57 => (State::Changed, State::Absent),
        _ => return Ok(false),
    };
    let delta = work.join("uci-delta");
    root_owned_dir(&delta)?;
    if uci_live_get("route_policy.global.enabled")? != "0"
        || created(work, f)? != (before != State::Absent)
        || f.current()? != before
    {
        return Ok(false);
    }
    let staged = delta.join(f.package);
    match fs::symlink_metadata(staged) {
        Err(e) if e.kind() == io::ErrorKind::NotFound => (),
        Ok(m) if m.is_file() && m.uid() == 0 && m.len() == 0 && m.nlink() == 1 => (),
        _ => return Ok(false),
    }
    let run = |verb: &str, value: &str| -> io::Result<()> {
        let ok = Command::new("/sbin/uci")
            .env_clear()
            .args(["-q", "-t"])
            .arg(&delta)
            .args([verb, value])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status()?;
        if !ok.success() {
            return Err(io::Error::other("group edit failed"));
        }
        Ok(())
    };
    match after {
        State::Lab => {
            for field in f.fields("Lab") {
                run("set", &field)?;
            }
        }
        State::Changed => run("set", &format!("{}.group_name=Changed", f.section))?,
        State::Absent => run("delete", f.section)?,
    }
    if f.current()? != before {
        return Ok(false);
    }
    revoke_before_removal(work, f, after)?;
    run("commit", f.package)?;
    if f.current()? != after {
        return Ok(false);
    }
    if after == State::Lab {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(work.join(f.marker))?;
    }
    Ok(true)
}

#[test]
fn refuse_nonempty_or_unrelated_groups() {
    for f in [&OPEN, &WG] {
        let group = f
            .fields("Lab")
            .iter()
            .map(|s| {
                let (k, v) = s.split_once('=').unwrap();
                if v == "groups" {
                    s.clone()
                } else {
                    format!("{k}='{v}'")
                }
            })
            .collect::<Vec<_>>()
            .join("\n");
        assert_eq!(f.parse(&group), Some(State::Lab));
        assert_eq!(
            f.parse(&group.replace("Lab", "Changed")),
            Some(State::Changed)
        );
        assert_eq!(f.parse(&group.replace("Lab", "existing")), None);
        assert_eq!(f.parse(&format!("{group}\n{}.extra='1'", f.section)), None);
        assert_eq!(
            f.parse(&format!("{group}\nx.other.group_id='{}'", f.id)),
            None
        );
        assert_eq!(f.parse(&format!("{group}\nx.extra=peers")), None);
        assert_eq!(f.parse("x.extra.group_name='Lab'"), None);
    }
    assert!(package(58).is_none());
}

#[test]
fn group_removal_revokes_ownership_and_reads_empty_lists() {
    use std::os::unix::fs::DirBuilderExt;
    let work = env::temp_dir().join(format!("board-group-test-{}", std::process::id()));
    fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
    let snapshot = json!({"ovpn-client.get_group_list":{"groups":{}},"wg-client.get_group_list":{"groups":[]}});
    for (code, f) in [(2, &OPEN), (3, &WG)] {
        let marker = work.join(f.marker);
        fs::File::create_new(&marker).unwrap();
        revoke_before_removal(&work, f, State::Changed).unwrap();
        assert!(marker.is_file());
        revoke_before_removal(&work, f, State::Absent).unwrap();
        assert!(!created(&work, f).unwrap());
        assert!(revoke_before_removal(&work, f, State::Absent).is_err());
        assert_eq!(
            list(&work, &snapshot, code).unwrap(),
            Some(json!({"groups":[]}))
        );
    }
    fs::remove_dir(work).unwrap();
}
