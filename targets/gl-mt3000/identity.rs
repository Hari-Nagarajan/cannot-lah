//! Short-lived service bindings for the Beryl attribution trial.
use std::fs;
use std::io::{self, Read};
use std::os::unix::fs::MetadataExt;

#[derive(Debug, PartialEq)]
pub struct Binding {
    pub service: String,
    pub instance: String,
    pub id: u64,
    pub pid: u32,
    pub start_ticks: u64,
}

// Only the exact procd service layout is evidence. Never guess by PID,
// executable name, a parent path prefix, or an inherited service name.
fn instance_path(input: &str) -> Option<(&str, &str)> {
    let path = input
        .strip_suffix('\n')
        .unwrap_or(input)
        .strip_prefix("0::/services/")?;
    let (service, instance) = path.split_once('/')?;
    for label in [service, instance] {
        if !(1..=64).contains(&label.len())
            || !label.as_bytes()[0].is_ascii_alphanumeric()
            || !label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
        {
            return None;
        }
    }
    Some((service, instance))
}

fn start_ticks(stat: &str) -> Option<u64> {
    // comm may contain spaces or parentheses. Field 3 follows its final ')'.
    stat.rsplit_once(") ")?
        .1
        .split_ascii_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn read(path: &str) -> io::Result<String> {
    let mut text = String::new();
    fs::File::open(path)?.take(8193).read_to_string(&mut text)?;
    if text.len() > 8192 {
        return Err(io::Error::other("metadata exceeds trial limit"));
    }
    Ok(text)
}

impl Binding {
    pub fn snapshot(pid: u32) -> io::Result<Self> {
        let stat = format!("/proc/{pid}/stat");
        let group = format!("/proc/{pid}/cgroup");
        let ticks =
            start_ticks(&read(&stat)?).ok_or_else(|| io::Error::other("missing process start"))?;
        let membership = read(&group)?;
        let (service, instance) = instance_path(&membership)
            .ok_or_else(|| io::Error::other("unrecognized service scope"))?;
        let dir = format!("/sys/fs/cgroup/services/{service}/{instance}");
        let id = fs::metadata(&dir)?.ino();
        let procs = read(&format!("{dir}/cgroup.procs"))?;
        if !procs.lines().any(|s| s.parse() == Ok(pid))
            || start_ticks(&read(&stat)?) != Some(ticks)
            || read(&group)? != membership
            || fs::metadata(&dir)?.ino() != id
            || id == 0
        {
            return Err(io::Error::other("unstable task or cgroup membership"));
        }
        Ok(Self {
            service: service.into(),
            instance: instance.into(),
            id,
            pid,
            start_ticks: ticks,
        })
    }

    pub fn matches(&self, subject: u32, event_group: u64) -> bool {
        self.pid == subject && self.id != 0 && self.id == event_group
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn only_unambiguous_paths() {
        assert_eq!(
            instance_path("0::/services/dropbear/instance1\n"),
            Some(("dropbear", "instance1"))
        );
        for s in [
            "0::/",
            "0::/services/dnsmasq",
            "0::/services/../a",
            "0::/services/dnsmasq/../../z",
            "0::/services/a/b/c",
            "1::/services/a/b",
            "0::/services/a/b\n0::/services/c/d",
        ] {
            assert_eq!(instance_path(s), None);
        }
    }
    #[test]
    fn start_time_handles_parentheses() {
        let stat = format!("200 (child ) task) S {}12345 777", "0 ".repeat(18));
        assert_eq!(start_ticks(&stat), Some(12345));
        assert_eq!(start_ticks("1 (broken) S 1"), None);
    }
    #[test]
    fn mismatched_membership_is_not_attributed() {
        let binding = Binding {
            service: "dropbear".into(),
            instance: "instance1".into(),
            id: 310,
            pid: 32,
            start_ticks: 23,
        };
        assert!(binding.matches(32, 310));
        assert!(!binding.matches(33, 310));
        assert!(!binding.matches(32, 0));
        assert!(!binding.matches(32, 282));
    }
}
