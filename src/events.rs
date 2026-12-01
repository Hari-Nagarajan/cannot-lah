use serde::{Deserialize, Deserializer, Serialize};
use std::io::{BufRead, Read};

pub const MAX_EVENTS: usize = 4096;
const MAX_LINE: usize = 4096;

#[derive(Deserialize, Serialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Event {
    schema_version: u8,
    pub device_id: String,
    pub session_id: String,
    pub event_id: String,
    pub monotonic_ns: u64,
    pub category: String,
    // Require an explicit null when the process is unavailable.
    #[serde(deserialize_with = "Option::deserialize")]
    pub process: Option<String>,
    #[serde(
        default,
        deserialize_with = "label",
        skip_serializing_if = "Option::is_none"
    )]
    pub subject_process: Option<String>,
    pub source: String,
    pub outcome: String,
    pub coverage: String,
    #[serde(
        default,
        deserialize_with = "label",
        skip_serializing_if = "Option::is_none"
    )]
    pub firmware: Option<String>,
    #[serde(
        default,
        deserialize_with = "label",
        skip_serializing_if = "Option::is_none"
    )]
    pub role_id: Option<String>,
    #[serde(
        default,
        deserialize_with = "label",
        skip_serializing_if = "Option::is_none"
    )]
    pub resource_class: Option<String>,
    #[serde(
        default,
        deserialize_with = "wall_time",
        skip_serializing_if = "Option::is_none"
    )]
    wall_unix_ms: Option<u64>,
}

fn label<'de, D: Deserializer<'de>>(d: D) -> Result<Option<String>, D::Error> {
    String::deserialize(d).map(Some)
}

fn wall_time<'de, D: Deserializer<'de>>(d: D) -> Result<Option<u64>, D::Error> {
    u64::deserialize(d).map(Some)
}

pub fn identifier(s: &str) -> bool {
    (1..=64).contains(&s.len())
        && s.as_bytes()[0].is_ascii_alphanumeric()
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}

pub fn process_id(s: &str) -> bool {
    let Some((pid, ticks)) = s.split_once(':') else {
        return false;
    };
    (1..=10).contains(&pid.len())
        && !pid.starts_with('0')
        && (1..=20).contains(&ticks.len())
        && pid.bytes().chain(ticks.bytes()).all(|b| b.is_ascii_digit())
}

impl Event {
    pub fn identity(&self) -> (String, String, String) {
        (
            self.device_id.clone(),
            self.session_id.clone(),
            self.event_id.clone(),
        )
    }

    fn fixture(&self) -> bool {
        self.source == "fixture" && self.subject_process.is_none()
    }

    pub fn pilot(&self) -> bool {
        self.schema_version == 3
            && self.source == "sched_tracepoint"
            && self.device_id == "beryl-lab"
            && self.firmware.as_deref() == Some("4.9.0-op24")
            && self.category == "process_lifecycle"
            && self.outcome == "completed"
            && self.process.as_deref().is_some_and(process_id)
            && self.subject_process.as_deref().is_some_and(process_id)
            && matches!(
                (self.role_id.as_deref(), self.coverage.as_str()),
                (Some("dropbear" | "uhttpd" | "cannotlah-lab"), "observed")
                    | (Some("unknown"), "partial")
            )
            && match self.resource_class.as_deref() {
                Some("fork") => self.process != self.subject_process,
                Some("exec" | "exit") => self.process == self.subject_process,
                _ => false,
            }
    }

    fn valid(&self) -> bool {
        let labels = [&self.firmware, &self.role_id, &self.resource_class];
        let scope_valid = match self.schema_version {
            1 => self.fixture() && labels.iter().all(|v| v.is_none()),
            2 => self.fixture() && labels.iter().all(|v| v.as_deref().is_some_and(identifier)),
            3 => self.pilot(),
            _ => false,
        };
        scope_valid
            && [&self.device_id, &self.session_id, &self.event_id]
                .iter()
                .all(|s| identifier(s))
            && i64::try_from(self.monotonic_ns).is_ok()
            && self.wall_unix_ms.is_none_or(|v| i64::try_from(v).is_ok())
            && self.process.as_deref().is_none_or(process_id)
            && matches!(
                self.category.as_str(),
                "process_lifecycle"
                    | "network_connection"
                    | "configuration_access"
                    | "sensor_health"
            )
            && matches!(
                self.outcome.as_str(),
                "attempted" | "completed" | "denied" | "unknown" | "unobservable"
            )
            && matches!(
                self.coverage.as_str(),
                "observed" | "partial" | "unknown" | "unobservable"
            )
    }
}

#[derive(Debug, PartialEq, Serialize)]
pub struct Failure {
    pub validated: usize,
    pub line: usize,
    pub error: &'static str,
}

// Limit the reader before allocating for a line, including a possible CRLF.
/// Count admitted identities even if processing a full batch fails.
pub fn unique(
    input: impl BufRead,
    limit_error: &'static str,
    mut apply: impl FnMut(Event) -> Result<(), &'static str>,
) -> (usize, Result<usize, Failure>) {
    let mut seen = std::collections::HashSet::new();
    let result = ingest(input, |event| {
        if seen.len() == MAX_EVENTS {
            return Err(limit_error);
        }
        if !seen.insert(event.identity()) {
            return Err("duplicate_event");
        }
        apply(event)
    });
    (seen.len(), result)
}

pub fn ingest(
    mut input: impl BufRead,
    mut consume: impl FnMut(Event) -> Result<(), &'static str>,
) -> Result<usize, Failure> {
    let mut buf = Vec::with_capacity(MAX_LINE + 2);
    let mut count = 0;
    loop {
        let fail = |error| Failure {
            validated: count,
            line: count + 1,
            error,
        };
        buf.clear();
        let n = input
            .by_ref()
            .take((MAX_LINE + 2) as u64)
            .read_until(b'\n', &mut buf)
            .map_err(|_| fail("read_error_or_oversized_line"))?;
        if n == 0 {
            return if count == 0 {
                Err(fail("empty_input"))
            } else {
                Ok(count)
            };
        }
        if buf.last() == Some(&b'\n') {
            buf.pop();
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
        } else if n == MAX_LINE + 2 {
            return Err(fail("read_error_or_oversized_line"));
        }
        if buf.len() > MAX_LINE || buf.iter().find(|b| !b.is_ascii_whitespace()) != Some(&b'{') {
            return Err(fail("invalid_event"));
        }
        let event: Event = serde_json::from_slice(&buf).map_err(|_| fail("invalid_event"))?;
        if !event.valid() {
            return Err(fail("invalid_event"));
        }
        consume(event).map_err(fail)?;
        count += 1;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    const FIXTURE: &str = include_str!("../tests/fixtures/events.jsonl");
    fn first() -> &'static str {
        FIXTURE.lines().next().unwrap()
    }
    fn validate(data: &[u8]) -> Result<usize, Failure> {
        ingest(data, |_| Ok(()))
    }
    #[test]
    fn required_fields() {
        let schema: serde_json::Value =
            serde_json::from_str(include_str!("../schemas/event-v1.schema.json")).unwrap();
        let required = schema["required"].as_array().unwrap();
        assert_eq!(required.len(), 10);
        for key in required {
            let mut obj: serde_json::Value = serde_json::from_str(first()).unwrap();
            obj.as_object_mut()
                .unwrap()
                .remove(key.as_str().unwrap())
                .unwrap();
            assert!(validate(obj.to_string().as_bytes()).is_err(), "{key}");
        }
    }
    #[test]
    fn rejects_invalid_fields() {
        for (old, new) in [
            (r#""schema_version":1"#, r#""schema_version":2"#),
            ("source", "Source"),
            ("fixture", "kernel"),
            ("synthetic-01", &"a".repeat(65)),
            ("boot-a", ""),
            ("e1", "bad id"),
            ("42:10", "42"),
            ("process_lifecycle", "shell"),
            ("completed", "ok"),
            ("observed", "full"),
            ("1000000000", "9223372036854775808"),
            ("1000000000", "1.0"),
            ("1700000000000", "-1"),
            ("1700000000000", "null"),
            ("{", r#"{"source":"fixture","#),
            ("{", r#"{"extra":null,"#),
            ("}", "} {}"),
            ("}", ""),
        ] {
            assert!(
                validate(first().replacen(old, new, 1).as_bytes()).is_err(),
                "{old}"
            );
        }
    }
    #[test]
    fn bounded_lines() {
        let full = format!("{:<4096}", first());
        for ending in ["", "\n", "\r\n"] {
            assert_eq!(validate(format!("{full}{ending}").as_bytes()), Ok(1));
        }
        for bad in [
            format!("{full} ").into_bytes(),
            vec![b'x'; 100000],
            vec![b'\n'],
            vec![255],
        ] {
            let e = validate(&[FIXTURE.as_bytes(), &bad].concat()).unwrap_err();
            assert_eq!((e.validated, e.line), (5, 6));
        }
    }
}
