//! Score persisted observations against gated workload records, not profiler totals.
use crate::{
    events::{self, Event},
    evidence,
};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, Read},
    path::Path,
};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Trial {
    session: String,
    workload: String,
    round: u8,
    armed: bool,
    parent: String,
    children: Vec<String>,
    wall_ns: u64,
    cpu_ns: u64,
    busy_ticks: u64,
    total_ticks: u64,
    peak_kib: u64,
    hits: usize,
    invalid: usize,
    sent: usize,
}

#[derive(Default)]
struct Score {
    received: usize,
    correct: usize,
    unknown: usize,
    last: u64,
    position: usize,
}

impl Trial {
    fn expected(&self) -> usize {
        if self.armed {
            self.children.len() * 3
        } else {
            0
        }
    }
    fn valid(&self) -> bool {
        let n = match self.workload.as_str() {
            "idle" => 0,
            "paced" | "burst" => 12,
            _ => return false,
        };
        events::identifier(&self.session)
            && (1..=3).contains(&self.round)
            && events::process_id(&self.parent)
            && self.children.len() == n
            && self
                .children
                .iter()
                .all(|c| events::process_id(c) && c != &self.parent)
            && self.children.iter().collect::<BTreeSet<_>>().len() == n
            && self.wall_ns > 0
            && self.peak_kib > 0
            && self.total_ticks >= self.busy_ticks
            && self.sent <= self.expected()
            && self.invalid <= self.expected() - self.sent
            && self.hits >= self.sent + self.invalid
            && (self.hits == self.sent || self.invalid > 0)
            && (self.armed || self.hits == 0)
    }

    fn score(&self, e: &Event, score: &mut Score) -> Result<(), &'static str> {
        if !self.armed || !e.pilot() || e.monotonic_ns <= score.last {
            return Err("unexpected_event");
        }
        let (index, kind) = e.event_id.split_once('-').ok_or("bad_event_id")?;
        let i = index.parse::<usize>().map_err(|_| "bad_event_index")?;
        let child = self.children.get(i).ok_or("unknown_child")?;
        let actor = if kind == "fork" { &self.parent } else { child };
        if i.to_string() != index
            || e.resource_class.as_deref() != Some(kind)
            || e.process.as_ref() != Some(actor)
            || e.subject_process.as_ref() != Some(child)
        {
            return Err("witness_mismatch");
        }
        let position = i * 3
            + match kind {
                "fork" => 1,
                "exec" => 2,
                "exit" => 3,
                _ => return Err("unknown_hook"),
            };
        if position <= score.position {
            return Err("out_of_order");
        }
        score.position = position;
        score.last = e.monotonic_ns;
        score.received += 1;
        match e.role_id.as_deref() {
            Some("dropbear") => score.correct += 1,
            Some("unknown") => score.unknown += 1,
            _ => {}
        }
        Ok(())
    }
}

fn measure(records: &str, input: impl BufRead) -> Result<Value, Value> {
    let fail = |msg: &str| json!({"error":msg,"complete":false});
    let mut trials = BTreeMap::new();
    let mut arms = BTreeSet::new();
    for line in records.lines() {
        let t: Trial = serde_json::from_str(line).map_err(|_| fail("invalid_measurement"))?;
        if !t.valid()
            || !arms.insert((t.workload.clone(), t.armed, t.round))
            || trials
                .insert(t.session.clone(), (t, Score::default()))
                .is_some()
        {
            return Err(fail("invalid_trial"));
        }
    }
    if arms.len() != 18 {
        return Err(fail("incomplete_workload"));
    }
    evidence::visit(input, |event| {
        let (trial, score) = trials
            .get_mut(&event.session_id)
            .ok_or("unrecognized_session")?;
        trial.score(&event, score)
    })?;
    let (mut expected, mut hits, mut sent, mut received, mut correct, mut unknown, mut invalid) =
        (0, 0, 0, 0, 0, 0, 0);
    let mut rows = Vec::new();
    for (t, s) in trials.values() {
        if s.received > t.sent || t.hits > 1_000_000 {
            return Err(fail("inconsistent_counters"));
        }
        expected += t.expected();
        hits += t.hits;
        sent += t.sent;
        received += s.received;
        correct += s.correct;
        unknown += s.unknown;
        invalid += t.invalid;
        rows.push(json!({
            "workload":t.workload,"round":t.round,"armed":t.armed,
            "wall_ms":t.wall_ns as f64/1e6,"controller_cpu_ms":t.cpu_ns as f64/1e6,
            "one_core_pct":percent(t.cpu_ns,t.wall_ns),"device_busy_pct":percent(t.busy_ticks,t.total_ticks),
            "peak_kib":t.peak_kib,"expected":t.expected(),"map_hits":t.hits,"invalid":t.invalid,
            "sent":t.sent,"received":s.received,"correct":s.correct,"unknown":s.unknown
        }));
    }
    Ok(json!({
       "complete":true,"expected":expected,"map_hits":hits,"invalid_slots":invalid,
       "sent":sent,"received":received,"lost":expected-received,
       "missing_slots":expected-sent-invalid,"transport_or_store_loss":sent-received,
       "correct":correct,"unknown":unknown,"wrong":received-correct-unknown,
       "loss_pct":percent((expected-received) as u64,expected as u64),
       "attribution_pct":percent(correct as u64,received as u64),"trials":rows
    }))
}

fn percent(n: u64, d: u64) -> Option<f64> {
    (d != 0).then(|| 100.0 * n as f64 / d as f64)
}

pub fn report(path: &Path, input: impl BufRead) -> Result<Value, Value> {
    let mut records = String::new();
    File::open(path)
        .and_then(|f| f.take(32769).read_to_string(&mut records))
        .map_err(|_| json!({"error":"measurement_read_error"}))?;
    if records.len() > 32768 {
        return Err(json!({"error":"measurement_too_large"}));
    }
    measure(&records, input)
}

#[cfg(test)]
mod tests {
    use super::*;
    // Three paired workloads. Only the first armed burst delivered any records.
    fn references() -> String {
        let mut lines = String::new();
        for workload in ["idle", "paced", "burst"] {
            for round in 1..=3 {
                for armed in [false, true] {
                    let children: Vec<_> = if workload == "idle" {
                        vec![]
                    } else {
                        (2..14).map(|i| format!("{i}:2")).collect()
                    };
                    let hits = if armed && round == 1 && workload == "burst" {
                        3
                    } else {
                        0
                    };
                    let record = json!({
                       "workload":workload,"armed":armed,"round":round,
                       "session":format!("{workload}-{round}-{armed}"),"parent":"1:1","children":children,
                       "wall_ns":100,"cpu_ns":1,"busy_ticks":2,"total_ticks":20,
                       "peak_kib":100,"hits":hits,"sent":hits,"invalid":0
                    });
                    lines.push_str(&format!("{record}\n"));
                }
            }
        }
        lines
    }
    fn event(kind: &str, t: u64, role: &str) -> String {
        let value = json!({
          "schema_version":3,"source":"sched_tracepoint","device_id":"beryl-lab","session_id":"burst-1-true",
          "event_id":format!("0-{kind}"),"category":"process_lifecycle","monotonic_ns":t,
          "process":if kind=="fork"{"1:1"}else{"2:2"},"subject_process":"2:2","role_id":role,
          "coverage":if role=="unknown"{"partial"}else{"observed"},"firmware":"4.9.0-op24",
          "resource_class":kind,"outcome":"completed"
        });
        format!("{value}\n")
    }
    #[test]
    fn distinguish_missing_from_misclassified() {
        let s = event("fork", 1, "dropbear")
            + &event("exec", 2, "uhttpd")
            + &event("exit", 3, "unknown");
        let r = measure(&references(), s.as_bytes()).unwrap();
        assert_eq!(r["expected"], 216);
        assert_eq!(r["lost"], 213);
        assert_eq!(r["missing_slots"], 213);
        assert_eq!(r["transport_or_store_loss"], 0);
        for field in ["wrong", "correct", "unknown"] {
            assert_eq!(r[field], 1)
        }
        let single = event("fork", 1, "dropbear");
        let r = measure(&references(), single.as_bytes()).unwrap();
        assert_eq!(r["transport_or_store_loss"], 2);
        assert_eq!(r["received"], 1);
    }
    #[test]
    fn reject_incomplete_or_inconsistent_trials() {
        let line = event("fork", 1, "dropbear");
        let refs = references();
        assert!(
            measure(
                &refs.lines().skip(1).collect::<Vec<_>>().join("\n"),
                line.as_bytes()
            )
            .is_err()
        );
        for bad in [
            line.replace("2:2", "9:2"),
            line.replace("burst-1-true", "burst-1-false"),
            line.repeat(2),
            line.clone() + &event("exec", 1, "dropbear"),
            event("exit", 1, "dropbear") + &event("exec", 2, "dropbear"),
            line.replace("sched_tracepoint", "fixture"),
        ] {
            assert!(measure(&refs, bad.as_bytes()).is_err());
        }
    }
    #[test]
    fn live_records_never_train_fixture_policies() {
        let line = event("exec", 1, "dropbear");
        let p = crate::profile::profile(line.as_bytes(), None).unwrap();
        assert_eq!(p["source"], "sched_tracepoint");
        assert_eq!(p["services"][0]["count"], 1);
        assert_eq!(
            crate::profile::profile(line.as_bytes(), Some(Path::new("."))).unwrap_err()["error"],
            "fixture_policy_only"
        );
        let mixed = line + include_str!("../tests/fixtures/events.jsonl");
        assert_eq!(
            crate::profile::profile(mixed.as_bytes(), None).unwrap_err()["error"],
            "mixed_sources"
        );
    }
}
