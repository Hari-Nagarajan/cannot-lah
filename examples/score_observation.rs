//! Score the bounded pilot files after replay. Publish only aggregate timing and counts.
use serde_json::{Value as V, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

fn percentile(samples: &mut [i64], p: usize) -> Option<i64> {
    samples.sort_unstable();
    samples
        .get((samples.len() * p).div_ceil(100).checked_sub(1)?)
        .copied()
}
fn ordered(prev: &mut (usize, u64), kind: usize, time: u64) -> bool {
    if kind <= prev.0 || time <= prev.1 {
        return false;
    }
    *prev = (kind, time);
    true
}
fn main() {
    let dir = std::env::args().nth(1).expect("measurement directory");
    let read = |name: &str| fs::read_to_string(Path::new(&dir).join(name)).unwrap();
    let rows = |name: &str| {
        read(name)
            .lines()
            .map(|s| serde_json::from_str::<V>(s).unwrap())
            .collect::<Vec<_>>()
    };
    let numbers = |name: &str| {
        read(name)
            .split_whitespace()
            .map(|s| s.parse::<i128>().unwrap())
            .collect::<Vec<_>>()
    };
    let clocks = numbers("clocks");
    let [a, start, x, b, end, y] = clocks[..] else {
        panic!("clock samples")
    };
    assert!(end > start);
    let events = rows("events.jsonl");
    let times = numbers("times");
    assert_eq!(events.len(), times.len());
    let mut groups = BTreeMap::new();
    for (e, t) in events.iter().zip(times) {
        assert!((start..=end).contains(&t));
        let offset = x + (y - x) * (t - start) / (end - start);
        let latency = t - offset - i128::from(e["monotonic_ns"].as_u64().unwrap());
        groups
            .entry(e["session_id"].as_str().unwrap())
            .or_insert_with(Vec::new)
            .push((e, i64::try_from(latency).unwrap()));
    }
    let mut plan = BTreeSet::new();
    for r in 1..=3 {
        for work in ["idle", "paced", "burst", "parallel"] {
            for armed in [false, true] {
                plan.insert(("dropbear".to_owned(), work.to_owned(), r, armed));
            }
        }
        plan.insert(("dropbear".to_owned(), "pressure".to_owned(), r, true));
        plan.insert(("cannotlah-lab".to_owned(), "parallel".to_owned(), r, true));
    }
    let mut all = vec![];
    let mut seen = BTreeSet::new();
    let mut output = vec![];
    let mut pass = true;
    for mut trial in rows("trials") {
        let obj = trial.as_object_mut().unwrap();
        let id = obj.remove("session").unwrap();
        assert!(seen.insert(id.as_str().unwrap().to_owned()));
        let parent = obj.remove("parent").unwrap();
        let children = obj.remove("children").unwrap();
        let children = children.as_array().unwrap();
        let role = trial["role"].as_str().unwrap();
        let work = trial["workload"].as_str().unwrap();
        let armed = trial["armed"].as_bool().unwrap();
        assert!(plan.remove(&(
            role.to_owned(),
            work.to_owned(),
            trial["round"].as_u64().unwrap(),
            armed
        )));
        assert_eq!(children.len(), if work == "idle" { 0 } else { 12 });
        assert_eq!(
            children
                .iter()
                .map(|v| v.as_str().unwrap())
                .collect::<BTreeSet<_>>()
                .len(),
            children.len()
        );
        let expected = if armed { children.len() * 3 } else { 0 };
        let records = groups.remove(id.as_str().unwrap()).unwrap_or_default();
        let mut last = [(0, 0); 12];
        let mut samples = vec![];
        let (mut correct, mut unknown) = (0, 0);
        for (e, delay) in &records {
            let (idx, kind) = e["event_id"].as_str().unwrap().split_once('-').unwrap();
            let i = idx.parse::<usize>().unwrap();
            let k = match kind {
                "fork" => 1,
                "exec" => 2,
                "exit" => 3,
                _ => panic!("unexpected kind"),
            };
            assert_eq!(e["resource_class"], kind);
            assert_eq!(e["subject_process"], children[i]);
            assert_eq!(&e["process"], if k == 1 { &parent } else { &children[i] });
            assert!(ordered(
                &mut last[i],
                k,
                e["monotonic_ns"].as_u64().unwrap()
            ));
            correct += usize::from(e["role_id"] == role);
            unknown += usize::from(e["role_id"] == "unknown");
            samples.push(*delay);
        }
        let pressure = work == "pressure";
        let drops = if pressure { 34 } else { 0 };
        let received = records.len();
        pass &= trial["hits"] == expected
            && trial["invalid"] == 0
            && trial["dropped"] == drops
            && trial["sent"] == received
            && received + drops == expected
            && correct == received;
        if !pressure {
            all.extend_from_slice(&samples);
        }
        trial["expected"] = json!(expected);
        trial["received"] = json!(received);
        trial["correct"] = json!(correct);
        trial["unknown"] = json!(unknown);
        trial["p95_ns"] = json!(percentile(&mut samples, 95));
        output.push(trial);
    }
    assert!(groups.is_empty() && plan.is_empty());
    println!(
        "{}",
        json!({"pass":pass,"best_rtt_ns":[a,b],"offset_change_ns":y-x,"normal_events":all.len(),"median_ns":percentile(&mut all,50),"p95_ns":percentile(&mut all,95),"p99_ns":percentile(&mut all,99),"min_ns":all.first(),"max_ns":all.last(),"trials":output})
    );
    if !pass {
        std::process::exit(1)
    }
}

#[test]
fn per_child_order() {
    let mut a = (0, 0);
    assert!(ordered(&mut a, 1, 10));
    assert!(!ordered(&mut a, 1, 11));
    assert!(!ordered(&mut a, 2, 9));
    assert!(ordered(&mut a, 3, 12)); // a missing exec counts as loss
    assert!(!ordered(&mut a, 2, 13));
}
#[test]
fn nearest_rank() {
    assert_eq!(percentile(&mut [], 95), None);
    assert_eq!(percentile(&mut [2, 3, 1], 50), Some(2));
}
