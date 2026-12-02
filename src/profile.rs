//! Offline service attribution uses explicit source labels, never PID guesses.
use crate::{
    evidence::{Evidence, attribute, visit},
    policy::{self, Mode, Observation, Policy, Role, Severity},
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::File,
    io::{BufRead, Write},
    path::Path,
};

pub fn profile(input: impl BufRead, export: Option<&Path>) -> Result<Value, Value> {
    let mut groups: BTreeMap<String, BTreeMap<Observation, usize>> = BTreeMap::new();
    let mut skipped = BTreeMap::new();
    let mut firmware = None;
    let mut distinct = 0;
    let mut source = None;
    let total = visit(input, |event| {
        if source.as_ref().is_some_and(|s| s != &event.source) {
            return Err("mixed_sources");
        }
        source.get_or_insert_with(|| event.source.clone());
        match attribute(&event) {
            Err(reason) => *skipped.entry(reason).or_insert(0usize) += 1,
            Ok(Evidence {
                firmware: fw,
                role,
                observation: obs,
            }) => {
                if firmware.as_deref().is_some_and(|current| current != fw) {
                    return Err("mixed_firmware");
                }
                firmware.get_or_insert_with(|| fw.to_owned());
                if groups.len() == policy::MAX_ROLES && !groups.contains_key(role) {
                    return Err("role_limit");
                }
                let counts = groups.entry(role.to_owned()).or_default();
                if !counts.contains_key(&obs) {
                    distinct += 1;
                    if distinct > policy::MAX_RULES {
                        return Err("rule_limit");
                    }
                }
                *counts.entry(obs).or_default() += 1;
            }
        }
        Ok(())
    })?;
    let summaries: Vec<_> = groups
        .iter()
        .map(|(id, counts)| {
            let observations: Vec<_> = counts
                .iter()
                .map(|(obs, n)| json!({"observation":obs,"count":n}))
                .collect();
            json!({"role_id":id,"count":counts.values().sum::<usize>(),"observations":observations})
        })
        .collect();
    let mut result = json!({
        "events":total, "source":source, "firmware":firmware, "services":summaries,
        "excluded":skipped, "mode":"learn"
    });
    if let Some(path) = export {
        if source.as_deref() != Some("fixture") {
            return Err(json!({"error":"fixture_policy_only"}));
        }
        let Some(firmware) = firmware else {
            return Err(json!({"error":"no_eligible_evidence","excluded":skipped}));
        };
        let roles = groups
            .into_iter()
            .map(|(role_id, counts)| Role {
                role_id,
                expected: counts.into_keys().collect(),
                unexpected_severity: Severity::Medium,
                invariants: vec![],
            })
            .collect();
        let candidate = Policy {
            schema_version: 1,
            revision: 1,
            model: policy::MODEL.into(),
            firmware,
            mode: Mode::Learn,
            roles,
        };
        result["candidate_sha256"] = export_candidate(candidate, path)
            .map_err(|error| json!({"error":error}))?
            .into();
    }
    Ok(result)
}

fn export_candidate(candidate: Policy, path: &Path) -> Result<String, &'static str> {
    candidate.validate()?;
    let mut bytes = serde_json::to_vec_pretty(&candidate).map_err(|_| "candidate_encode_error")?;
    bytes.push(b'\n');
    if bytes.len() > policy::MAX_BYTES {
        return Err("policy_too_large");
    }
    File::create_new(path)
        .and_then(|mut f| f.write_all(&bytes))
        .map_err(|_| "candidate_write_error")?;
    Ok(policy::digest(&bytes))
}

#[cfg(test)]
mod tests {
    use super::*;
    fn records(n: usize, label: &str) -> String {
        let row = include_str!("../tests/fixtures/offline-audit/training.jsonl")
            .lines()
            .next()
            .unwrap();
        (1..=n)
            .map(|i| {
                let event = row.replace("training-1", &format!("training-{i}"));
                let event = if label.is_empty() {
                    event
                } else {
                    event.replace(label, &format!("id{i}"))
                };
                format!("{event}\n")
            })
            .collect()
    }
    #[test]
    fn event_budget() {
        let input = records(crate::events::MAX_EVENTS + 1, "");
        let failure = visit(input.as_bytes(), |_| Ok(())).unwrap_err();
        assert_eq!(failure["error"], "event_limit");
        assert_eq!(failure["line"], crate::events::MAX_EVENTS + 1);
    }
    #[test]
    fn profile_limits() {
        for (limit, label, reason) in [
            (policy::MAX_ROLES, "resolver", "role_limit"),
            (policy::MAX_RULES, "dns_upstream", "rule_limit"),
        ] {
            assert!(profile(records(limit, label).as_bytes(), None).is_ok());
            assert_eq!(
                profile(records(limit + 1, label).as_bytes(), None).unwrap_err()["error"],
                reason
            );
        }
    }
}
