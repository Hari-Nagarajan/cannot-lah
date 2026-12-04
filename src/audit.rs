use crate::{
    events::Event,
    evidence::{self, Evidence},
    policy::{Mode, Policy},
};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    io::BufRead,
};

fn decide(policy: &Policy, event: &Event) -> (&'static str, Value) {
    if event.pilot() {
        return ("indeterminate", json!({"reason":"fixture_policy_only"}));
    }
    let Evidence {
        firmware: fw,
        role: id,
        observation: obs,
    } = match evidence::attribute(event) {
        Ok(evidence) => evidence,
        Err(reason) => return ("indeterminate", json!({"reason":reason})),
    };
    if fw != policy.firmware {
        return ("indeterminate", json!({"reason":"firmware_mismatch"}));
    }
    let Some(role) = policy.roles.iter().find(|r| r.role_id == id) else {
        return ("indeterminate", json!({"reason":"role_out_of_scope"}));
    };
    for rule in &role.invariants {
        if rule.category == obs.category && rule.resource_class == obs.resource_class {
            if let Some(ex) = rule.exceptions.iter().find(|ex| ex.outcome == obs.outcome) {
                return (
                    "exception",
                    json!({"rule":rule.id,"reason":"explicit_exception","rationale":ex.rationale}),
                );
            }
            return (
                "violation",
                json!({"rule":rule.id,"reason":"forbidden_resource","severity":rule.severity}),
            );
        }
    }
    if let Some(i) = role.expected.iter().position(|item| *item == obs) {
        (
            "expected",
            json!({"reason":"expected_observation","expected_index":i}),
        )
    } else {
        (
            "unexpected",
            json!({"reason":"outside_baseline","severity":role.unexpected_severity}),
        )
    }
}

pub fn audit(
    policy: &Policy,
    hash: &str,
    input: impl BufRead,
    summary_only: bool,
) -> Result<Value, Value> {
    if policy.mode != Mode::Audit {
        return Err(json!({"error":"audit_mode_required"}));
    }
    let mut counts = BTreeMap::from([
        ("expected", 0usize),
        ("exception", 0),
        ("violation", 0),
        ("unexpected", 0),
        ("indeterminate", 0),
    ]);
    let mut findings = Vec::new();
    let mut missing: BTreeSet<_> = policy.roles.iter().map(|r| r.role_id.as_str()).collect();
    let total = evidence::visit(input, |event| {
        let (verdict, mut detail) = decide(policy, &event);
        *counts.entry(verdict).or_default() += 1;
        if verdict != "indeterminate"
            && let Some(role) = event.role_id.as_deref()
        {
            missing.remove(role);
        }
        if !summary_only {
            detail["verdict"] = json!(verdict);
            detail["evidence"] = json!(event);
            findings.push(detail);
        }
        Ok(())
    })
    .map_err(|mut failure| {
        failure["verdict"] = json!("indeterminate");
        failure
    })?;
    let mut result = json!({
        "mode":"audit", "revision":policy.revision, "model":policy.model,
        "firmware":policy.firmware, "policy_sha256":hash, "events":total,
        "counts":counts, "roles_without_evidence":missing
    });
    if !summary_only {
        result["findings"] = Value::Array(findings)
    }
    Ok(result)
}
