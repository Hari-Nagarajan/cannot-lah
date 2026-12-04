//! The policy is data only. All matches are exact and scoped to one firmware.
use crate::events::identifier;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeSet, fs::File, io::Read, path::Path};

pub const MAX_BYTES: usize = 65536;
pub const MAX_RULES: usize = 128;
pub const MAX_ROLES: usize = 32;
pub const MODEL: &str = "GL-MT3000";

#[derive(Serialize, Deserialize, PartialEq, Debug)]
#[serde(rename_all = "lowercase")]
pub enum Mode {
    Learn,
    Audit,
}

#[derive(Serialize, Deserialize, Debug, Clone, Copy)]
#[serde(rename_all = "lowercase")]
pub enum Severity {
    Low,
    Medium,
    High,
}

#[derive(Serialize, Deserialize, PartialOrd, Ord, PartialEq, Eq, Debug, Clone)]
#[serde(deny_unknown_fields)]
pub struct Observation {
    pub category: String,
    pub resource_class: String,
    pub outcome: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Exception {
    pub outcome: String,
    pub rationale: String,
}

// A forbidden category/resource pair, with narrow exceptions by outcome.
#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Invariant {
    pub id: String,
    pub category: String,
    pub resource_class: String,
    pub severity: Severity,
    pub exceptions: Vec<Exception>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Role {
    pub role_id: String,
    pub expected: Vec<Observation>,
    pub unexpected_severity: Severity,
    pub invariants: Vec<Invariant>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Policy {
    pub schema_version: u8,
    pub revision: u32,
    pub mode: Mode,
    pub model: String,
    pub firmware: String,
    pub roles: Vec<Role>,
}

fn known(label: &str) -> bool {
    identifier(label) && label != "unknown"
}
fn category(value: &str) -> bool {
    matches!(
        value,
        "process_lifecycle" | "configuration_access" | "network_connection"
    )
}
fn outcome(value: &str) -> bool {
    matches!(value, "completed" | "attempted" | "denied")
}

impl Policy {
    pub fn validate(&self) -> Result<(), &'static str> {
        if self.schema_version != 1
            || self.revision == 0
            || self.model != MODEL
            || !known(&self.firmware)
            || !(1..=MAX_ROLES).contains(&self.roles.len())
        {
            return Err("invalid_policy_scope");
        }
        let mut roles = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut total = 0;
        for role in &self.roles {
            total += role.expected.len() + role.invariants.len();
            if total > MAX_RULES {
                return Err("rule_limit");
            }
            if !known(&role.role_id)
                || !roles.insert(&role.role_id)
                || (role.expected.is_empty() && role.invariants.is_empty())
            {
                return Err("invalid_role");
            }
            let mut forbidden = BTreeSet::new();
            for rule in &role.invariants {
                if !known(&rule.id)
                    || !ids.insert(&rule.id)
                    || !category(&rule.category)
                    || !known(&rule.resource_class)
                    || !forbidden.insert((&rule.category, &rule.resource_class))
                {
                    return Err("invalid_invariant");
                }
                let mut exceptions = BTreeSet::new();
                for ex in &rule.exceptions {
                    if !outcome(&ex.outcome)
                        || !exceptions.insert(&ex.outcome)
                        || ex.rationale.trim().is_empty()
                        || ex.rationale.len() > 256
                        || ex.rationale.chars().any(char::is_control)
                    {
                        return Err("invalid_exception");
                    }
                }
                if exceptions.len() >= 3 {
                    return Err("vacuous_invariant");
                }
            }
            let mut seen = BTreeSet::new();
            for item in &role.expected {
                if !category(&item.category)
                    || !known(&item.resource_class)
                    || !outcome(&item.outcome)
                    || !seen.insert(item)
                    || forbidden.contains(&(&item.category, &item.resource_class))
                {
                    return Err("invalid_expectation");
                }
            }
        }
        Ok(())
    }
}

pub fn digest(data: &[u8]) -> String {
    format!("{:x}", Sha256::digest(data))
}

pub fn load(path: &Path, expected: Option<&str>) -> Result<(Policy, String), &'static str> {
    let mut bytes = Vec::new();
    File::open(path)
        .and_then(|f| f.take(MAX_BYTES as u64 + 1).read_to_end(&mut bytes))
        .map_err(|_| "policy_read_error")?;
    if bytes.len() > MAX_BYTES {
        return Err("policy_too_large");
    }
    let hash = digest(&bytes);
    if expected.is_some_and(|s| s != hash) {
        return Err("policy_hash_mismatch");
    }
    let policy: Policy = serde_json::from_slice(&bytes).map_err(|_| "invalid_policy")?;
    // Serde structs also accept positional sequences. Require named JSON objects at every level.
    let raw: serde_json::Value = serde_json::from_slice(&bytes).map_err(|_| "invalid_policy")?;
    if raw != serde_json::json!(policy) {
        return Err("invalid_policy");
    }
    policy.validate()?;
    Ok((policy, hash))
}
