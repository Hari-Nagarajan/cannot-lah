//! Admission and attribution for offline observations.
use crate::{
    events::{self, Event},
    policy::Observation,
};
use serde_json::{Value, json};
use std::io::BufRead;

pub fn visit(
    input: impl BufRead,
    apply: impl FnMut(Event) -> Result<(), &'static str>,
) -> Result<usize, Value> {
    events::unique(input, "event_limit", apply)
        .1
        .map_err(|f| json!(f))
}

pub struct Evidence<'a> {
    pub firmware: &'a str,
    pub role: &'a str,
    pub observation: Observation,
}

fn known(label: &Option<String>) -> Option<&str> {
    label.as_deref().filter(|s| *s != "unknown")
}

pub fn attribute(event: &Event) -> Result<Evidence<'_>, &'static str> {
    let firmware = known(&event.firmware).ok_or("missing_firmware")?;
    let role = known(&event.role_id).ok_or("missing_role")?;
    let resource = known(&event.resource_class).ok_or("missing_resource")?;
    if event.category == "sensor_health" {
        return Err("health_only");
    }
    if event.coverage != "observed" {
        return Err("incomplete_coverage");
    }
    if matches!(event.outcome.as_str(), "unknown" | "unobservable") {
        return Err("unknown_outcome");
    }
    Ok(Evidence {
        firmware,
        role,
        observation: Observation {
            category: event.category.clone(),
            resource_class: resource.to_owned(),
            outcome: event.outcome.clone(),
        },
    })
}
