#![forbid(unsafe_code)]
mod audit;
mod events;
mod evidence;
mod pilot;
mod policy;
mod profile;
mod replay;
use serde_json::json;
use std::{
    env,
    io::{self, Write},
    process::ExitCode,
};

fn outcome(result: Result<serde_json::Value, serde_json::Value>) -> (u8, serde_json::Value) {
    match result {
        Ok(v) => (0, v),
        Err(v) => (1, v),
    }
}

fn main() -> ExitCode {
    let mut args = env::args_os().skip(1);
    let (code, result) = match (args.next(), args.next(), args.next(), args.next()) {
        (Some(cmd), Some(path), None, None) if cmd == "pilot-report" => {
            outcome(pilot::report(path.as_ref(), io::stdin().lock()))
        }
        (Some(cmd), path, None, None) if cmd == "profile" => outcome(profile::profile(
            io::stdin().lock(),
            path.as_deref().map(std::path::Path::new),
        )),
        (Some(cmd), Some(path), None, None) if cmd == "validate-policy" => {
            match policy::load(path.as_ref(), None) {
                Ok((p, h)) => (
                    0,
                    json!({"valid":true,"policy_sha256":h,"mode":p.mode,"revision":p.revision}),
                ),
                Err(error) => (1, json!({"error":error})),
            }
        }
        (Some(cmd), Some(path), Some(hash), None) if cmd == "audit" || cmd == "report" => {
            match policy::load(path.as_ref(), Some(hash.to_str().unwrap_or_default())) {
                Ok((p, h)) => outcome(audit::audit(&p, &h, io::stdin().lock(), cmd == "report")),
                Err(error) => (1, json!({"error":error})),
            }
        }
        (Some(cmd), Some(path), None, None) if cmd == "replay" => {
            replay::replay(io::stdin().lock(), path.as_ref())
        }
        (Some(cmd), None, None, None) if cmd == "validate-events" => {
            match events::ingest(io::stdin().lock(), |_| Ok(())) {
                Ok(count) => (0, json!({"validated":count})),
                Err(f) => (1, json!(f)),
            }
        }
        _ => (2, json!({"validated":0,"error":"invalid_arguments"})),
    };
    if writeln!(io::stdout().lock(), "{result}").is_err() {
        return ExitCode::FAILURE;
    }
    ExitCode::from(code)
}
