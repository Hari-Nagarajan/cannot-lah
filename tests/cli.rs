use serde_json::{Value, json};
use std::{
    io::Write,
    process::{Command, Stdio},
};
const FIXTURE: &str = include_str!("fixtures/events.jsonl");
fn run(args: &[&str], data: &[u8]) -> (i32, Value) {
    let mut child = Command::new(env!("CARGO_BIN_EXE_cannotlah"))
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(data).unwrap();
    let o = child.wait_with_output().unwrap();
    (
        o.status.code().unwrap(),
        serde_json::from_slice(&o.stdout).unwrap(),
    )
}
#[test]
fn cli_contract() {
    let args = &["validate-events"];
    assert_eq!(run(args, FIXTURE.as_bytes()), (0, json!({"validated":5})));
    assert_eq!(
        run(args, format!("{FIXTURE}private").as_bytes()),
        (1, json!({"validated":5,"line":6,"error":"invalid_event"}))
    );
    assert_eq!(
        run(args, b""),
        (1, json!({"validated":0,"line":1,"error":"empty_input"}))
    );
    assert_eq!(
        run(&[], b""),
        (2, json!({"validated":0,"error":"invalid_arguments"}))
    );
}

#[test]
fn replay_never_overwrites() {
    let path = std::env::temp_dir().join(format!("cannotlah-{}.jsonl", std::process::id()));
    let args = &["replay", path.to_str().unwrap()];
    let (code, r) = run(args, FIXTURE.as_bytes());
    assert_eq!(code, 0);
    assert_eq!(r["written"], 5);
    let bytes = std::fs::read(&path).unwrap();
    assert_eq!(
        run(&["validate-events"], &bytes),
        (0, json!({"validated":5}))
    );
    assert_eq!(run(args, b"").1["error"], "store_create_error");
    assert_eq!(std::fs::read(&path).unwrap(), bytes);
    std::fs::remove_file(path).unwrap();
}

const TRAIN: &str = include_str!("fixtures/offline-audit/training.jsonl");
const NORMAL: &str = include_str!("fixtures/offline-audit/normal.jsonl");
const WITHHELD: &str = include_str!("fixtures/offline-audit/withheld.jsonl");
const GAPS: &str = include_str!("fixtures/offline-audit/gaps.jsonl");
const POLICY: &str = "policies/examples/beryl-r1.json";
const FREEZE: &str = include_str!("../policies/examples/beryl-r1.sha256");
fn hash() -> &'static str {
    FREEZE.split_whitespace().next().unwrap()
}
fn audit(data: &str) -> Value {
    let (code, r) = run(&["audit", POLICY, hash()], data.as_bytes());
    assert_eq!(code, 0, "{r}");
    r
}
#[test]
fn frozen_inputs_match() {
    use sha2::{Digest, Sha256};
    for entry in FREEZE
        .lines()
        .chain(include_str!("fixtures/offline-audit/evaluation.sha256").lines())
    {
        let (digest, file) = entry.split_once("  ").unwrap();
        assert_eq!(
            digest,
            format!("{:x}", Sha256::digest(std::fs::read(file).unwrap()))
        );
    }
    assert_eq!(
        run(&["validate-policy", POLICY], b"").1["policy_sha256"],
        hash()
    );
}
#[test]
fn normal_and_exception() {
    let report = audit(NORMAL);
    assert_eq!(
        report["counts"],
        json!({"exception":1,"expected":4,"violation":0,"unexpected":0,"indeterminate":0})
    );
    let exception = &report["findings"][4];
    assert_eq!(exception["rule"], "resolver-management-config");
    assert_eq!(exception["evidence"]["outcome"], "denied");
    assert!(exception["rationale"].is_string());
}
#[test]
fn withheld_outcomes_are_distinct() {
    let mut r = audit(WITHHELD);
    assert_eq!(r, audit(WITHHELD));
    assert_eq!(
        r["counts"],
        json!({"exception":0,"expected":0,"violation":2,"unexpected":2,"indeterminate":0})
    );
    let rows = &r["findings"];
    assert_eq!(rows[0]["severity"], "high");
    assert_eq!(rows[1]["severity"], "low");
    assert_eq!(rows[2]["verdict"], "violation");
    assert_eq!(rows[2]["evidence"]["outcome"], "attempted");
    assert_eq!(rows[3]["verdict"], "unexpected");
    r.as_object_mut().unwrap().remove("findings");
    assert_eq!(
        run(&["report", POLICY, hash()], WITHHELD.as_bytes()),
        (0, r)
    );
}
#[test]
fn incomplete_or_unscoped_is_indeterminate() {
    for data in [
        GAPS.to_owned(),
        FIXTURE.to_owned(),
        NORMAL.replace("4.9.0-op24", "4.8.1"),
        NORMAL.replace("observed", "unobservable"),
    ] {
        let r = audit(&data);
        assert_eq!(r["counts"]["indeterminate"], r["events"]);
        assert_eq!(r["roles_without_evidence"], json!(["clock", "resolver"]));
    }
    assert_eq!(
        audit(&NORMAL.replace("clock", "unmodeled"))["findings"][0]["reason"],
        "role_out_of_scope"
    );
    let (status, empty) = run(&["audit", POLICY, hash()], b"");
    assert_eq!(status, 1);
    assert_eq!(empty["verdict"], "indeterminate");
}
#[test]
fn candidate_is_deterministic_and_cannot_be_audited() {
    let dir = std::env::temp_dir().join(format!("cannotlah-candidate-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let file = dir.join("candidate.json");
    let path = file.to_str().unwrap();
    let args = &["profile", path];
    let (code, r) = run(args, TRAIN.as_bytes());
    assert_eq!(code, 0);
    assert_eq!(r["excluded"]["incomplete_coverage"], 1);
    assert_eq!(r["services"][1]["count"], 4);
    assert_eq!(r["services"][0]["observations"][0]["count"], 2);
    let data = std::fs::read(&file).unwrap();
    let p = run(&["validate-policy", path], b"").1;
    assert_eq!(p["mode"], "learn");
    assert_eq!(p["policy_sha256"], r["candidate_sha256"]);
    assert_eq!(
        run(&["audit", path, p["policy_sha256"].as_str().unwrap()], b"").1["error"],
        "audit_mode_required"
    );
    assert_eq!(run(args, NORMAL.as_bytes()).0, 1);
    assert_eq!(data, std::fs::read(&file).unwrap());
    std::fs::remove_file(&file).unwrap();
    assert_eq!(
        run(args, GAPS.as_bytes()).1["error"],
        "no_eligible_evidence"
    );
    assert!(!file.exists());
    let reversed = TRAIN.lines().rev().collect::<Vec<_>>().join("\n");
    assert_eq!(run(args, reversed.as_bytes()), (0, r));
    assert_eq!(data, std::fs::read(&file).unwrap());
    std::fs::remove_file(file).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]
fn no_silent_downgrade_or_unfrozen_audit() {
    assert_eq!(run(&["audit", POLICY], b"").0, 2);
    assert_eq!(
        run(&["audit", POLICY, "deadbeef"], b"").1["error"],
        "policy_hash_mismatch"
    );
    let original = std::fs::read_to_string(POLICY).unwrap();
    let dir = std::env::temp_dir().join(format!("cannotlah-invalid-{}", std::process::id()));
    std::fs::create_dir(&dir).unwrap();
    let path = dir.join("policy");
    for data in [
        original.replace("audit", "enforce"),
        original.replace("audit", "invalid"),
        original.replace("GL-MT3000", "other"),
        original.replace("clock", "resolver"),
        original.replace("high", "urgent"),
        original.replace("management_config", "dns_config"),
        original.replace(
            "The synthetic permission check is expected to be denied.",
            "  ",
        ),
        original.replace("dns_config", "unknown"),
        original.replace("role_id", "unexpected_key"),
        original.replacen('{', r#"{"mode":"audit","#, 1),
        original.replace("\"revision\": 1", "\"revision\": 0"),
        " ".repeat(65537),
    ] {
        std::fs::write(&path, &data).unwrap();
        assert_eq!(run(&["validate-policy", path.to_str().unwrap()], b"").0, 1);
    }
    std::fs::write(&path, format!("{original}\n")).unwrap();
    assert_eq!(
        run(&["audit", path.to_str().unwrap(), hash()], b"").1["error"],
        "policy_hash_mismatch"
    );
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
#[test]
fn strict_attribution_and_session_scope() {
    let first = TRAIN.lines().next().unwrap();
    for bad in [
        first.replace("\"schema_version\":2", "\"schema_version\":1"),
        first.replace("\"resolver\"", "null"),
        first.replace("dns_upstream", "invalid resource"),
    ] {
        assert_eq!(run(&["validate-events"], bad.as_bytes()).0, 1);
    }
    let mixed = TRAIN.replacen("4.9.0-op24", "4.8.1", 1);
    assert_eq!(
        run(&["profile"], mixed.as_bytes()).1["error"],
        "mixed_firmware"
    );
    let twice = format!("{first}\n{first}");
    for args in [vec!["profile"], vec!["audit", POLICY, hash()]] {
        assert_eq!(run(&args, twice.as_bytes()).1["error"], "duplicate_event");
    }
    let sessions = twice.replacen("\"training\"", "\"another\"", 1);
    assert_eq!(audit(&sessions)["counts"]["expected"], 2);
}

#[test]
fn pilot_rejects_event_file_as_measurements() {
    assert_eq!(
        run(&["pilot-report", "tests/fixtures/events.jsonl"], b""),
        (1, json!({"complete":false,"error":"invalid_measurement"}))
    );
}
