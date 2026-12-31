//! Bounded read-only panel comparison on an explicitly authorized test router.
//! Responses may contain device data: write only to an ignored, mode-0600 file.
#[allow(dead_code)]
#[path = "../targets/gl-mt3000/web-auth-smoke.rs"]
mod panel;

use serde_json::{Value, json};
use std::env;
use std::fs::OpenOptions;
use std::io::{self, Read, Write};
use std::os::unix::fs::OpenOptionsExt;
use std::path::Path;

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() == 2 && matches!(args[1].as_str(), "--compare-board" | "--compare-local") {
        return compare_board(args[1] == "--compare-local");
    }
    if args.len() != 3 {
        return Err(io::Error::other(
            "usage: firmware_live_reads PAIRS_JSON OUTPUT_JSON",
        ));
    }
    let path = Path::new(&args[2]);
    if !path.starts_with("target/") || path.exists() {
        return Err(io::Error::other("output must be a new file under target/"));
    }
    let pairs = serde_json::from_slice::<Vec<String>>(&std::fs::read(&args[1])?)?;
    if pairs.len() != 72 {
        return Err(io::Error::other("expected exactly 72 reviewed reads"));
    }
    let mut password = String::new();
    io::stdin().read_to_string(&mut password)?;
    let sid = panel::login(
        &panel::panel_url()?,
        password.trim_end_matches(['\r', '\n']),
    )?;
    let mut results = serde_json::Map::new();
    for (index, pair) in pairs.iter().enumerate() {
        let (object, method) = pair
            .split_once('.')
            .ok_or_else(|| io::Error::other("bad pair"))?;
        if object.is_empty() || !method.starts_with("get_") || results.contains_key(pair) {
            return Err(io::Error::other("non-read or duplicate pair"));
        }
        let result = panel::rpc_response(
            &panel::panel_url()?,
            1000 + index as u32,
            "call",
            json!([sid, object, method, {}]),
        );
        let value = match result {
            Ok((status, body)) => json!({"http":status,"body":body}),
            Err(error) => json!({"transport_error":error.to_string()}),
        };
        results.insert(pair.clone(), value);
    }
    let _ = panel::rpc(&panel::panel_url()?, 2000, "logout", json!({"sid":sid}));
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer_pretty(&mut output, &Value::Object(results))?;
    output.write_all(b"\n")?;
    println!("live_reads_saved={}", pairs.len());
    Ok(())
}

// All distinct factory reads and readbacks in the 69 board cases.
// Only fixed calls, never input supplied by the panel or caller.
const BOARD_READS: [&str; 47] = [
    "ovpn-client.get_config_list",
    "wg-client.get_config_list",
    "ovpn-client.get_group_list",
    "wg-client.get_group_list",
    "ovpn-server.get_config",
    "wg-server.get_config",
    "ovpn-server.get_setting",
    "wg-server.get_setting",
    "ovpn-server.get_user_list",
    "wg-server.get_peer_list",
    "plugins.get_config",
    "plugins.get_list",
    "plugins.get_package_info",
    "plugins.get_repository_status",
    "ddns.get_status",
    "zerotier.get_status",
    "network.get_available_address_list",
    "switch-button.get_config",
    "led.get_config",
    "system.get_usb_config",
    "timer.get_led",
    "fan.get_config",
    "flow_statistics.get_statistics_rule",
    "sqm.get_config",
    "dpi.get_qos",
    "repeater.get_channel_prompt",
    "timer.get_screen",
    "adguardhome.get_config",
    "black_white_list.get_config",
    "ddns.get_config",
    "dns.get_host",
    "dpi.get_content_protection",
    "firewall.get_acl_rule_list",
    "firewall.get_dmz",
    "firewall.get_port_forward_list",
    "firewall.get_rule_list",
    "firewall.get_wan_access",
    "igmp.get_config",
    "ipv6.get_ipv6",
    "kmwan.get_sensitivity",
    "lan.get_static_bind_list",
    "network.get_advance_config",
    "parental-control.get_config",
    "repeater.get_config",
    "tailscale.get_config",
    "timer.get_reboot",
    "tor.get_config",
];

fn now() -> io::Result<u64> {
    Ok(std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_err(io::Error::other)?
        .as_secs())
}

fn check_time(mut value: Value, before: u64, after: u64) -> io::Result<Value> {
    let time = value
        .get("time_current")
        .and_then(Value::as_u64)
        .ok_or_else(|| io::Error::other("missing clock"))?;
    if before > after || time < before.saturating_sub(1) || time > after.saturating_add(1) {
        return Err(io::Error::other("clock outside sample window"));
    }
    value.as_object_mut().unwrap().remove("time_current");
    Ok(value)
}

fn read_board(
    base: &str,
    password: &str,
    pairs: &[&str],
    local: bool,
) -> io::Result<Vec<io::Result<Value>>> {
    let sid = panel::login(base, password)?;
    let mut reads = Vec::new();
    for (i, pair) in pairs.iter().enumerate() {
        let (object, method) = pair.split_once('.').expect("fixed read");
        let args = match *pair {
            "ovpn-client.get_config_list" => json!({"group_id":24621}),
            "wg-client.get_config_list" => json!({"group_id":4621}),
            "plugins.get_package_info" => json!({"name":"busybox","package":"busybox"}),
            _ => json!({}),
        };
        let before = now()?;
        let read = panel::rpc(
            base,
            100 + i as u32,
            "call",
            json!([sid, object, method, args]),
        );
        reads.push(if local && *pair == "plugins.get_repository_status" {
            read.and_then(|value| check_time(value, before, now()?))
        } else {
            read
        });
    }
    panel::rpc(base, 200, "logout", json!({"sid":sid}))?;
    Ok(reads)
}

// Compare in memory. Do not print values, response keys or transport errors.
fn outcome(a: &io::Result<Value>, b: &io::Result<Value>) -> &'static str {
    match (a, b) {
        (Ok(x), Ok(y))
            if [x, y].iter().any(|v| {
                !(v.is_object() || v.is_array())
                    || v.get("err_code").is_some()
                    || v.get("err_msg").is_some()
            }) =>
        {
            "invalid"
        }
        (Ok(x), Ok(y)) if x == y => "equal",
        (Ok(x), Ok(y)) if x.is_array() != y.is_array() => "shape",
        (Ok(_), Ok(_)) => "different",
        (Err(_), Err(_)) => "both_failed",
        (Err(_), _) => "factory_failed",
        _ => "confined_failed",
    }
}

fn compare_board(local: bool) -> io::Result<()> {
    let mut password = String::new();
    io::stdin().read_to_string(&mut password)?;
    let password = password.trim_end_matches(['\r', '\n']);
    let pairs = BOARD_READS
        .into_iter()
        .filter(|pair| !local || *pair != "network.get_available_address_list")
        .collect::<Vec<_>>();
    if local {
        println!(
            "Local comparison excludes external address discovery and validates repository clocks separately"
        );
    }
    let factory = read_board(&panel::panel_url()?, password, &pairs, local)?;
    let confined = read_board("http://127.0.0.1:18086", password, &pairs, local)?;
    let mut equal = 0;
    for ((pair, a), b) in pairs.iter().zip(&factory).zip(&confined) {
        let result = outcome(a, b);
        println!("{pair} {result}");
        equal += usize::from(result == "equal");
    }
    println!("equal={equal}/{}", pairs.len());
    if equal != pairs.len() {
        return Err(io::Error::other("board read differences"));
    }
    Ok(())
}

#[test]
fn board_comparison_never_accepts_failed_or_partial_reads() {
    let mut pairs = std::collections::BTreeSet::new();
    for pair in BOARD_READS {
        assert!(pair.contains(".get_") && pairs.insert(pair));
    }
    for bad in [
        Ok(Value::Null),
        Ok(json!({"err_code":1})),
        Err(io::Error::other("read")),
    ] {
        assert_ne!(outcome(&bad, &bad), "equal");
    }
    let full = Ok(json!({"a":true,"b":[]}));
    assert_eq!(outcome(&full, &full), "equal");
    assert_eq!(outcome(&full, &Ok(json!({"a":true}))), "different");
    assert_eq!(outcome(&Ok(json!([])), &Ok(json!({}))), "shape");
}

#[test]
fn repository_clock_requires_a_live_sample() {
    for value in [
        json!({}),
        json!({"time_current":"100"}),
        json!({"time_current":98}),
        json!({"time_current":103}),
    ] {
        assert!(check_time(value, 100, 101).is_err());
    }
    assert_eq!(
        check_time(json!({"time_current":100,"count_all":7}), 100, 101).unwrap(),
        json!({"count_all":7})
    );
}
