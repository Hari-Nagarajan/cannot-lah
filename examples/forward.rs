//! Explicit lab-only TCP benchmark. The observer stays attached until the client finishes.
#[path = "../targets/gl-mt3000/lab.rs"]
mod lab;
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    net::Ipv4Addr,
    process::{Command, Stdio},
};
fn peer(address: &str, router: Ipv4Addr) -> Option<Ipv4Addr> {
    let ip = address.parse::<Ipv4Addr>().ok()?;
    (ip.is_private()
        && ip.octets()[..3] != router.octets()[..3]
        && !matches!(ip.octets()[3], 0 | 255))
    .then_some(ip)
}
fn routed(route: &str, router: Ipv4Addr, interface: &str) -> bool {
    let field = |key: &str, value: &str| {
        route.lines().any(|l| {
            l.split_once(':')
                .is_some_and(|(k, v)| k.trim() == key && v.trim() == value)
        })
    };
    field("gateway", &router.to_string()) && field("interface", interface)
}
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let router = lab::setting("CANNOTLAH_ROUTER")?.parse::<Ipv4Addr>()?;
    let interface = lab::setting("CANNOTLAH_INTERFACE")?;
    let ip = std::env::var("PEER")
        .ok()
        .and_then(|s| peer(&s, router))
        .ok_or("Set PEER to an authorized private routed lab host outside the Beryl LAN")?
        .to_string();
    let check = || {
        let r = Command::new("route").args(["-n", "get", &ip]).output()?;
        if !r.status.success() || !routed(&String::from_utf8_lossy(&r.stdout), router, &interface) {
            return Err(std::io::Error::other(
                "requires a route via the configured lab router and interface",
            ));
        }
        Ok(())
    };
    check()?;
    let addr = Command::new("ipconfig")
        .args(["getifaddr", &interface])
        .output()?;
    let src = std::str::from_utf8(&addr.stdout)?
        .trim()
        .parse::<Ipv4Addr>()?
        .to_string();
    if !Command::new("iperf3")
        .arg("--version")
        .output()?
        .status
        .success()
    {
        return Err("iperf3 required".into());
    }
    let mut ssh = Command::new("sh")
        .args(["targets/gl-mt3000/trace.sh", "forward"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut stream = BufReader::new(ssh.stdout.take().unwrap()).lines();
    let mut tx = ssh.stdin.take().unwrap();
    let mut changes = vec![];
    for round in 1..=3 {
        let mut rates = [0.; 2];
        for on in [round == 2, round != 2] {
            let arm = if on { "on" } else { "off" };
            if stream.next().transpose()? != Some(format!("{round} {arm}")) {
                return Err("missing trial start".into());
            }
            check()?;
            let output = Command::new("iperf3")
                .args([
                    "-c",
                    &ip,
                    "-B",
                    &src,
                    "-t",
                    "5",
                    "-J",
                    "--connect-timeout",
                    "2000",
                ])
                .output()?;
            if !output.status.success() {
                return Err("iperf3 client failed".into());
            }
            let result: Value = serde_json::from_slice(&output.stdout)?;
            let rate = result["end"]["sum_received"]["bits_per_second"]
                .as_f64()
                .filter(|x| *x > 0.)
                .ok_or("missing throughput")?;
            rates[usize::from(on)] = rate;
            tx.write_all(b"done\n")?;
        }
        let change = 100. * (1. - rates[1] / rates[0]);
        changes.push(json!({"round":round,"off_bps":rates[0],"on_bps":rates[1],"degradation_percent":change}));
    }
    drop(tx);
    if !ssh.wait()?.success() {
        return Err("incomplete benchmark".into());
    }
    println!("{}", json!(changes));
    Ok(())
}
#[test]
fn requires_routed_lab_peer() {
    let router = Ipv4Addr::new(192, 168, 42, 1);
    for s in [
        "",
        "192.168.42.1",
        "192.168.42.42",
        "127.0.0.1",
        "8.8.8.8",
        "10.1.1.255",
    ] {
        assert!(peer(s, router).is_none());
    }
    assert!(peer("10.1.1.2", router).is_some());
    assert!(!routed(
        "gateway: 192.168.42.1\ninterface: en0",
        router,
        "en5"
    ));
    assert!(routed(
        "gateway: 192.168.42.1\ninterface: en5",
        router,
        "en5"
    ));
}
