//! One-shot, firmware-pinned routing rollback rehearsal.
//! This watchdog is independently run by procd, not by the SSH driver.
use panel_network::recovery::{ProtectedFile, Trial, http_ok, marker};
use sha2::{Digest, Sha256};
use std::{
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::Path,
    process::{Command, Stdio},
    thread,
    time::{Duration, Instant},
};

const FILES: &[ProtectedFile] = &[
    ProtectedFile {
        name: "edgerouter.before",
        installed: "/etc/config/edgerouter",
        digest: "38b2ee4318afe2c180f4ccafc8d5b14b200f88cbe15599e277f58320e91aa96b",
        mode: 0o644,
    },
    ProtectedFile {
        name: "network.before",
        installed: "/etc/config/network",
        digest: "298c4d489fd34c29316ed371686222d10abf7c8a57336eeaa62c7bb5cd7bcc5f",
        mode: 0o600,
    },
    ProtectedFile {
        name: "dhcp.before",
        installed: "/etc/config/dhcp",
        digest: "5e85bd8c049c33d24b7489c16c55bb2496764786e26ac42ce5cb405e04528d3c",
        mode: 0o600,
    },
    ProtectedFile {
        name: "firewall.before",
        installed: "/etc/config/firewall",
        digest: "d48be2ce861955158a195270f42c4f0060f3710faf87a8379dab5092c738d008",
        mode: 0o600,
    },
    ProtectedFile {
        name: "parental.before",
        installed: "/etc/config/parental_control",
        digest: "8ffe1ff82909e7745f27905128b9d0d3e6bdd01868497f4541e1173ed6a0920b",
        mode: 0o664,
    },
    ProtectedFile {
        name: "parental-v2.before",
        installed: "/etc/config/parental_control_v2",
        digest: "711c0335bcf2e8e366756c77877d64cfc0e22f24e4e911a4b13eaa90119b8acf",
        mode: 0o664,
    },
];
const SCRIPTS: &[(&str, &str)] = &[
    (
        "/etc/init.d/edgerouter",
        "c565da55ad7feabbfcf0894da7d40f7e958f2569aaeb8d66bf1f74bec43907b3",
    ),
    (
        "/etc/edgerouter.fw",
        "ad1983ddd57dcba3041492658c9897c14b738880321a5ffdd7d1756afd10b5a3",
    ),
    (
        "/lib/functions/drop-in-function.sh",
        "80d0a7d03eb31b176db39693fd56aaa2cb1c1b3ecf1acaee919b85070c7dca42",
    ),
    (
        "/etc/init.d/network",
        "1c27ae29b6702f51e96d1aacd5181f0041e3672635ed9026fae179afa4e94b6e",
    ),
    (
        "/etc/init.d/dnsmasq",
        "1278a9eee7f0f713814995e0fad1a1e87529f6abf5e8de0d029f6d8e3433a21b",
    ),
    (
        "/etc/init.d/firewall",
        "72977b5e4aab0e2eacaebeb47978c7da27ea08742919773c13a81bf8bb170621",
    ),
    (
        "/etc/init.d/parental_control",
        "9b88ea8079090cd29b065f28bead05f084f6f1c413f96f163251e59d8115c103",
    ),
    (
        "/etc/init.d/vpn-client",
        "3b751f0691202bc930b8113d7b55d0a38003369c015c672d0797723f1aa79e9a",
    ),
];

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn pinned_file(path: &Path, expected: &str) -> io::Result<()> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.file_type().is_file()
        || meta.uid() != 0
        || meta.len() > 65536
        || digest(&fs::read(path)?) != expected
    {
        return Err(invalid("routing baseline mismatch"));
    }
    Ok(())
}

fn runtime_ok() -> bool {
    if Path::new("/usr/share/nftables.d/chain-pre/forward/02-edg.nft").exists()
        || Path::new("/usr/share/nftables.d/chain-pre/input/02-edg.nft").exists()
    {
        return false;
    }
    let wan_ori = Command::new("/sbin/uci")
        .args(["-q", "get", "network.wan_ori"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status();
    if !matches!(wan_ori, Ok(status) if !status.success()) {
        return false;
    }
    let route = Command::new("/sbin/ip")
        .args(["-4", "route", "show", "default"])
        .stdin(Stdio::null())
        .output();
    if !matches!(route, Ok(ref output) if output.status.success()
        && output.stdout.windows(b"dev sta1".len()).any(|part| part == b"dev sta1"))
    {
        return false;
    }
    matches!(
        Command::new("/usr/bin/timeout")
            .args(["5", "/usr/bin/nslookup", "example.com", "127.0.0.1"])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .status(),
        Ok(status) if status.success()
    )
}

fn edge_enabled() -> io::Result<bool> {
    let output = Command::new("/sbin/uci")
        .args(["-q", "get", "edgerouter.global.enabled"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()?;
    if !output.status.success() {
        return Err(invalid("cannot read edge-route state"));
    }
    match output.stdout.as_slice() {
        b"0\n" => Ok(false),
        b"1\n" => Ok(true),
        _ => Err(invalid("unexpected edge-route state")),
    }
}

fn wan_ori_present() -> io::Result<bool> {
    let status = Command::new("/sbin/uci")
        .args(["-q", "get", "network.wan_ori"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    Ok(status.success())
}

fn fixed_service(path: &str, action: &str) -> io::Result<()> {
    let status = Command::new("/usr/bin/timeout")
        .args(["10", path, action])
        .env_clear()
        .env("PATH", "/usr/sbin:/usr/bin:/sbin:/bin")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()?;
    if !status.success() {
        return Err(invalid("fixed routing recovery service failed"));
    }
    Ok(())
}

fn run() -> io::Result<()> {
    let mut args = env::args();
    if args.next().is_none() || args.next().as_deref() != Some("--watchdog") {
        return Err(invalid("expected fixed routing watchdog mode"));
    }
    let work = Trial::Route.work_path(
        &args
            .next()
            .ok_or_else(|| invalid("missing routing work path"))?,
    )?;
    if args.next().is_some() {
        return Err(invalid("unexpected routing watchdog argument"));
    }
    if fs::read_to_string("/tmp/sysinfo/board_name")?.trim() != "glinet,mt3000-snand"
        || fs::read_to_string("/etc/glversion")?.trim() != "4.9.0-op24"
        || fs::read_to_string("/etc/openwrt_version")?.trim() != "r28959-29397011cc"
    {
        return Err(invalid("unexpected routing trial firmware"));
    }
    for (path, hash) in SCRIPTS {
        pinned_file(Path::new(path), hash)?;
    }
    let recovery = Trial::Route.arm(&work, FILES)?;
    marker(&work.join("ready"), "routing_watchdog_ready=yes\n")?;
    let deadline = Instant::now()
        + Duration::from_secs(if work.join("web-wait").exists() {
            35
        } else {
            15
        });
    while Instant::now() < deadline {
        if work.join("success").exists() {
            marker(&work.join("done"), "routing_rollback_skipped=approved\n")?;
            return Ok(());
        }
        thread::sleep(Duration::from_millis(100));
    }
    // If the edge route was enabled, its stop script needs wan_ori and the
    // live enabled config to undo runtime interface, firewall, and parental
    // state. Restore the original files only after that stop attempt.
    let was_enabled = edge_enabled()?;
    let had_wan_ori = wan_ori_present()?;
    let mut service_failures = 0;
    if was_enabled && fixed_service("/etc/init.d/edgerouter", "stop").is_err() {
        eprintln!("routing_recovery_stop=failed");
        service_failures += 1;
    }
    let mut changed = recovery.restore()?;
    let services: &[(&str, &str)] = if was_enabled {
        &[
            ("/etc/init.d/network", "reload"),
            ("/etc/init.d/dnsmasq", "restart"),
            ("/etc/init.d/firewall", "reload"),
            ("/etc/init.d/parental_control", "restart"),
            ("/etc/init.d/vpn-client", "restart"),
        ]
    } else {
        &[("/etc/init.d/edgerouter", "restart")]
    };
    for (path, action) in services {
        if fixed_service(path, action).is_err() {
            eprintln!("routing_recovery_service_failed={path}:{action}");
            service_failures += 1;
        }
    }
    changed += recovery.restore()?;
    recovery.verify()?;
    let until = Instant::now() + Duration::from_secs(15);
    while !http_ok() || !runtime_ok() {
        if Instant::now() >= until {
            return Err(invalid("factory runtime failed after routing rollback"));
        }
        thread::sleep(Duration::from_millis(200));
    }
    if service_failures != 0 {
        return Err(invalid("one or more routing recovery services failed"));
    }
    marker(
        &work.join("done"),
        &format!(
            "routing_rollback=passed restored_files={changed} active_before={} wan_ori_before={} http_dns_route=passed\n",
            u8::from(was_enabled),
            u8::from(had_wan_ori)
        ),
    )
}

fn main() {
    if let Err(error) = run() {
        eprintln!("routing watchdog: {error}");
        std::process::exit(1);
    }
}
