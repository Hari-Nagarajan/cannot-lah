//! Read-only, firmware-pinned gate for a future operational nginx switch.
//! A passing result is inventory evidence, not authorization to switch.
use sha2::{Digest, Sha256};
use std::{fs, io, os::unix::fs::MetadataExt, path::Path, process::Command};

const FILES: &[(&str, &str)] = &[
    (
        "/etc/init.d/nginx",
        "4b002d05d2f2c31e56ae29057e7b7d96a916398399c179c906ae9aecbfdc2340",
    ),
    (
        "/etc/nginx/nginx.conf",
        "4f17c842a4d181f68b761c0aec453dd564a554f3603a5e245ea10a05a2786a1d",
    ),
    (
        "/etc/nginx/conf.d/gl.conf",
        "d1a16e9647791c79e155f6f4010ab38556ea1ee6d90ffb09da1f9dc0033cb615",
    ),
    (
        "/etc/nginx/mime.types",
        "6f95d1d7d75e3c072907d845622a69d23110d1266c16ff122b3109b8b21f3ae9",
    ),
    (
        "/etc/nginx/fastcgi_params",
        "f37852d0113de30fa6bfc3d9b180ef99383c06739530dd482a8538503afd5a58",
    ),
    (
        "/etc/nginx/gl-conf.d/access.conf",
        "a7189120b6529239b36b91695281311996a9734e9cd3d1ab7772db2c7896578a",
    ),
    (
        "/etc/nginx/gl-conf.d/adg.conf",
        "517f7f037a08dc2fb4c82df5e2456d9e7f4a55866bba2e040e6a6f9050cbff52",
    ),
    (
        "/etc/nginx/gl-conf.d/gl-portal.conf",
        "852b34d1c3b2d3bdcbaaa581e64046f2301ad3f17842760d4ed7a8980f779bfc",
    ),
    (
        "/etc/nginx/gl-conf.d/log_feedback.conf",
        "cc92dcc67d6cdc0a547ad188d02084bf3a0f3cb5b09b4682c8a08c41b62356fd",
    ),
    (
        "/usr/sbin/nginx",
        "536ff20aba57c609e2363bfff81397981cdc170203865434d1716b4863721ac1",
    ),
    (
        "/etc/init.d/fcgiwrap",
        "6e2c07c3e5b79cb56d6ffe36b9be887243eee7e11ab8f7651dca74aeee78df9c",
    ),
];

fn require(condition: bool, message: &str) -> io::Result<()> {
    if condition {
        Ok(())
    } else {
        Err(io::Error::other(message))
    }
}

fn exact_text(path: &str, expected: &str) -> io::Result<()> {
    require(
        fs::read_to_string(path)?.trim() == expected,
        &format!("device identity changed: {path}"),
    )
}

fn exact_file(path: &str, expected: &str) -> io::Result<()> {
    let bytes = fs::read(path)?;
    let digest = format!("{:x}", Sha256::digest(&bytes));
    require(digest == expected, &format!("file changed: {path}"))
}

fn procd_nginx() -> io::Result<()> {
    let output = Command::new("/bin/ubus")
        .args(["-S", "call", "service", "list", r#"{"name":"nginx"}"#])
        .output()?;
    require(output.status.success(), "procd service query failed")?;
    require(output.stdout.len() <= 65536, "procd reply too large")?;
    let value: serde_json::Value = serde_json::from_slice(&output.stdout)?;
    let instance = &value["nginx"]["instances"]["instance1"];
    require(instance["running"] == true, "factory nginx is not running")?;
    require(
        instance["command"]
            == serde_json::json!([
                "/usr/sbin/nginx",
                "-c",
                "/etc/nginx/nginx.conf",
                "-g",
                "daemon off;"
            ]),
        "factory nginx procd command changed",
    )?;
    require(
        value["nginx"]["instances"]
            .as_object()
            .is_some_and(|map| map.len() == 1),
        "nginx has an unexpected procd instance",
    )
}

fn include_set(path: &str, expected: &[&str]) -> io::Result<()> {
    let mut entries = fs::read_dir(path)?
        .map(|entry| entry.map(|item| item.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    entries.sort();
    require(
        entries.iter().map(|name| name.to_str()).collect::<Vec<_>>()
            == expected.iter().map(|name| Some(*name)).collect::<Vec<_>>(),
        &format!("nginx include set changed: {path}"),
    )
}

fn main() -> io::Result<()> {
    require(std::env::args_os().len() == 1, "no arguments accepted")?;
    exact_text("/tmp/sysinfo/board_name", "glinet,mt3000-snand")?;
    exact_text("/etc/glversion", "4.9.0-op24")?;
    exact_text("/etc/openwrt_version", "r28959-29397011cc")?;
    for (path, digest) in FILES {
        exact_file(path, digest)?;
    }
    require(
        !Path::new("/etc/nginx/module.d").exists(),
        "nginx module include set changed",
    )?;
    include_set("/etc/nginx/conf.d", &["gl.conf"])?;
    include_set(
        "/etc/nginx/gl-conf.d",
        &[
            "access.conf",
            "adg.conf",
            "gl-portal.conf",
            "log_feedback.conf",
        ],
    )?;
    let certificate = fs::metadata("/etc/nginx/nginx.cer")?;
    let key = fs::metadata("/etc/nginx/nginx.key")?;
    require(
        certificate.is_file() && certificate.len() > 0,
        "TLS certificate missing",
    )?;
    require(
        key.is_file() && key.len() > 0 && key.uid() == 0 && key.mode() & 0o077 == 0,
        "TLS key missing or exposed",
    )?;
    procd_nginx()?;
    println!("factory_web_preflight=passed");
    println!("operational_switch=not_performed");
    Ok(())
}
