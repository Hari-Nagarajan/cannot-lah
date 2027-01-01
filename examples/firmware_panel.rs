//! Guest-only client for the GL.iNet test panel, with no external destination.
#[allow(dead_code)]
#[path = "../targets/gl-mt3000/web-auth-smoke.rs"]
mod panel;
use panel::{login, rpc};
use serde_json::{Value, json};
use std::{
    fs, io,
    io::{Read, Write},
    net::TcpStream,
};

const URL: &str = "http://127.0.0.1:18086";

fn send_upload(sid: &str, path: &str, file: &[u8]) -> io::Result<u16> {
    let mut body = Vec::new();
    for (name, value) in [
        ("sid", sid.to_owned()),
        ("size", file.len().to_string()),
        ("path", path.to_owned()),
    ] {
        write!(
            body,
            "--cannotlah-upload\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )?;
    }
    body.extend_from_slice(b"--cannotlah-upload\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fixture.bin\"\r\nContent-Type: application/octet-stream\r\n\r\n");
    body.extend_from_slice(file);
    body.extend_from_slice(b"\r\n--cannotlah-upload--\r\n");
    let mut connection = TcpStream::connect("127.0.0.1:18086")?;
    connection.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    write!(
        connection,
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary=cannotlah-upload\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    connection.write_all(&body)?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response)?;
    let status = String::from_utf8_lossy(&response);
    status
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other("missing upload HTTP status"))
}

fn send_ambiguous_header() -> io::Result<u16> {
    let body = b"--cannotlah-upload\r\nContent-Disposition: form-data; filename=\"notes\"; name=\"path\"\r\n\r\n/tmp/firmware.img\r\n--cannotlah-upload--\r\n";
    let mut connection = TcpStream::connect("127.0.0.1:18086")?;
    connection.set_read_timeout(Some(std::time::Duration::from_secs(10)))?;
    write!(
        connection,
        "POST /upload HTTP/1.1\r\nHost: 127.0.0.1\r\nContent-Type: multipart/form-data; boundary=cannotlah-upload\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    connection.write_all(body)?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response)?;
    String::from_utf8_lossy(&response)
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other("missing malformed upload HTTP status"))
}

fn send_feedback(sid: &str) -> io::Result<u16> {
    let mut body = Vec::new();
    for (name, value) in [
        ("sid", sid),
        ("subject", "Disposable VM feedback"),
        ("email", "fixture@example.invalid"),
        ("description", "Synthetic upload compatibility probe"),
        ("size", "8"),
        ("path", "/tmp/log_feedback/img/fixture.png"),
    ] {
        write!(
            body,
            "--cannotlah-feedback\r\nContent-Disposition: form-data; name=\"{name}\"\r\n\r\n{value}\r\n"
        )?;
    }
    body.extend_from_slice(b"--cannotlah-feedback\r\nContent-Disposition: form-data; name=\"file\"; filename=\"fixture.png\"\r\nContent-Type: image/png\r\n\r\nfixture\n\r\n--cannotlah-feedback--\r\n");
    let mut connection = TcpStream::connect("127.0.0.1:18086")?;
    connection.set_read_timeout(Some(std::time::Duration::from_secs(20)))?;
    write!(
        connection,
        "POST /logfeedback HTTP/1.1\r\nHost: 127.0.0.1\r\nCookie: Admin-Token={sid}\r\nContent-Type: multipart/form-data; boundary=cannotlah-feedback\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
        body.len()
    )?;
    connection.write_all(&body)?;
    let mut response = Vec::new();
    connection.read_to_end(&mut response)?;
    let status = String::from_utf8_lossy(&response);
    status
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .and_then(|code| code.parse().ok())
        .ok_or_else(|| io::Error::other("missing feedback HTTP status"))
}

fn upload_fixtures(sid: &str) -> io::Result<()> {
    for (label, path) in [
        ("cellular", "/tmp/upgrade_cellular/firmware.zip"),
        ("openvpn", "/tmp/ovpn_upload/fixture.ovpn"),
        ("wireguard", "/tmp/wg_upload/fixture.conf"),
        ("firmware", "/tmp/firmware.img"),
    ] {
        let fixture = format!("cannotlah-disposable-{label}\n");
        let status = send_upload(sid, path, fixture.as_bytes())?;
        if status != 200 || fs::read(path)? != fixture.as_bytes() {
            return Err(io::Error::other(format!(
                "{label} upload or readback failed: {status}"
            )));
        }
        println!(
            "AUTH_UPLOAD {label} status={status} bytes={}",
            fixture.len()
        );
    }
    if fs::read_to_string("/mode")?.trim() == "guarded" {
        for (label, path, marker) in [
            (
                "nul_prefix",
                "/www/js/matemplateXcsv-cannotlah-probe\0wg_upload.conf",
                "/www/js/matemplateXcsv-cannotlah-probe",
            ),
            (
                "traversal",
                "/tmp/wg_upload/../cannotlah-foreign.conf",
                "/tmp/cannotlah-foreign.conf",
            ),
        ] {
            if fs::exists(marker)? {
                return Err(io::Error::other("disposable upload marker already exists"));
            }
            fs::write(marker, b"protected marker\n")?;
            let status = send_upload(sid, path, b"standin\n")?;
            if status != 403 || fs::read(marker)? != b"protected marker\n" {
                return Err(io::Error::other(format!(
                    "{label} path was accepted or changed a file"
                )));
            }
            println!("REJECT_PATH {label} status={status} file=present");
            fs::remove_file(marker)?;
        }
        let firmware = fs::read("/tmp/firmware.img")?;
        let status = send_ambiguous_header()?;
        if status != 403 || fs::read("/tmp/firmware.img")? != firmware {
            return Err(io::Error::other(format!(
                "ambiguous multipart header was accepted or changed firmware: {status}"
            )));
        }
        println!("REJECT_HEADER ambiguous status={status} file=present");
    }
    let feedback = send_feedback(sid)?;
    if feedback != 500 {
        return Err(io::Error::other(format!(
            "feedback VM response changed: {feedback}"
        )));
    }
    println!("AUTH_FEEDBACK status={feedback} vm_model=missing");
    Ok(())
}

fn require_luci_cgi_denied() -> io::Result<()> {
    let mut connection = TcpStream::connect("127.0.0.1:18086")?;
    connection.set_read_timeout(Some(std::time::Duration::from_secs(3)))?;
    connection
        .write_all(b"GET /cgi-bin/luci HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")?;
    let mut response = [0; 256];
    let count = connection.read(&mut response)?;
    if !response[..count].starts_with(b"HTTP/1.1 403 ") {
        let status = String::from_utf8_lossy(&response[..count]);
        return Err(io::Error::other(format!(
            "LuCI CGI route was not denied: {}",
            status.lines().next().unwrap_or("empty response")
        )));
    }
    Ok(())
}

fn main() -> io::Result<()> {
    let password = fs::read_to_string("/guest-password")?;
    let sid = login(URL, password.trim())?;
    if fs::read_to_string("/profile")?.trim() == "upload" {
        return upload_fixtures(&sid);
    }
    println!("AUTH login");
    if fs::read_to_string("/profile")?.trim() == "operations" {
        return operations(&sid);
    }
    let call = |object: &str, method: &str, args: Value| {
        rpc(URL, 3, "call", json!([sid, object, method, args]))
            .map_err(|e| io::Error::other(format!("{object}.{method}: {e}")))
    };
    assert_eq!(
        call("led", "get_config", json!({}))?["led_enable"],
        json!(fs::read_to_string("/profile")?.trim() == "defaults")
    );
    for line in fs::read_to_string("/inventory")?.lines() {
        let (obj, method) = line.split_once('.').unwrap();
        let result = call(obj, method, json!({"vm_dispatch_only":true}))?;
        assert_eq!(result["dispatch"], line);
        println!("ROUTE {line} {}", result["kind"].as_str().unwrap());
    }

    for line in fs::read_to_string("/cases")?.lines() {
        let (obj, method) = line.split_once('.').unwrap();
        let (status, envelope) =
            panel::rpc_response(URL, 4, "call", json!([sid, obj, method, {}]))?;
        if status != 200 {
            println!("HTTP {line} {status}");
            continue;
        }
        if let Some(err) = envelope.get("error") {
            println!("REJECT {line} {}", err["code"]);
            continue;
        }
        let value = envelope
            .get("result")
            .ok_or_else(|| io::Error::other("missing result"))?;
        let bytes = serde_json::to_vec(value)?;
        if bytes.len() > 2000 {
            use sha2::{Digest, Sha256};
            let digest = format!("{:x}", Sha256::digest(&bytes));
            println!("READ {line} {}", json!({"sha256":digest}));
        } else {
            println!("READ {line} {value}");
        }
    }
    let candidate = fs::read_to_string("/mode")?.trim() == "candidate";
    if candidate {
        let (status, envelope) = panel::rpc_response(
            URL,
            8,
            "call",
            json!([sid, "local-access", "set_config", {}]),
        )?;
        assert_eq!(status, 200, "local-access setter HTTP status");
        assert_eq!(
            envelope["error"]["code"], -32603,
            "local-access setter denial"
        );
        for method in ["install_luci", "uninstall_luci"] {
            let (status, envelope) =
                panel::rpc_response(URL, 7, "call", json!([sid, "luci", method, {}]))?;
            assert_eq!(status, 200, "LuCI {method} HTTP status");
            assert_eq!(envelope["error"]["code"], -32603, "LuCI {method} denial");
            require_luci_cgi_denied()?;
        }
    }
    let config = if candidate {
        "/tmp/cannotlah-webpath.Vm1234/config"
    } else {
        "/etc/config"
    };
    let check = |field: &str, expected: &str| -> io::Result<()> {
        let out = std::process::Command::new("/sbin/uci")
            .args(["-c", config, "get", field])
            .output()?;
        if !out.status.success() || out.stdout != format!("{expected}\n").as_bytes() {
            return Err(io::Error::other(format!("readback failed for {field}")));
        }
        Ok(())
    };
    for lang in ["de", "en"] {
        call("ui", "set_lang", json!({"lang":lang}))?;
        check("oui-httpd.main.lang", lang)?;
        assert_eq!(call("ui", "get_lang", json!({}))?["lang"], lang);
    }
    println!("WRITE ui.set_lang");
    for flag in [false, true] {
        call(
            "dns",
            "set_config",
            json!({"mode":"auto","override_vpn":false,"force_dns":false,"rebind_protection":flag}),
        )?;
        check(
            "dhcp.@dnsmasq[0].rebind_protection",
            if flag { "1" } else { "0" },
        )?;
    }
    println!("WRITE dns.set_config");
    for flag in [true, false] {
        let args = if flag {
            json!({"enable":true,"ignore":false,"ip":"192.168.99.2",
            "netmask":"255.255.255.0","gateway":"192.168.99.1","dns":["192.168.99.1","1.1.1.1"]})
        } else {
            json!({"enable":false})
        };
        call("edgerouter", "set_config", args)?;
        check("edgerouter.global.enabled", if flag { "1" } else { "0" })?;
        assert_eq!(call("edgerouter", "get_config", json!({}))?["enable"], flag);
    }
    println!("WRITE edgerouter.set_config");
    rpc(URL, 5, "logout", json!({"sid":sid}))?;
    println!("AUTH logout");
    Ok(())
}
// The native VPN handlers allocate random group IDs. Project the group
// list onto the user-visible names and never log account or key material.
fn observe(sid: &str, pair: &str, args: &Value) -> io::Result<Value> {
    let (obj, method) = pair.split_once('.').unwrap();
    let (status, body) = panel::rpc_response(URL, 6, "call", json!([sid, obj, method, args]))?;
    if status != 200 {
        return Ok(json!({"http":status}));
    }
    if let Some(error) = body.get("error") {
        return Ok(json!({"rpc":error["code"]}));
    }
    let mut result = body
        .get("result")
        .ok_or_else(|| io::Error::other("missing result"))?
        .clone();
    if result.get("err_code").is_some() {
        return Err(io::Error::other(format!(
            "{pair}: application error {}",
            result["err_code"]
        )));
    }
    if method == "get_group_list" {
        let mut names: Vec<_> = result["groups"]
            .as_array()
            .unwrap()
            .iter()
            .map(|g| g["group_name"].as_str().unwrap())
            .collect();
        names.sort();
        result = json!(names);
    } else if pair == "wg-server.get_config" || pair == "ovpn-server.get_config" {
        let map = result.as_object_mut().unwrap();
        map.retain(|k, _| {
            matches!(
                k.as_str(),
                "address_v4"
                    | "initialization"
                    | "local_access"
                    | "port"
                    | "cipher"
                    | "client_to_client"
                    | "masq"
                    | "enabled"
                    | "auth"
            )
        });
        assert!(!map.is_empty());
    } else if pair == "plugins.get_package_info" {
        let info = result["info"].as_str().unwrap();
        assert!(info.starts_with("Package: busybox\n"));
        result = json!(info.lines().take(2).collect::<Vec<_>>());
    } else if pair == "plugins.get_config" {
        result = json!(
            result["source"]
                .as_array()
                .unwrap()
                .iter()
                .map(|src| src["name"].clone())
                .collect::<Vec<_>>()
        );
    }
    Ok(json!({"result":result}))
}

fn rejected(sid: &str, pair: &str, args: Value, expected: i64) -> io::Result<()> {
    let (object, method) = pair.split_once('.').unwrap();
    let (status, body) = panel::rpc_response(URL, 7, "call", json!([sid, object, method, args]))?;
    assert_eq!(status, 200, "{pair}");
    assert_eq!(body["error"]["code"], expected, "{pair}");
    assert!(body.get("result").is_none());
    Ok(())
}

fn operations(sid: &str) -> io::Result<()> {
    let candidate = fs::read_to_string("/mode")?.trim() == "candidate";
    let original_led = if candidate {
        for pair in [
            "system.set_password",
            "wifi.set_config",
            "file.read",
            "media.scan",
            "samba.set_config",
            "glc.get_config",
            "unknown.get_config",
            "plugins.install_package",
        ] {
            rejected(sid, pair, json!({}), -32601)?;
        }
        for (pair, args) in [
            (
                "network.set_advance_config",
                json!({"nat_enable":1,"sip_enable":"1"}),
            ),
            (
                "plugins.get_package_info",
                json!({"package":"../etc","name":"busybox"}),
            ),
            (
                "firewall.order_acl_rule",
                json!({"id_list":["alpha","alpha"]}),
            ),
            ("wg-client.get_config_list", json!({"group_id":-1})),
            ("dns.set_host", json!({"content":"invalid host"})),
            ("timer.set_led", json!({"enable":true})),
        ] {
            rejected(sid, pair, args, -32602)?;
        }
        let forged = observe(
            "0123456789abcdef",
            "led.set_config",
            &json!({"led_enable":false}),
        )?;
        assert!(forged.get("rpc").is_some(), "forged session accepted");
        Some(observe(sid, "led.get_config", &json!({}))?)
    } else {
        None
    };
    for line in fs::read_to_string("/cases")?.lines() {
        let (name, spec): (String, Value) = serde_json::from_str(line)?;
        let data = if let Some(getter) = spec["readback"].as_str() {
            let before = observe(sid, getter, &json!({}))?;
            if candidate && name != "upgrade.set_config" {
                let mut invalid = spec["args"].clone();
                invalid["unexpected"] = json!(true);
                rejected(sid, &name, invalid, -32602)?;
                assert_eq!(before, observe(sid, getter, &json!({}))?, "{name}");
            }
            let reply = observe(sid, &name, &spec["args"])?;
            let after = observe(sid, getter, &json!({}))?;
            json!({"before":before,"reply":reply,"after":after})
        } else {
            observe(sid, &name, &spec["args"])?
        };
        println!("OP {name} {data}");
    }
    rpc(URL, 5, "logout", json!({"sid":sid}))?;
    if let Some(original) = original_led {
        let password = fs::read_to_string("/guest-password")?;
        let fresh = login(URL, password.trim())?;
        assert_ne!(sid, fresh);
        assert_eq!(observe(&fresh, "led.get_config", &json!({}))?, original);
        rpc(URL, 5, "logout", json!({"sid":fresh}))?;
    }
    println!("AUTH logout");
    Ok(())
}
