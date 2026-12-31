//! Offline candidate for preparing one fresh, private nginx runtime.
//! The verified bundle must be installed separately; no service is changed here.
use serde_json::Value;
use sha2::{Digest, Sha256};
use std::{
    env,
    ffi::{CString, c_char},
    fs,
    io::{self, Write},
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    },
    path::{Path, PathBuf},
    process::Command,
};

const MAX_SOURCE: u64 = 32 * 1024 * 1024;
const MAX_FACTORY_SOURCE: usize = 1024 * 1024;
const PORTS: &str = "{\"mt3000\":{\"wan\":{\"port\":\"eth0\",\"silk\":\"WAN\"},\"lan\":[{\"name\":\"lan\",\"port\":\"eth1\",\"silk\":\"LAN\"}]}}\n";
const CONFIGS: &[&str] = &[
    "oui-httpd",
    "kmwan",
    "system",
    "network",
    "dhcp",
    "edgerouter",
    "glconfig",
    "gl-black_white_list",
    "gl-dns-v2",
    "upgrade",
    "gl_dpi",
];
const OPTIONAL: &[&str] = &[
    "adguardhome",
    "tor",
    "parental_control_v2",
    "parental_control",
    "tailscale",
    "zerotier",
    "mptun",
];
const ADAPTERS: &[(&str, &str)] = &[
    ("ui-override.lua", "ui-override.lua"),
    ("dns-override.lua", "dns-override.lua"),
    ("edgerouter-override.lua", "edgerouter-override.lua"),
    ("luci-override.lua", "luci-override.lua"),
    ("local-access-override.lua", "local-access-override.lua"),
    ("system-override.lua", "system-override.lua"),
    ("logread-override.lua", "logread-override.lua"),
    ("ws-limited.lua", "ws-limited.lua"),
];
const VENDOR_LUA: &[(&str, &str, &str)] = &[
    (
        "/usr/share/gl-ngx/oui-access.lua",
        "lua/oui-access.lua",
        "58a1c81330bbb382a0f90b2690f562e2cc006a4a8ddf8f549a0ea72e50868de5",
    ),
    (
        "/usr/share/gl-ngx/oui-rpc.lua",
        "lua/oui-rpc.lua",
        "47c2ce27ceb40d7861692f9ecc418e490d63f7f720a7c486f5463e7cbe3c4823",
    ),
];
const NGINX_INPUTS: &[(&str, &str)] = &[
    (
        "/usr/sbin/nginx",
        "536ff20aba57c609e2363bfff81397981cdc170203865434d1716b4863721ac1",
    ),
    (
        "/usr/share/gl-ngx/oui-init.lua",
        "8da3b3231effe5c23afee95215e45a20621cdec3875bce0040aa746db8a5ea47",
    ),
    (
        "/etc/nginx/mime.types",
        "6f95d1d7d75e3c072907d845622a69d23110d1266c16ff122b3109b8b21f3ae9",
    ),
    (
        "/etc/nginx/fastcgi_params",
        "f37852d0113de30fa6bfc3d9b180ef99383c06739530dd482a8538503afd5a58",
    ),
];

unsafe extern "C" {
    fn geteuid() -> u32;
    fn chown(path: *const c_char, owner: u32, group: u32) -> i32;
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn runtime_path(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|part| part.to_str()) else {
        return false;
    };
    let Some(suffix) = name.strip_prefix("cannotlah-webpath.") else {
        return false;
    };
    path.parent() == Some(Path::new("/tmp"))
        && suffix.len() == 6
        && suffix.bytes().all(|byte| byte.is_ascii_alphanumeric())
}

fn checked_read(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || metadata.uid() != 0
        || metadata.mode() & 0o022 != 0
        || metadata.len() == 0
        || metadata.len() > MAX_SOURCE
    {
        return Err(invalid(format!("unsafe input: {}", path.display())));
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid(format!("input changed: {}", path.display())));
    }
    Ok(bytes)
}

fn text(path: &Path) -> io::Result<String> {
    String::from_utf8(checked_read(path)?).map_err(|_| invalid("input is not UTF-8"))
}

fn root_input_mode(uid: u32, gid: u32, mode: u32) -> bool {
    // Some factory UCI and digest-pinned Lua files are root:root and group
    // writable. Group 0 has only root on the pinned device.
    uid == 0 && gid == 0 && mode & 0o002 == 0
}

fn root_input_read(path: &Path) -> io::Result<Vec<u8>> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file()
        || !root_input_mode(metadata.uid(), metadata.gid(), metadata.mode())
        || metadata.len() == 0
        || metadata.len() > MAX_FACTORY_SOURCE as u64
    {
        return Err(invalid(format!(
            "unsafe root-owned input: {}",
            path.display()
        )));
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid(format!(
            "root-owned input changed: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

fn config_text(path: &Path) -> io::Result<String> {
    String::from_utf8(root_input_read(path)?).map_err(|_| invalid("UCI source is not UTF-8"))
}

fn digest_matches(bytes: &[u8], expected: &str) -> bool {
    format!("{:x}", Sha256::digest(bytes)) == expected
}

fn pinned_factory(path: &Path, digest: &str) -> io::Result<Vec<u8>> {
    let bytes = root_input_read(path)?;
    if !digest_matches(&bytes, digest) {
        return Err(invalid(format!(
            "factory input changed: {}",
            path.display()
        )));
    }
    Ok(bytes)
}

fn pinned_factory_text(path: &Path, digest: &str) -> io::Result<String> {
    String::from_utf8(pinned_factory(path, digest)?)
        .map_err(|_| invalid("pinned factory input is not UTF-8"))
}

fn proc_text(path: &Path) -> io::Result<String> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.uid() != 0 {
        return Err(invalid(format!("unsafe proc input: {}", path.display())));
    }
    let value = fs::read_to_string(path)?;
    if value.is_empty() || value.len() > 64 {
        return Err(invalid(format!("invalid proc input: {}", path.display())));
    }
    Ok(value)
}

fn write_new(path: &Path, contents: &[u8], mode: u32) -> io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(mode)
        .open(path)?;
    file.write_all(contents)?;
    fs::set_permissions(path, fs::Permissions::from_mode(mode))
}

fn copy(source: &Path, destination: &Path, mode: u32) -> io::Result<()> {
    write_new(destination, &checked_read(source)?, mode)
}

fn set_worker_group(path: &Path) -> io::Result<()> {
    let path =
        CString::new(path.as_os_str().as_bytes()).map_err(|_| invalid("NUL in worker path"))?;
    if unsafe { chown(path.as_ptr(), 0, 60001) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

fn write_worker_config(path: &Path, contents: &[u8]) -> io::Result<()> {
    write_new(path, contents, 0o640)?;
    set_worker_group(path)
}

fn replace_once(source: &str, old: &str, new: &str) -> io::Result<String> {
    if source.matches(old).count() != 1 {
        return Err(invalid(format!("expected one occurrence of {old}")));
    }
    Ok(source.replacen(old, new, 1))
}

fn render(source: &str, marker: &str, value: &str) -> io::Result<String> {
    if !source.contains(marker) {
        return Err(invalid(format!("missing marker: {marker}")));
    }
    let rendered = source.replace(marker, value);
    if rendered.contains("__CANNOTLAH_") {
        return Err(invalid("unresolved template marker"));
    }
    Ok(rendered)
}

fn optional_projection(source: &str) -> io::Result<String> {
    let mut result = String::new();
    for line in source.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words.first() == Some(&"config")
            || (words.first() == Some(&"option")
                && matches!(words.get(1), Some(&"enable" | &"enabled")))
        {
            result.push_str(line);
            result.push('\n');
        }
    }
    if result.len() > 4096 {
        return Err(invalid("optional config projection too large"));
    }
    Ok(result)
}

fn wireless_projection(source: &str) -> io::Result<String> {
    let mut result = String::new();
    for line in source.lines() {
        let words = line.split_whitespace().collect::<Vec<_>>();
        if words.first() == Some(&"option") && words.get(1) == Some(&"key") {
            continue;
        }
        result.push_str(line);
        result.push('\n');
    }
    if result.lines().any(|line| {
        let words = line.split_whitespace().collect::<Vec<_>>();
        words.first() == Some(&"option") && words.get(1) == Some(&"key")
    }) {
        return Err(invalid("wireless key leaked"));
    }
    Ok(result)
}

fn check_uci(option: &str, expected: &str) -> io::Result<()> {
    let output = Command::new("/sbin/uci")
        .args(["-q", "get", option])
        .output()?;
    if !output.status.success() || output.stdout != format!("{expected}\n").as_bytes() {
        return Err(invalid(format!("unexpected UCI value: {option}")));
    }
    Ok(())
}

fn parse_ssh_port(bytes: &[u8]) -> io::Result<u16> {
    let value = bytes
        .strip_suffix(b"\n")
        .ok_or_else(|| invalid("SSH port has no line ending"))?;
    if value.is_empty() || value.len() > 5 || !value.iter().all(u8::is_ascii_digit) {
        return Err(invalid("invalid SSH port value"));
    }
    let port = std::str::from_utf8(value)
        .map_err(|_| invalid("non-ASCII SSH port"))?
        .parse::<u16>()
        .map_err(|_| invalid("SSH port out of range"))?;
    if port == 0 {
        return Err(invalid("zero SSH port"));
    }
    Ok(port)
}

fn ssh_port() -> io::Result<u16> {
    let output = Command::new("/sbin/uci")
        .args(["-q", "get", "dropbear.@dropbear[0].Port"])
        .output()?;
    if !output.status.success() {
        return Err(invalid("SSH port UCI read failed"));
    }
    parse_ssh_port(&output.stdout)
}

fn check_device() -> io::Result<()> {
    for (path, expected) in [
        ("/tmp/sysinfo/board_name", "glinet,mt3000-snand"),
        ("/etc/glversion", "4.9.0-op24"),
        ("/etc/openwrt_version", "r28959-29397011cc"),
        ("/proc/gl-hw-info/model", "mt3000"),
    ] {
        if fs::read_to_string(path)?.trim() != expected {
            return Err(invalid(format!("unexpected device identity: {path}")));
        }
    }
    check_uci("uhttpd.main.listen_http", "0.0.0.0:8080")?;
    check_uci("uhttpd.main.listen_https", "0.0.0.0:8443")?;
    for (path, digest) in NGINX_INPUTS {
        pinned_factory(Path::new(path), digest)?;
    }
    Ok(())
}

fn prepare(install: &Path, pin: &str, runtime: &Path) -> io::Result<()> {
    if unsafe { geteuid() } != 0 {
        return Err(invalid("runtime preparation requires root"));
    }
    if !install.is_absolute() || !runtime_path(runtime) || pin.len() != 64 {
        return Err(invalid(
            "invalid install path, manifest pin, or runtime path",
        ));
    }
    let status = Command::new(install.join("boot-verify"))
        .arg(install)
        .arg(pin)
        .status()?;
    if !status.success() {
        return Err(invalid("installed bundle verification failed"));
    }
    check_device()?;
    let ports: Value = serde_json::from_slice(&pinned_factory(
        Path::new("/usr/share/gl-eth-ports.json"),
        "4a10be017707a7ac901779ae200ad6cbf58ce7e30b892c470e634f0c7b5ea5a6",
    )?)
    .map_err(|error| invalid(format!("invalid factory port map: {error}")))?;
    let expected_ports: Value = serde_json::from_str(PORTS)
        .map_err(|error| invalid(format!("invalid expected port map: {error}")))?;
    if ports.get("mt3000") != expected_ports.get("mt3000") {
        return Err(invalid("unexpected factory port layout"));
    }
    let mac = proc_text(Path::new("/proc/gl-hw-info/device_mac"))?
        .trim()
        .replace(':', "");
    let suffix = mac
        .get(9..12)
        .ok_or_else(|| invalid("invalid device MAC"))?;
    if !suffix.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("invalid device MAC suffix"));
    }
    // The directory must not exist: there is no in-place repair or stale reuse.
    fs::DirBuilder::new().mode(0o755).create(runtime)?;
    let result = (|| {
        fs::set_permissions(runtime, fs::Permissions::from_mode(0o755))?;
        prepare_files(install, runtime, suffix)
    })();
    if result.is_err() {
        let _ = fs::remove_dir_all(runtime);
    }
    result
}

fn prepare_files(install: &Path, runtime: &Path, suffix: &str) -> io::Result<()> {
    for (name, mode) in [
        ("lua", 0o755),
        ("lua/oui", 0o755),
        ("config", 0o750),
        ("uci-delta", 0o700),
        ("uci-override", 0o700),
    ] {
        fs::DirBuilder::new()
            .mode(mode)
            .create(runtime.join(name))?;
        fs::set_permissions(runtime.join(name), fs::Permissions::from_mode(mode))?;
    }
    set_worker_group(&runtime.join("config"))?;
    let path = runtime
        .to_str()
        .ok_or_else(|| invalid("runtime path is not UTF-8"))?;
    for name in CONFIGS {
        write_worker_config(
            &runtime.join("config").join(name),
            &root_input_read(&Path::new("/etc/config").join(name))?,
        )?;
    }
    for name in OPTIONAL {
        let projection = optional_projection(&config_text(&Path::new("/etc/config").join(name))?)?;
        write_worker_config(&runtime.join("config").join(name), projection.as_bytes())?;
    }
    let wireless = wireless_projection(&config_text(Path::new("/etc/config/wireless"))?)?;
    write_worker_config(&runtime.join("config/wireless"), wireless.as_bytes())?;
    write_worker_config(&runtime.join("config/uhttpd"), b"config uhttpd 'main'\n\tlist listen_http '0.0.0.0:8080'\n\tlist listen_https '0.0.0.0:8443'\n")?;
    write_worker_config(
        &runtime.join("config/dropbear"),
        format!("config dropbear\n\toption Port '{}'\n", ssh_port()?).as_bytes(),
    )?;
    write_new(
        &runtime.join("default-ssid"),
        format!("GL-MT3000-{suffix}\n").as_bytes(),
        0o644,
    )?;
    write_new(&runtime.join("gl-eth-ports.json"), PORTS.as_bytes(), 0o644)?;
    write_new(
        &runtime.join("logread.standin"),
        b"cannotlah log bundle stand-in\n",
        0o644,
    )?;

    for (source, destination) in ADAPTERS {
        copy(
            &install.join(source),
            &runtime.join("lua").join(destination),
            0o644,
        )?;
    }
    for (source, destination, mode) in [
        ("launcher", "glc", 0o700),
        ("worker-filter.so", "worker-filter.so", 0o644),
        ("online-metadata", "online-metadata", 0o700),
        ("edgerouter-status", "edgerouter-status", 0o700),
        ("metadata-filter.so", "metadata-filter.so", 0o500),
        ("logread-filter.so", "logread-filter.so", 0o500),
        ("firmware-check.sh", "firmware-check.sh", 0o700),
    ] {
        copy(&install.join(source), &runtime.join(destination), mode)?;
    }
    for (source, destination, digest) in VENDOR_LUA {
        write_new(
            &runtime.join(destination),
            &pinned_factory(Path::new(source), digest)?,
            0o644,
        )?;
    }
    let oui_ubus = replace_once(
        &pinned_factory_text(
            Path::new("/usr/lib/lua/oui/ubus.lua"),
            "dcb3d1d98c1d4f878433e5338756ea470fbe0fe608549b78883adad0fae6e535",
        )?,
        "/var/run/ngx-ubus-proxy.sock",
        &format!("{path}/broker.sock"),
    )?;
    write_new(
        &runtime.join("lua/oui/ubus.lua"),
        oui_ubus.as_bytes(),
        0o644,
    )?;
    let mut oui_rpc = pinned_factory_text(
        Path::new("/usr/lib/lua/oui/rpc.lua"),
        "aa159dd603cb0ba1bf4f4b2efefa608133c9ec06e75709df2e0b3308554148b2",
    )?;
    const CALL: &str = "M.call = function(object, method, args)";
    oui_rpc = replace_once(
        &oui_rpc,
        CALL,
        &format!("{CALL}\n{}", include_str!("rpc-guard.lua")),
    )?;
    if !oui_rpc.contains("uci.cursor()") {
        return Err(invalid("factory RPC cursor marker missing"));
    }
    oui_rpc = oui_rpc.replace("uci.cursor()", &format!("uci.cursor('{path}/config')"));
    oui_rpc = replace_once(
        &oui_rpc,
        "local script = \"/usr/lib/oui-httpd/rpc/\" .. object",
        &format!(
            "local script = (object == 'ui' and '{path}/lua/ui-override.lua') or (object == 'dns' and '{path}/lua/dns-override.lua') or (object == 'edgerouter' and '{path}/lua/edgerouter-override.lua') or (object == 'luci' and '{path}/lua/luci-override.lua') or (object == 'local-access' and '{path}/lua/local-access-override.lua') or (object == 'system' and '{path}/lua/system-override.lua') or (object == 'upgrade' and '{path}/lua/upgrade-override.lua') or (object == 'logread' and '{path}/lua/logread-override.lua') or ('/usr/lib/oui-httpd/rpc/' .. object)"
        ),
    )?;
    write_new(&runtime.join("lua/oui/rpc.lua"), oui_rpc.as_bytes(), 0o644)?;
    copy(
        &install.join("oui-iwinfo.lua"),
        &runtime.join("lua/oui/iwinfo.lua"),
        0o644,
    )?;
    let oui_utils = render(
        &text(&install.join("oui-utils.lua.in"))?,
        "__CANNOTLAH_WORK__",
        path,
    )?;
    write_new(
        &runtime.join("lua/oui/utils.lua"),
        oui_utils.as_bytes(),
        0o644,
    )?;
    let mut upgrade = checked_read(&install.join("upgrade-base.lua"))?;
    upgrade.extend(checked_read(&install.join("upgrade-online.lua"))?);
    upgrade.extend(b"return module\n");
    write_new(&runtime.join("lua/upgrade-override.lua"), &upgrade, 0o644)?;
    for (name, marker, replacement) in [
        (
            "download-limited.lua",
            "__CANNOTLAH_LOG_STANDIN__",
            format!("{path}/logread.standin"),
        ),
        (
            "upload-limited.lua",
            "__CANNOTLAH_STAGE_SOCK__",
            format!("{path}/stage.sock"),
        ),
    ] {
        let output = render(&text(&install.join(name))?, marker, &replacement)?;
        write_new(&runtime.join("lua").join(name), output.as_bytes(), 0o644)?;
    }
    let hook = text(&install.join("worker-init.lua.in"))?;
    if hook.matches("__CANNOTLAH_WORK__").count() != 2
        || hook.matches("__CANNOTLAH_CONFIG__").count() != 1
    {
        return Err(invalid("worker hook template shape"));
    }
    let hook = hook.replace("__CANNOTLAH_WORK__", path);
    let hook = render(&hook, "__CANNOTLAH_CONFIG__", &format!("{path}/config"))?;
    write_new(&runtime.join("lua/worker-init.lua"), hook.as_bytes(), 0o644)?;
    let nginx = render(
        &text(&install.join("nginx-boot.conf.in"))?,
        "__CANNOTLAH_RUNTIME__",
        path,
    )?;
    write_new(&runtime.join("nginx.conf"), nginx.as_bytes(), 0o644)?;
    Ok(())
}

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() != 4 {
        return Err(invalid(
            "usage: cannotlah-web-boot-prepare INSTALL_DIR PINNED_MANIFEST_SHA256 FRESH_RUNTIME_DIR",
        ));
    }
    prepare(Path::new(&args[1]), &args[2], &PathBuf::from(&args[3]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_stale_or_unexpected_runtime_paths() {
        assert!(runtime_path(Path::new("/tmp/cannotlah-webpath.ABC123")));
        for path in [
            "/tmp/cannotlah-webpath.12345",
            "/var/tmp/cannotlah-webpath.ABC123",
            "/tmp/cannotlah-webpath.ABC123/child",
            "/tmp/cannotlah-webboot",
        ] {
            assert!(!runtime_path(Path::new(path)), "{path}");
        }
    }

    #[test]
    fn projections_drop_secret_and_other_optional_fields() {
        assert_eq!(
            wireless_projection("config wifi-iface 'a'\n option key 'secret'\n option ssid 'x'\n")
                .unwrap(),
            "config wifi-iface 'a'\n option ssid 'x'\n"
        );
        assert_eq!(
            optional_projection("config foo 'a'\n option enable '1'\n option password 'secret'\n")
                .unwrap(),
            "config foo 'a'\n option enable '1'\n"
        );
    }

    #[test]
    fn ssh_port_projection_accepts_only_one_valid_numeric_value() {
        assert_eq!(parse_ssh_port(b"22\n").unwrap(), 22);
        assert_eq!(parse_ssh_port(b"65535\n").unwrap(), 65535);
        for value in [
            b"0\n".as_slice(),
            b"65536\n",
            b"22;sh\n",
            b"22\n23\n",
            b"22",
        ] {
            assert!(parse_ssh_port(value).is_err());
        }
    }

    #[test]
    fn factory_uci_mode_allows_root_group_write_but_not_other_writers() {
        assert!(root_input_mode(0, 0, 0o100664));
        assert!(root_input_mode(0, 0, 0o100600));
        assert!(!root_input_mode(0, 0, 0o100666));
        assert!(!root_input_mode(0, 60001, 0o100664));
        assert!(!root_input_mode(60001, 0, 0o100664));
    }

    #[test]
    fn exact_vendor_markers_and_templates_are_required() {
        assert!(replace_once("x", "missing", "y").is_err());
        assert!(replace_once("x x", "x", "y").is_err());
        assert!(render("__CANNOTLAH_WORK__", "__CANNOTLAH_WORK__", "/tmp/x").is_ok());
        assert!(render("x __CANNOTLAH_UNKNOWN__", "x", "y").is_err());
    }

    #[test]
    fn changed_factory_bytes_do_not_match_the_pin() {
        let expected = format!("{:x}", Sha256::digest(b"factory"));
        assert!(digest_matches(b"factory", &expected));
        assert!(!digest_matches(b"changed", &expected));
    }
}
