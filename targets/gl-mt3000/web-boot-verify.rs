//! Fail-closed verifier for a future root-owned web boot installation.
//! The expected manifest digest must come from a separately installed init file.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    env, fs, io,
    os::unix::fs::MetadataExt,
    path::{Component, Path},
};

const SCOPE: &str = "offline staging only; no boot or device verification";
const MAX_MANIFEST: usize = 65536;
const MAX_FILE: u64 = 32 * 1024 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Manifest {
    format: u32,
    model: String,
    scope: String,
    files: BTreeMap<String, Entry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    sha256: String,
    size: u64,
    mode: u32,
}

fn invalid(message: impl Into<String>) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message.into())
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn check_directory(path: &Path, root_owner: bool) -> io::Result<()> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_dir() || metadata.mode() & 0o022 != 0 {
        return Err(invalid(format!("unsafe directory: {}", path.display())));
    }
    if root_owner && metadata.uid() != 0 {
        return Err(invalid(format!(
            "directory not root-owned: {}",
            path.display()
        )));
    }
    Ok(())
}

fn check_ancestors(path: &Path, root_owner: bool) -> io::Result<()> {
    if !path.is_absolute() {
        return Err(invalid("installation path must be absolute"));
    }
    if !root_owner {
        return check_directory(path, false);
    }
    let mut current = Path::new("/").to_path_buf();
    for component in path.components() {
        match component {
            Component::RootDir => continue,
            Component::Normal(name) => current.push(name),
            _ => return Err(invalid("installation path has unsafe component")),
        }
        check_directory(&current, root_owner)?;
    }
    Ok(())
}

fn read_regular(path: &Path, root_owner: bool, max_size: u64) -> io::Result<(Vec<u8>, u32)> {
    let metadata = fs::symlink_metadata(path)?;
    if !metadata.file_type().is_file() || metadata.len() == 0 || metadata.len() > max_size {
        return Err(invalid(format!("unsafe file: {}", path.display())));
    }
    if root_owner && metadata.uid() != 0 {
        return Err(invalid(format!("file not root-owned: {}", path.display())));
    }
    let bytes = fs::read(path)?;
    if bytes.len() as u64 != metadata.len() {
        return Err(invalid(format!(
            "file changed while reading: {}",
            path.display()
        )));
    }
    Ok((bytes, metadata.mode() & 0o7777))
}

fn verify(root: &Path, expected_manifest: &str, root_owner: bool) -> io::Result<usize> {
    if !valid_digest(expected_manifest) {
        return Err(invalid("invalid pinned manifest digest"));
    }
    check_ancestors(root, root_owner)?;
    let (raw, manifest_mode) =
        read_regular(&root.join("manifest.json"), root_owner, MAX_MANIFEST as u64)?;
    if manifest_mode != 0o644 || digest(&raw) != expected_manifest {
        return Err(invalid("manifest mode or pinned digest mismatch"));
    }
    let manifest: Manifest = serde_json::from_slice(&raw)
        .map_err(|error| invalid(format!("invalid manifest JSON: {error}")))?;
    if manifest.format != 1
        || manifest.model != "GL-MT3000"
        || manifest.scope != SCOPE
        || manifest.files.is_empty()
        || manifest.files.len() > 64
    {
        return Err(invalid("unexpected manifest target"));
    }
    let mut names = fs::read_dir(root)?
        .map(|result| result.map(|entry| entry.file_name()))
        .collect::<io::Result<Vec<_>>>()?;
    names.sort();
    let mut expected = manifest
        .files
        .keys()
        .map(String::as_str)
        .collect::<Vec<_>>();
    expected.push("manifest.json");
    expected.sort();
    if names.iter().map(|name| name.to_str()).collect::<Vec<_>>()
        != expected.iter().map(|name| Some(*name)).collect::<Vec<_>>()
    {
        return Err(invalid("missing or extra installation file"));
    }
    for (name, entry) in &manifest.files {
        if name.is_empty()
            || name.starts_with('.')
            || !name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'-' | b'_'))
            || !valid_digest(&entry.sha256)
            || entry.size == 0
            || entry.size > MAX_FILE
            || !matches!(entry.mode, 0o644 | 0o700)
        {
            return Err(invalid(format!("invalid manifest entry: {name}")));
        }
        let (bytes, actual_mode) = read_regular(&root.join(name), root_owner, MAX_FILE)?;
        if bytes.len() as u64 != entry.size
            || actual_mode != entry.mode
            || digest(&bytes) != entry.sha256
        {
            return Err(invalid(format!("artifact mismatch: {name}")));
        }
    }
    Ok(manifest.files.len())
}

fn main() -> io::Result<()> {
    let args = env::args().collect::<Vec<_>>();
    if args.len() != 3 {
        return Err(invalid(
            "usage: cannotlah-web-boot-verify INSTALL_DIR PINNED_MANIFEST_SHA256",
        ));
    }
    let count = verify(Path::new(&args[1]), &args[2], true)?;
    println!("web_boot_artifacts_verified={count}");
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        process,
        sync::atomic::{AtomicUsize, Ordering},
    };

    static NEXT: AtomicUsize = AtomicUsize::new(0);

    struct Fixture(std::path::PathBuf);

    impl Fixture {
        fn new() -> (Self, String) {
            let path = env::temp_dir().join(format!(
                "cannotlah-boot-verify-{}-{}",
                process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&path).unwrap();
            let payload = b"test payload";
            fs::write(path.join("launcher"), payload).unwrap();
            fs::set_permissions(path.join("launcher"), fs::Permissions::from_mode(0o700)).unwrap();
            let manifest = serde_json::json!({
                "format":1, "model":"GL-MT3000", "scope":SCOPE,
                "files":{"launcher":{"sha256":digest(payload),"size":payload.len(),"mode":448}}
            });
            let raw = serde_json::to_vec(&manifest).unwrap();
            fs::write(path.join("manifest.json"), &raw).unwrap();
            fs::set_permissions(
                path.join("manifest.json"),
                fs::Permissions::from_mode(0o644),
            )
            .unwrap();
            (Self(path), digest(&raw))
        }
    }

    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    #[test]
    fn accepts_pinned_installation_and_rejects_changes() {
        let (fixture, pin) = Fixture::new();
        assert_eq!(verify(&fixture.0, &pin, false).unwrap(), 1);
        assert!(verify(&fixture.0, &"0".repeat(64), false).is_err());
        fs::write(fixture.0.join("launcher"), b"changed payload").unwrap();
        assert!(verify(&fixture.0, &pin, false).is_err());
        fs::write(fixture.0.join("launcher"), b"test payload").unwrap();
        fs::write(fixture.0.join("extra"), b"x").unwrap();
        assert!(verify(&fixture.0, &pin, false).is_err());
    }

    #[test]
    fn rejects_symlinked_artifact() {
        let (fixture, pin) = Fixture::new();
        fs::remove_file(fixture.0.join("launcher")).unwrap();
        std::os::unix::fs::symlink("manifest.json", fixture.0.join("launcher")).unwrap();
        assert!(verify(&fixture.0, &pin, false).is_err());
    }
}
