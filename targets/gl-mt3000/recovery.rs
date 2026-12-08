//! Pinned file recovery shared by independently supervised watchdogs.
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions, Permissions},
    io::{self, Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    time::Duration,
};
pub struct ProtectedFile {
    pub name: &'static str,
    pub installed: &'static str,
    pub digest: &'static str,
    pub mode: u32,
}

fn invalid(message: &str) -> io::Error {
    io::Error::other(message)
}
fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

#[derive(Clone, Copy)]
pub enum Trial {
    Web,
    Route,
}
impl Trial {
    pub fn work_path(self, value: &str) -> io::Result<PathBuf> {
        let prefix = match self {
            Self::Web => "/tmp/cannotlah-web-rollback.",
            Self::Route => "/tmp/cannotlah-route-rollback.",
        };
        let suffix = value
            .strip_prefix(prefix)
            .ok_or_else(|| invalid("invalid rollback directory"))?;
        if suffix.len() != 6 || !suffix.bytes().all(|byte| byte.is_ascii_alphanumeric()) {
            return Err(invalid("invalid rollback suffix"));
        }
        let path = PathBuf::from(value);
        let meta = fs::symlink_metadata(&path)?;
        if !meta.file_type().is_dir() || meta.uid() != 0 || meta.mode() & 0o777 != 0o700 {
            return Err(invalid("rollback directory is not private root-owned"));
        }
        Ok(path)
    }

    pub fn arm(self, work: &Path, files: &'static [ProtectedFile]) -> io::Result<Recovery> {
        let mut originals = Vec::new();
        for spec in files {
            let path = work.join(spec.name);
            let meta = fs::symlink_metadata(&path)?;
            let valid = match self {
                Self::Web => meta.mode() & 0o077 == 0 && meta.len() <= 4096,
                Self::Route => meta.mode() & 0o777 == 0o600 && meta.len() <= 65536,
            };
            if !valid || !meta.is_file() || meta.uid() != 0 {
                return Err(invalid("invalid backup metadata"));
            }
            let bytes = fs::read(path)?;
            if digest(&bytes) != spec.digest {
                return Err(invalid("backup digest mismatch"));
            }
            originals.push((spec, bytes));
        }
        let recovery = Recovery {
            trial: self,
            originals,
        };
        recovery.verify()?;
        Ok(recovery)
    }
}

pub struct Recovery {
    trial: Trial,
    originals: Vec<(&'static ProtectedFile, Vec<u8>)>,
}
impl Recovery {
    pub fn restore(&self) -> io::Result<usize> {
        let mut changed = 0;
        for (spec, bytes) in &self.originals {
            let path = Path::new(spec.installed);
            let meta = target(path)?;
            if fs::read(path)? != *bytes
                || matches!(self.trial, Trial::Route) && meta.mode() & 0o777 != spec.mode
            {
                replace(path, bytes, spec.mode, self.trial)?;
                changed += 1;
            }
        }
        Ok(changed)
    }
    pub fn verify(&self) -> io::Result<()> {
        for (spec, bytes) in &self.originals {
            let path = Path::new(spec.installed);
            let meta = target(path)?;
            if (matches!(self.trial, Trial::Route)
                && (meta.mode() & 0o777 != spec.mode || meta.len() > 65536))
                || fs::read(path)? != *bytes
                || digest(bytes) != spec.digest
            {
                return Err(invalid("installed file differs from pinned backup"));
            }
        }
        Ok(())
    }
}

fn target(path: &Path) -> io::Result<fs::Metadata> {
    let meta = fs::symlink_metadata(path)?;
    if !meta.is_file() || meta.uid() != 0 {
        return Err(invalid("restore target changed type or owner"));
    }
    Ok(meta)
}

fn replace(path: &Path, bytes: &[u8], mode: u32, trial: Trial) -> io::Result<()> {
    let name = path
        .file_name()
        .ok_or_else(|| invalid("missing restore filename"))?
        .to_string_lossy();
    let suffix = match trial {
        Trial::Web => "restore",
        Trial::Route => "route-restore",
    };
    let staging = path.with_file_name(format!(".{name}.cannotlah-{suffix}"));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staging)?;
    let result = (|| {
        file.write_all(bytes)?;
        file.set_permissions(Permissions::from_mode(mode))?;
        file.sync_all()?;
        fs::rename(&staging, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(staging);
    }
    result
}

pub fn marker(path: &Path, text: &str) -> io::Result<()> {
    let mut file = OpenOptions::new().write(true).create_new(true).open(path)?;
    file.write_all(text.as_bytes())?;
    file.sync_all()
}

pub fn http_ok() -> bool {
    let address: SocketAddr = "127.0.0.1:80".parse().expect("fixed address");
    let Ok(mut stream) = TcpStream::connect_timeout(&address, Duration::from_secs(1)) else {
        return false;
    };
    let _ = stream.set_read_timeout(Some(Duration::from_secs(1)));
    if stream
        .write_all(b"GET / HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n")
        .is_err()
    {
        return false;
    }
    let mut response = [0u8; 32];
    matches!(stream.read(&mut response), Ok(n) if response[..n].starts_with(b"HTTP/1.1 200"))
}

#[test]
fn restore_preserves_foreign_staging_files_and_rejects_links() {
    let dir = std::env::temp_dir().join(format!("watchdog-test-{}", std::process::id()));
    fs::create_dir(&dir).unwrap();
    let path = dir.join("config");
    let stage = dir.join(".config.cannotlah-restore");
    fs::write(&path, b"previous").unwrap();
    std::os::unix::fs::symlink(&path, &stage).unwrap();
    assert!(target(&stage).is_err());
    assert!(replace(&path, b"original", 0o600, Trial::Web).is_err());
    assert_eq!(fs::read(&stage).unwrap(), b"previous");
    fs::remove_file(stage).unwrap();
    replace(&path, b"original", 0o600, Trial::Web).unwrap();
    assert_eq!(fs::read(&path).unwrap(), b"original");
    assert_eq!(fs::metadata(&path).unwrap().mode() & 0o777, 0o600);
    fs::remove_file(path).unwrap();
    fs::remove_dir(dir).unwrap();
}
