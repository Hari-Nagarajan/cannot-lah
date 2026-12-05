//! Read literal NAME=value settings from the same file as the SSH runner.
use std::{env, fs, io};

pub fn setting(name: &str) -> io::Result<String> {
    if let Ok(value) = env::var(name) {
        return Ok(value);
    }
    let file = match fs::read_to_string(".env") {
        Ok(data) => data,
        Err(error) if error.kind() == io::ErrorKind::NotFound => String::new(),
        Err(error) => return Err(error),
    };
    file.lines()
        .filter_map(|line| line.split_once('='))
        .find(|(key, _)| key.trim() == name)
        .map(|(_, value)| value.trim().to_owned())
        .ok_or_else(|| io::Error::other(format!("Set {name} in .env")))
}
