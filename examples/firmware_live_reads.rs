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
