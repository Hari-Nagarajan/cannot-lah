//! Synchronous fixture collector. Full batches apply backpressure to stdin.
use crate::events::{self, Event};
use serde_json::{Value, json};
use std::{
    fs::File,
    io::{BufRead, Write},
    path::Path,
};

const BATCH: usize = 32;
#[cfg(test)]
const LIMIT: usize = events::MAX_EVENTS;

fn flush(
    out: &mut impl Write,
    queue: &mut Vec<Event>,
    written: &mut usize,
) -> Result<(), &'static str> {
    for event in queue.drain(..) {
        let mut record = serde_json::to_vec(&event).map_err(|_| "encode_error")?;
        record.push(b'\n');
        out.write_all(&record).map_err(|_| "store_write_error")?;
        *written += 1;
    }
    Ok(())
}

fn collect(input: impl BufRead, out: &mut impl Write) -> (u8, Value) {
    let mut queue = Vec::with_capacity(BATCH);
    let mut written = 0;
    let mut peak = 0;
    let mut full_batches = 0;
    let (accepted, result) = events::unique(input, "store_limit", |event| {
        queue.push(event);
        peak = peak.max(queue.len());
        if queue.len() == BATCH {
            full_batches += 1;
            flush(out, &mut queue, &mut written)?;
        }
        Ok(())
    });
    let mut report = json!({"queue_peak":peak,"full_batches":full_batches,"accepted":accepted});
    let error = match result {
        Err(f) => {
            report["line"] = json!(f.line);
            Some(f.error)
        }
        Ok(_) => flush(out, &mut queue, &mut written)
            .and_then(|_| out.flush().map_err(|_| "store_write_error"))
            .err(),
    };
    report["written"] = json!(written);
    report["unwritten"] = json!(accepted - written);
    report["complete"] = json!(error.is_none());
    if let Some(e) = error {
        report["error"] = json!(e);
        (1, report)
    } else {
        (0, report)
    }
}

pub fn replay(input: impl BufRead, path: &Path) -> (u8, Value) {
    let Ok(mut file) = File::create_new(path) else {
        return (1, json!({"error":"store_create_error","complete":false}));
    };
    collect(input, &mut file)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{self, Read};
    const DATA: &str = include_str!("../tests/fixtures/events.jsonl");
    fn records(n: usize) -> String {
        let first = DATA.lines().next().unwrap();
        (0..n)
            .map(|i| format!("{}\n", first.replace("e1", &format!("id{i}"))))
            .collect()
    }
    #[test]
    fn deterministic_pressure() {
        let data = records(65);
        let mut a = Vec::new();
        let mut b = Vec::new();
        let (status, r) = collect(data.as_bytes(), &mut a);
        assert_eq!(status, 0);
        assert_eq!(
            r,
            json!({"queue_peak":32,"full_batches":2,"written":65,"accepted":65,"unwritten":0,"complete":true})
        );
        assert_eq!(collect(a.as_slice(), &mut b), (0, r));
        assert_eq!(a, b);
    }
    #[test]
    fn scoped_duplicates() {
        let line = DATA.lines().next().unwrap();
        let data = format!(
            "{line}\n{}\n{}\n{line}",
            line.replace("boot-a", "boot-b"),
            line.replace("synthetic-01", "other")
        );
        let (code, r) = collect(data.as_bytes(), &mut io::sink());
        assert_eq!(code, 1);
        assert_eq!(r["error"], "duplicate_event");
        assert_eq!(r["line"], 4);
        assert_eq!(r["unwritten"], 3);
    }
    #[test]
    fn storage_limit() {
        let (_, r) = collect(records(LIMIT + 1).as_bytes(), &mut io::sink());
        assert_eq!(r["error"], "store_limit");
        assert_eq!(r["written"], LIMIT);
    }
    struct Disconnected;
    impl Read for Disconnected {
        fn read(&mut self, _: &mut [u8]) -> io::Result<usize> {
            Err(io::ErrorKind::ConnectionReset.into())
        }
    }
    #[test]
    fn disconnect() {
        let input = io::BufReader::new(DATA.as_bytes().chain(Disconnected));
        let (status, r) = collect(input, &mut io::sink());
        assert_eq!(status, 1);
        assert_eq!(r["unwritten"], 5);
        assert_eq!(r["complete"], false);
    }
    #[test]
    fn failed_batch() {
        let (status, r) = collect(records(BATCH).as_bytes(), &mut &mut [0u8; 10][..]);
        assert_eq!(status, 1);
        assert_eq!(r["error"], "store_write_error");
        assert_eq!(r["unwritten"], BATCH);
    }
}
