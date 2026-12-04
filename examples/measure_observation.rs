//! Host timing at the SSH stream boundary, before replay validation.
use std::{
    fs::File,
    io::{BufRead, BufReader, Read, Write},
    path::Path,
    process::{Command, Stdio},
    time::Instant,
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn line(input: &mut impl BufRead) -> Result<String> {
    let mut s = String::new();
    input.take(4097).read_line(&mut s)?;
    if !s.ends_with('\n') || s.len() > 4096 {
        return Err("truncated or oversized benchmark frame".into());
    }
    s.pop();
    Ok(s)
}
fn main() -> Result<()> {
    let dir = std::env::args().nth(1).ok_or("missing output directory")?;
    let dir = Path::new(&dir);
    let mut times = File::create_new(dir.join("times"))?;
    let mut summaries = File::create_new(dir.join("trials"))?;
    let mut ssh = Command::new("sh")
        .args(["targets/gl-mt3000/trace.sh", "batch"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()?;
    let mut tx = ssh.stdin.take().unwrap();
    let mut rx = BufReader::new(ssh.stdout.take().unwrap());
    let mut collector = Command::new("bin/cannotlah")
        .arg("replay")
        .arg(dir.join("events.jsonl"))
        .stdin(Stdio::piped())
        .stdout(File::create_new(dir.join("collector.json"))?)
        .spawn()?;
    let mut events = collector.stdin.take().unwrap();
    let origin = Instant::now();
    let now = || origin.elapsed().as_nanos() as i128;
    let mut clocks = File::create_new(dir.join("clocks"))?;
    let mut sync = |rx: &mut BufReader<_>| -> Result<()> {
        let mut best = (i128::MAX, 0, 0);
        for _ in 0..12 {
            let start = now();
            tx.write_all(b"tick\n")?;
            let remote = line(rx)?.parse::<i128>()?;
            let end = now();
            let mid = (start + end) / 2;
            best = best.min((end - start, mid, mid - remote));
        }
        writeln!(clocks, "{} {} {}", best.0, best.1, best.2)?;
        Ok(())
    };
    if line(&mut rx)? != "READY" {
        return Err("startup failed".into());
    }
    sync(&mut rx)?;
    for i in 0..=570 {
        let s = line(&mut rx)?;
        let received = now();
        if s == "SYNC" {
            sync(&mut rx)?;
            break;
        }
        if i == 570 {
            return Err("extra frames".into());
        }
        if let Some(trial) = s.strip_prefix('#') {
            writeln!(summaries, "{trial}")?
        } else {
            writeln!(events, "{s}")?;
            writeln!(times, "{received}")?
        }
    }
    drop(events);
    drop(tx);
    let collected = collector.wait()?;
    if !ssh.wait()?.success() || !collected.success() {
        return Err("incomplete capture".into());
    }
    Ok(())
}
