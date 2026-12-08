//! Count completed socket I/O regardless of when the socket was opened.
//! Each attachment follows one task. No socket pointers or buffers are read.
use super::{Probe, Result, bpf, ins, pair};
use std::{
    fs,
    io::{Read, Write},
    net::{TcpListener, TcpStream, UdpSocket},
    os::{
        fd::{AsRawFd, FromRawFd, OwnedFd},
        unix::net::UnixStream,
    },
    thread,
    time::Duration,
};

// Linux 6.6 sock_{send,recv}_length. Counters are TCP, UDP, other IP.
// The same task is the sole writer. Return 1 to preserve perf delivery.
fn program(tid: i32, map: i32, receive: bool) -> Vec<u64> {
    let mut code = vec![
        ins(0xbf, 6, 1, 0, 0),
        ins(0x85, 0, 0, 0, 14),
        ins(0xbc, 0, 0, 0, 0),
        ins(0x55, 0, 0, -1, tid),
        ins(0x69, 2, 6, 16, 0),
        ins(0x15, 2, 0, 1, 2),
        ins(0x55, 2, 0, -1, 10),
        ins(0x61, 7, 6, 20, 0),
        ins(0xd6, 7, 0, -1, 0), // signed JMP32 ret <= 0
    ];
    if receive {
        code.extend([ins(0x61, 2, 6, 24, 0), ins(0x45, 2, 0, -1, 2)]);
    } // MSG_PEEK
    code.extend([
        ins(0x69, 8, 6, 18, 0),
        ins(0x62, 10, 0, -4, 0),
        ins(0xbf, 2, 10, 0, 0),
        ins(0x07, 2, 0, 0, -4),
        ins(0x18, 1, 1, 0, map),
        0,
        ins(0x85, 0, 0, 0, 1),
        ins(0x15, 0, 0, -1, 0),
        ins(0x15, 8, 0, 3, 6),
        ins(0x07, 0, 0, 0, 8),
        ins(0x15, 8, 0, 1, 17),
        ins(0x07, 0, 0, 0, 8),
        ins(0x79, 1, 0, 0, 0),
        ins(0x0f, 1, 7, 0, 0),
        ins(0x7b, 0, 1, 0, 0),
        ins(0xb7, 0, 0, 0, 1),
        ins(0x95, 0, 0, 0, 0),
    ]);
    let done = code.len() - 2;
    for (i, word) in code.iter_mut().enumerate() {
        if (*word >> 16) as u16 == u16::MAX {
            *word = (*word & !0xffff0000) | (((done - i - 1) as u64) << 16);
        }
    }
    code
}

fn lengths(tid: u32, receive: bool) -> Result<Probe> {
    let direction = if receive { "recv" } else { "send" };
    let path = format!("/sys/kernel/debug/tracing/events/sock/sock_{direction}_length");
    let format = fs::read_to_string(format!("{path}/format"))?.replace('\t', "");
    for field in [
        "__u16 family;offset:16;size:2;",
        "__u16 protocol;offset:18;size:2;",
        "int ret;offset:20;size:4;",
        "int flags;offset:24;size:4;",
    ] {
        if !format.contains(field) {
            return Err("unexpected socket length layout".into());
        }
    }
    let id = fs::read_to_string(format!("{path}/id"))?.trim().parse()?;
    let fd = bpf(0, &[pair(2, 4), pair(24, 1), 0], "socket byte counters")?;
    let map = unsafe { OwnedFd::from_raw_fd(fd) };
    let code = program(tid as i32, map.as_raw_fd(), receive);
    Probe::attach(tid, id, map, &code)
}

fn bytes(p: &Probe) -> Result<[u64; 3]> {
    let key = 0u32;
    let mut values = [0u64; 3];
    bpf(
        1,
        &[
            p.map.as_raw_fd() as u64,
            (&key as *const u32) as u64,
            values.as_mut_ptr() as u64,
            0,
        ],
        "read byte counters",
    )?;
    Ok(values)
}
pub struct Traffic {
    tx: Probe,
    rx: Probe,
}
impl Traffic {
    pub fn open(tid: u32) -> Result<Self> {
        Ok(Self {
            tx: lengths(tid, false)?,
            rx: lengths(tid, true)?,
        })
    }
    pub fn counts(&self) -> Result<[u64; 6]> {
        let [a, b, c] = bytes(&self.tx)?;
        let [d, e, f] = bytes(&self.rx)?;
        Ok([a, b, c, d, e, f])
    }
}

pub fn control() -> Result<()> {
    let listener = TcpListener::bind("127.0.0.1:0")?;
    let mut client = TcpStream::connect(listener.local_addr()?)?;
    let (mut server, _) = listener.accept()?;
    let udp = UdpSocket::bind("[::1]:0")?;
    udp.connect(udp.local_addr()?)?;
    let timeout = Some(Duration::from_secs(1));
    server.set_read_timeout(timeout)?;
    udp.set_read_timeout(timeout)?;
    let (mut local, mut peer) = UnixStream::pair()?;
    let watch = Traffic::open(std::process::id())?;
    local.write_all(b"ignored")?;
    peer.read_exact(&mut [0; 7])?;
    server.set_nonblocking(true)?;
    if server.read(&mut [0; 1]).unwrap_err().kind() != std::io::ErrorKind::WouldBlock {
        return Err("unexpected control read".into());
    }
    server.set_nonblocking(false)?;
    client.write_all(b"abc")?;
    server.peek(&mut [0; 3])?;
    server.read_exact(&mut [0; 3])?;
    thread::sleep(Duration::from_millis(200));
    let early = watch.counts()?;
    thread::sleep(Duration::from_millis(150));
    udp.send(b"later")?;
    let mut reply = [0; 5];
    if udp.recv(&mut reply)? != 5 || reply != *b"later" {
        return Err("delayed datagram missing".into());
    }
    client.write_all(b"late")?;
    server.read_exact(&mut [0; 4])?;
    let end = watch.counts()?;
    if early != [3, 0, 0, 3, 0, 0] || end != [7, 5, 0, 7, 5, 0] {
        return Err(format!("socket byte control mismatch {early:?} {end:?}").into());
    }
    println!(
        "existing_socket_control=passed early_tcp=3 delayed_tcp=4 delayed_udp=5 both_directions=yes"
    );
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    // Execute the emitted branches with a synthetic tracepoint and map.
    fn bucket(
        rx: bool,
        tid: u64,
        family: u64,
        protocol: u64,
        ret: i32,
        flags: u64,
    ) -> Option<(u64, u64)> {
        let code = program(77, 1, rx);
        let mut r = [0u64; 11];
        let mut pc = 0;
        loop {
            let word = code[pc];
            pc += 1;
            let dst = (word >> 8 & 15) as usize;
            let src = (word >> 12 & 15) as usize;
            let offset = (word >> 16) as u16;
            let imm = word >> 32;
            let jump = match word as u8 {
                0xbf | 0xbc => {
                    r[dst] = r[src];
                    false
                }
                0x85 => {
                    r[0] = match imm {
                        14 => tid,
                        1 => 8,
                        _ => panic!(),
                    };
                    false
                }
                0x69 | 0x61 => {
                    r[dst] = match offset {
                        16 => family,
                        18 => protocol,
                        20 => ret as u32 as u64,
                        24 => flags,
                        _ => panic!(),
                    };
                    false
                }
                0x55 => r[dst] != imm,
                0x15 => r[dst] == imm,
                0xd6 => r[dst] as i32 <= imm as i32,
                0x45 => r[dst] & imm != 0,
                0x07 => {
                    r[dst] += imm;
                    false
                }
                0x18 => {
                    pc += 1;
                    false
                }
                0x62 => false,
                0x79 => {
                    r[dst] = 0;
                    false
                }
                0x0f => {
                    r[dst] += r[src];
                    false
                }
                0x7b => return Some((r[dst] - 8, r[src])),
                0xb7 => {
                    r[dst] = imm;
                    false
                }
                0x95 => {
                    assert_eq!(r[0], 1);
                    return None;
                }
                _ => panic!("unknown opcode"),
            };
            if jump {
                pc += usize::from(offset)
            }
        }
    }

    #[test]
    fn socket_bytes_ignore_unrelated_tasks_non_ip_and_failed_io() {
        for rx in [false, true] {
            assert_eq!(bucket(rx, 78, 2, 6, 10, 0), None);
            assert_eq!(bucket(rx, 77, 1, 6, 10, 0), None);
            for ret in [-11, 0] {
                assert_eq!(bucket(rx, 77, 10, 17, ret, 0), None);
            }
            for family in [2, 10] {
                for (proto, offset) in [(6, 0), (17, 8), (132, 16)] {
                    assert_eq!(bucket(rx, 77, family, proto, 51, 0), Some((offset, 51)));
                }
            }
        }
        assert_eq!(bucket(true, 77, 2, 6, 7, 2), None);
    }
}
