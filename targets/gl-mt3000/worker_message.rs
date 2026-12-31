//! Worker-side wire format. The parent validates every field independently.
use super::*;

pub(super) enum Message<'a> {
    Language,
    Board(&'a str, u8, u32),
    Led(&'a str, Option<bool>),
    Fixed(&'a [u8]),
    Status(&'a str),
    Log(&'a str),
    RouteConfig(&'a str),
    DnsConfig(&'a str),
    Firmware {
        online: bool,
        sid: &'a str,
    },
    Install(&'a FirmwareInstallRequest),
    Route {
        live: bool,
        request: &'a EdgeRouteRequest,
    },
    Upgrade {
        sid: &'a str,
        prompt: bool,
        upgrade_enable: bool,
    },
    SetLanguage {
        live: bool,
        sid: &'a str,
        lang: &'a str,
    },
    Dns {
        live: bool,
        request: &'a DnsAutoRequest,
    },
}

impl Message<'_> {
    pub(super) fn call(self, broker: &mut UnixStream) -> io::Result<Vec<u8>> {
        self.write(broker)?;
        read_broker_response(broker)
    }
    fn write(self, broker: &mut UnixStream) -> io::Result<()> {
        let (op, sid, args) = match self {
            Self::Language => return broker.write_all(b"J"),
            Self::Fixed(data) => {
                let size = u16::try_from(data.len()).map_err(invalid_input)?;
                broker.write_all(b"F")?;
                broker.write_all(&size.to_be_bytes())?;
                return broker.write_all(data);
            }
            Self::Led(sid, state) => (
                match state {
                    None => b'I',
                    Some(false) => b'B',
                    Some(true) => b'A',
                },
                sid,
                vec![],
            ),
            Self::Board(sid, code, group) => {
                let mut fields = vec![code];
                fields.extend_from_slice(&group.to_be_bytes());
                (b'K', sid, fields)
            }
            Self::Status(sid) => (b'S', sid, vec![]),
            Self::Log(sid) => (b'G', sid, vec![]),
            Self::RouteConfig(sid) => (b'V', sid, vec![]),
            Self::DnsConfig(sid) => (b'Y', sid, vec![]),
            Self::Firmware { online, sid } => (if online { b'O' } else { b'C' }, sid, vec![]),
            Self::Route { live, request } => (
                if live { b'Q' } else { b'E' },
                request.sid.as_str(),
                edge_route_bytes(request),
            ),
            Self::Upgrade {
                sid,
                prompt,
                upgrade_enable,
            } => (b'U', sid, vec![prompt as u8, upgrade_enable as u8]),
            Self::Install(r) => (
                b'P',
                r.sid.as_str(),
                vec![r.keep_config as u8, r.keep_package as u8],
            ),
            Self::Dns { live, request: r } => (
                if live { b'T' } else { b'D' },
                r.sid.as_str(),
                vec![
                    r.force_dns as u8,
                    r.override_vpn as u8,
                    r.rebind_protection as u8,
                ],
            ),
            Self::SetLanguage { live, sid, lang } => {
                let code = match lang {
                    "de" => 1,
                    "en" => 2,
                    "es" => 3,
                    "it" => 4,
                    "ja" => 5,
                    "zh-cn" => 6,
                    "zh-tw" => 7,
                    _ => return Err(invalid_input("unexpected language")),
                };
                (if live { b'R' } else { b'L' }, sid, vec![code])
            }
        };
        let size = u8::try_from(sid.len()).map_err(invalid_input)?;
        broker.write_all(&[op, size])?;
        broker.write_all(sid.as_bytes())?;
        broker.write_all(&args)
    }
}

pub(super) fn edge_route_bytes(request: &EdgeRouteRequest) -> Vec<u8> {
    let mut bytes = vec![request.enable as u8, request.ignore as u8];
    if request.enable {
        bytes.extend(request.ip.expect("validated route IP").octets());
        bytes.extend(request.netmask.expect("validated route mask").octets());
        bytes.extend(request.gateway.expect("validated route gateway").octets());
        bytes.push(request.dns.len() as u8);
        for address in &request.dns {
            bytes.extend(address.octets());
        }
    }
    bytes
}

fn read_broker_response(broker: &mut UnixStream) -> io::Result<Vec<u8>> {
    let mut size = [0; 4];
    broker.read_exact(&mut size)?;
    let size = u32::from_be_bytes(size) as usize;
    if size == 0 || size > MAX_RESPONSE as usize {
        return Err(invalid_data("invalid broker response length"));
    }
    let mut response = vec![0; size];
    broker.read_exact(&mut response)?;
    Ok(response)
}

#[test]
fn operation_bytes_are_stable() {
    let sid = "0123456789abcdef";
    let dns = DnsAutoRequest {
        sid: sid.into(),
        force_dns: true,
        override_vpn: false,
        rebind_protection: true,
    };
    let install = FirmwareInstallRequest {
        sid: sid.into(),
        keep_config: true,
        keep_package: true,
    };
    let route = EdgeRouteRequest {
        sid: sid.into(),
        enable: false,
        ignore: false,
        ip: None,
        netmask: None,
        gateway: None,
        dns: vec![],
    };
    use Message::*;
    for (msg, op, args) in [
        (Language, b'J', &[][..]),
        (Fixed(b"abc"), b'F', b"\x00\x03abc"),
        (Led(sid, None), b'I', &[]),
        (Led(sid, Some(false)), b'B', &[]),
        (Led(sid, Some(true)), b'A', &[]),
        (Board(sid, 1, 256), b'K', &[1, 0, 0, 1, 0]),
        (Status(sid), b'S', &[]),
        (Log(sid), b'G', &[]),
        (RouteConfig(sid), b'V', &[]),
        (DnsConfig(sid), b'Y', &[]),
        (Firmware { online: true, sid }, b'O', &[]),
        (Firmware { online: false, sid }, b'C', &[]),
        (Install(&install), b'P', &[1, 1]),
        (
            Upgrade {
                sid,
                prompt: true,
                upgrade_enable: false,
            },
            b'U',
            &[1, 0],
        ),
        (
            SetLanguage {
                live: false,
                sid,
                lang: "de",
            },
            b'L',
            &[1],
        ),
        (
            SetLanguage {
                live: true,
                sid,
                lang: "zh-tw",
            },
            b'R',
            &[7],
        ),
        (
            Route {
                live: true,
                request: &route,
            },
            b'Q',
            &[0, 0],
        ),
        (
            Route {
                live: false,
                request: &route,
            },
            b'E',
            &[0, 0],
        ),
        (
            Dns {
                live: true,
                request: &dns,
            },
            b'T',
            &[1, 0, 1],
        ),
        (
            Dns {
                live: false,
                request: &dns,
            },
            b'D',
            &[1, 0, 1],
        ),
    ] {
        let (mut tx, mut rx) = UnixStream::pair().unwrap();
        rx.write_all(b"\0\0\0\x02ok").unwrap();
        assert_eq!(msg.call(&mut tx).unwrap(), b"ok");
        drop(tx);
        let mut actual = Vec::new();
        rx.read_to_end(&mut actual).unwrap();
        let mut expected = vec![op];
        if !matches!(op, b'F' | b'J') {
            expected.extend_from_slice(b"\x100123456789abcdef");
        }
        expected.extend_from_slice(args);
        assert_eq!(actual, expected)
    }
}
