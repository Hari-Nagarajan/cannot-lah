//! Decode the private worker protocol independently of the untrusted parser.
use super::*;

enum Operation {
    Language,
    Board(String, u8, u32),
    Led(String, Option<bool>),
    Fixed(Vec<u8>),
    LocalFirmware(String),
    OnlineFirmware(String),
    Log(String),
    Status(String),
    RouteConfig(String),
    DnsConfig(String),
    Install(FirmwareInstallRequest),
    Route {
        live: bool,
        request: EdgeRouteRequest,
    },
    Upgrade {
        sid: String,
        flags: [bool; 2],
    },
    SetLanguage {
        live: bool,
        sid: String,
        lang: &'static str,
    },
    Dns {
        live: bool,
        request: DnsAutoRequest,
    },
}

fn flags<const N: usize>(reader: &mut UnixStream) -> io::Result<[bool; N]> {
    let mut values = [0; N];
    reader.read_exact(&mut values)?;
    if values.iter().any(|v| *v > 1) {
        return Err(invalid_data("invalid boolean flag"));
    }
    Ok(values.map(|v| v != 0))
}

fn session(reader: &mut UnixStream) -> io::Result<String> {
    let mut size = [0];
    reader.read_exact(&mut size)?;
    if !(16..=128).contains(&size[0]) {
        return Err(invalid_data("invalid SID length"));
    }
    let mut bytes = vec![0; size[0] as usize];
    reader.read_exact(&mut bytes)?;
    let sid = String::from_utf8(bytes).map_err(invalid_data)?;
    if !valid_sid(&sid) {
        return Err(invalid_data("invalid SID bytes"));
    }
    Ok(sid)
}

impl Operation {
    fn read(broker: &mut UnixStream) -> io::Result<Option<Self>> {
        let mut code = [0];
        if broker.read(&mut code)? == 0 {
            return Ok(None);
        }
        let [op] = code;
        Ok(Some(match op {
            b'I' => Self::Led(session(broker)?, None),
            b'B' => Self::Led(session(broker)?, Some(false)),
            b'A' => Self::Led(session(broker)?, Some(true)),
            b'K' => {
                let sid = session(broker)?;
                let mut fields = [0; 5];
                broker.read_exact(&mut fields)?;
                let [code, a, b, c, d] = fields;
                let group = u32::from_be_bytes([a, b, c, d]);
                if !board::valid(code, group) {
                    return Err(invalid_data("invalid board operation"));
                }
                Self::Board(sid, code, group)
            }
            b'J' => Self::Language,
            b'F' => {
                let mut size = [0; 2];
                broker.read_exact(&mut size)?;
                let size = u16::from_be_bytes(size) as usize;
                if size == 0 || size > MAX_REQUEST {
                    return Err(invalid_data("invalid fixed request length"));
                }
                let mut request = vec![0; size];
                broker.read_exact(&mut request)?;
                if role_for(&request).is_none() {
                    return Err(invalid_data("fixed request rejected"));
                }

                Self::Fixed(request)
            }
            b'C' => Self::LocalFirmware(session(broker)?),
            b'O' => Self::OnlineFirmware(session(broker)?),
            b'G' => Self::Log(session(broker)?),
            b'S' => Self::Status(session(broker)?),
            b'V' => Self::RouteConfig(session(broker)?),
            b'Y' => Self::DnsConfig(session(broker)?),
            b'P' => {
                let sid = session(broker)?;
                let [keep_config, keep_package] = flags(broker)?;
                if keep_config != keep_package {
                    return Err(invalid_data("invalid firmware install flags"));
                }
                Self::Install(FirmwareInstallRequest {
                    sid,
                    keep_config,
                    keep_package,
                })
            }
            b'E' | b'Q' => {
                let sid = session(broker)?;
                Self::Route {
                    live: op == b'Q',
                    request: read_edge_route(broker, sid)?,
                }
            }
            b'U' => Self::Upgrade {
                sid: session(broker)?,
                flags: flags(broker)?,
            },
            b'L' | b'R' => {
                let sid = session(broker)?;
                let mut language = [0];
                broker.read_exact(&mut language)?;
                let lang = match language[0] {
                    1 => "de",
                    2 => "en",
                    3 => "es",
                    4 => "it",
                    5 => "ja",
                    6 => "zh-cn",
                    7 => "zh-tw",
                    _ => return Err(invalid_data("invalid language code")),
                };

                Self::SetLanguage {
                    live: op == b'R',
                    sid,
                    lang,
                }
            }
            b'D' | b'T' => {
                let sid = session(broker)?;
                let [force_dns, override_vpn, rebind_protection] = flags(broker)?;
                Self::Dns {
                    live: op == b'T',
                    request: DnsAutoRequest {
                        sid,
                        force_dns,
                        override_vpn,
                        rebind_protection,
                    },
                }
            }
            _ => return Err(invalid_data("invalid operation code")),
        }))
    }

    fn execute(self, socket: &Path) -> io::Result<Vec<u8>> {
        Ok(match self {
            Self::Fixed(request) => forward(&request)?,
            Self::Led(sid, state) => reply("live_led", live_led(socket, &sid, state))?,
            Self::Board(sid, code, group) => {
                reply("board", board::execute(socket, &sid, code, group))?
            }
            Self::Language => reply("get_lang_live", get_live_language())?,
            Self::DnsConfig(sid) => reply("get_dns_rebind_live", live_dns_rebind(&sid))?,
            Self::RouteConfig(sid) => reply("get_edgerouter_live", live_edgerouter_config(&sid))?,
            Self::LocalFirmware(sid) => reply(
                "check_firmware_local",
                check_staged_firmware(socket, &sid, false),
            )?,
            Self::OnlineFirmware(sid) => {
                reply("check_firmware_online", check_online_metadata(socket, &sid))?
            }
            Self::Log(sid) => reply(
                "read_system_log",
                Ok(serde_json::from_slice(&call_operation(b"G", &sid)?)?),
            )?,
            Self::Status(sid) => respond("edgerouter_status", read_edge_status(socket, &sid)),
            Self::Install(request) => match prepare_firmware_install(socket, &request) {
                Ok(true) => {
                    eprintln!(
                        "install_preflight=passed factory_sysupgrade_option={} flash_not_started=yes",
                        if request.keep_config {
                            "keep"
                        } else {
                            "discard"
                        }
                    );
                    b"{\"res\":{\"code\":-32000,\"data\":null}}".to_vec()
                }
                Ok(false) => {
                    eprintln!("install_preflight=denied");
                    b"{\"res\":{\"code\":-32000,\"data\":null}}".to_vec()
                }
                Err(error) => {
                    eprintln!("install_preflight=failed:{error}");
                    b"{\"res\":{\"code\":-32603,\"data\":null}}".to_vec()
                }
            },

            Self::Route { live, request } => {
                let sid = &request.sid;
                let operation_name = if live {
                    "set_edgerouter_live"
                } else {
                    "set_edgerouter_shadow"
                };
                let result = if live {
                    if fixed_live_edge_route(&request)
                        && env::var("CANNOTLAH_LIVE_ROUTE").as_deref() == Ok("1")
                    {
                        call_operation(b"Q", sid).map(|r| r == [1])
                    } else {
                        Ok(false)
                    }
                } else {
                    set_shadow_edgerouter(socket, &request)
                };

                respond(
                    operation_name,
                    result.map(|ok| ok.then(|| UPGRADE_CONFIG_OK.to_vec())),
                )
            }
            Self::Upgrade {
                sid,
                flags: [first, second],
            } => reply(
                "set_upgrade_config_shadow",
                set_shadow_upgrade_config(socket, &sid, first, second)
                    .map(|ok| ok.then(|| json!({}))),
            )?,
            Self::SetLanguage { live, sid, lang } => {
                let (name, result) = if live {
                    ("set_lang_live", set_live_language(socket, &sid, lang))
                } else {
                    ("set_lang", set_shadow_language(socket, &sid, lang))
                };
                reply(name, result.map(|ok| ok.then(|| json!({"lang":lang}))))?
            }
            Self::Dns { live, request } => {
                let result = if live {
                    if env::var("CANNOTLAH_LIVE_DNS").as_deref() == Ok("1") {
                        call_operation(
                            &[
                                b'T',
                                request.force_dns as u8,
                                request.override_vpn as u8,
                                request.rebind_protection as u8,
                            ],
                            &request.sid,
                        )
                        .map(|r| r == [1])
                    } else {
                        Ok(false)
                    }
                } else {
                    set_shadow_dns_rebind(socket, &request)
                };
                reply(
                    if live {
                        "set_dns_rebind_live"
                    } else {
                        "set_dns_rebind"
                    },
                    result.map(|ok| {
                        ok.then(|| json!({"rebind_protection":request.rebind_protection}))
                    }),
                )?
            }
        })
    }
}

fn reply(name: &str, result: io::Result<Option<Value>>) -> io::Result<Vec<u8>> {
    let encoded = match result {
        Ok(Some(data)) => Ok(Some(serde_json::to_vec(
            &json!({"res":{"code":0,"data":data}}),
        )?)),
        Ok(None) => Ok(None),
        Err(error) => Err(error),
    };
    Ok(respond(name, encoded))
}
fn respond(name: &str, result: io::Result<Option<Vec<u8>>>) -> Vec<u8> {
    match result {
        Ok(Some(bytes)) => {
            eprintln!("decision=allowed:cannotlah.{name}");
            bytes
        }
        Ok(None) => {
            eprintln!("decision=denied:cannotlah.{name}");
            br#"{"res":{"code":-32000,"data":null}}"#.to_vec()
        }
        Err(error) => {
            eprintln!("decision=failed:cannotlah.{name}:{error}");
            br#"{"res":{"code":-32603,"data":null}}"#.to_vec()
        }
    }
}
pub(super) fn parent_call(mut broker: UnixStream, socket: &Path) -> io::Result<()> {
    broker.set_read_timeout(Some(Duration::from_secs(7)))?;
    broker.set_write_timeout(Some(Duration::from_secs(7)))?;

    let Some(operation) = Operation::read(&mut broker)? else {
        return Ok(());
    };
    let output = operation.execute(socket)?;
    if output.is_empty() || output.len() > MAX_RESPONSE as usize {
        return Err(invalid_data("invalid response length"));
    }
    broker.write_all(&(output.len() as u32).to_be_bytes())?;
    broker.write_all(&output)
}

#[test]
fn worker_frames_are_checked_before_dispatch() {
    fn decode(data: &[u8]) -> io::Result<Option<Operation>> {
        let (mut tx, mut rx) = UnixStream::pair()?;
        tx.write_all(data)?;
        drop(tx);
        Operation::read(&mut rx)
    }
    assert!(matches!(
        decode(b"C\x100123456789abcdef"),
        Ok(Some(Operation::LocalFirmware(_)))
    ));
    for frame in [
        b"?".as_slice(),
        b"K\x100123456789abcdef\xff\x00\x00\x00\x00",
        b"K\x100123456789abcdef\x14\x00\x00\x00\x01",
        b"A\x100123456789abcde!",
        b"B\x00",
        b"I\x1001",
        b"F\x00\x01x",
        b"C\x100123456789abcde!",
        b"P\x100123456789abcdef\x01\x00",
        b"T\x100123456789abcdef\x00\x02\x00",
        b"L\x100123456789abcdef\x08",
        b"U\x100123456789abcdef\x00",
    ] {
        assert!(decode(frame).is_err())
    }
}
