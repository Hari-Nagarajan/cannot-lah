# CannotLah

Enterprise networks depend on third-party routers, cameras, printers and
power distribution units (PDUs). Network teams can install every available
update and still have vulnerable devices. They rely on vendors to fix
firmware bugs and keep supporting older hardware.

**I built CannotLah to stop a bug in one service from giving an attacker
control of the whole device.** I started with the GL.iNet Beryl AX travel
router’s admin panel because it handles requests from the network and
has access to sensitive settings. A bug in the code that handles a file
upload shouldn’t let someone run commands as root.

AI coding agents make it economical for the community to build a security
profile once per model and firmware version and share it with everyone
running that build.

[Quickstart](#quickstart) · [How it works](#how-cannotlah-works) · [64 CVEs](#interactive-cve-examples) · [Rule examples](#rule-examples) · [Project scope](#project-scope) · [Development](DEVELOPMENT.md)

## How CannotLah works

Different bugs can give an attacker the same power. If a service never
needs to launch another program, I can block that action whether the
attacker exploits a known vulnerability or a bug nobody has found yet.

On the Beryl AX, nginx workers serve the admin pages and handle API
requests. CannotLah runs each worker without root privileges and uses
Linux namespaces to limit which files and network interfaces it can see.

When a worker needs privileged access, it sends a request to a separate
[broker](targets/gl-mt3000/ubus-broker.rs). The broker checks the session,
the operation and its arguments.

A [compromised worker](docs/architecture.md#attacker-model) still serves
the login page. It can show a fake form to steal a password or reuse a
session token from your browser. That’s why the broker checks more than
your identity. Even with an administrator’s session, the worker can read
the router’s DNS settings but can’t change where it sends DNS queries.

[![Four Beryl AX examples. CannotLah blocks private downloads, program launches by the upload parser, unlisted RPC scripts and shell launches from the log viewer. Select the diagram to compare each attack with a normal request.](docs/attack-path.svg)][diagram]

- A [seccomp filter](targets/gl-mt3000/worker-filter.rs) blocks the worker
  from launching programs through `execve` or `execveat`.
- [eBPF rules](docs/architecture.md#network-rules-for-the-web-server) let
  nginx reply to your browser but block new outbound IPv4 and IPv6
  connections, including from the master process.

[Explore the interactive diagram][diagram] · [Compare Linux security tools](docs/architecture.md#retrofitting-vendor-firmware)

## Project scope

The current rules cover the admin panel and its helpers. Other services
need their own rules. For example, a DNS resolver needs to send queries
to upstream servers. Applying the web server’s outbound connection rules
to the resolver would break DNS.

I’m targeting Linux devices where the owner has root access over SSH.
The [kernel](docs/architecture.md#supported-hardware) needs
namespaces, seccomp and eBPF. On locked-down devices, the vendor would
need to integrate the controls into the firmware.

CannotLah currently supports the **GL.iNet Beryl AX (GL-MT3000)** running
factory firmware `4.9.0-op24`. In [router tests](docs/testing.md#web-panel),
CannotLah blocked commands through LuCI and the log viewer, execution of
uploaded files and downloads of private files. Those four actions appear
in [eight reported vulnerabilities](docs/impact-coverage.md#router-results).
Reading the time zone list took [31 microseconds longer](docs/testing.md#performance)
per request on average, an increase of **0.8%**.

## Interactive CVE examples

[Explore 64 CVEs](https://cannot-lah.github.io/attack-path.html#cves) across the [46 GL.iNet reports and 18 cross-vendor reports](docs/impact-coverage.md).
Search by CVE number, vendor or component, or use the arrows to browse four at a time.
Switch between **Attack path** and **Normal request**, then select **Router cutaway**
to follow the same request through the model. Copy the page URL to share a CVE.

For example, compare the [OpenVPN import](https://cannot-lah.github.io/attack-path.html#cves/CVE-2026-11406)
and [Cisco IOS XE account creation](https://cannot-lah.github.io/attack-path.html#cves/CVE-2023-20198)
examples. The first checks profile data. The second checks who can create an account.

## Rule examples

An admin and a viewer both have valid sessions. Can both change DNS?
The `allow_operation` function accepts the admin's request and rejects the
viewer's. The `confirm_change` function then checks that the observed DNS
address matches the approved value.

[Explore all nine rules](https://cannot-lah.github.io/attack-path.html#rules).
Pick a rule and switch between **Rejected request** and **Accepted request**.
Use **Router cutaway** to follow the same request through the router.
Drag the timeline to inspect a step, or press 1–9 to change rules.

| What the rule checks | Example decision |
| --- | --- |
| Session and role | Reject an expired admin session. |
| Privileged helpers | Accept a request for ten log lines. Reject extra command arguments. |
| Service permissions | Let the DNS service resolve names. Reject a request to open a VPN tunnel. |
| Firmware input | Reject a vendor update below the rollback floor. |
| Secret access | Accept a DDNS token read by the DDNS service. Reject the same read by the panel worker. |
| Network and account changes | Reject a change when the readback differs from the request. |
| Persistence and outbound connections | Accept the maintenance job that rotates logs. Reject an unlisted DDNS destination. |
| Traffic and LAN access | Accept a reply to an existing client. Reject a new SSH connection into the LAN. |
| Storage writes | Accept a maintenance status update under `/run`. Reject a flash write. |

Run the [rule tests](tests/test_backlog_rules.py) with
`python3 -B -m unittest tests.test_backlog_rules`.
See the [nine functions](tools/backlog_rules.py) and their
[return conditions](docs/architecture.md#backlog-rule-functions).

## Sharing the work

The expensive part is figuring out which permissions each service needs.
I use coding agents to trace requests through the
firmware, draft rules and write tests for the features I use.

I share the rules, compatibility tests and recovery procedure as a security
profile. When a vendor ships an update, the next person can run the tests
against the new firmware and see which rules need to change.

Enterprise PDUs are one place I’d like to try this approach. In a data center,
the same PDU can power several servers and switches. [Claroty researchers][pdu]
found flaws in Dataprobe’s iBoot-PDU that let an attacker run code
without signing in, either through the web interface or through the cloud
management service. An attacker could cut power to everything plugged
into the unit.

### What a profile looks like

There is no single profile file. For the Beryl AX, the rules live in
[`targets/gl-mt3000`](targets/gl-mt3000), next to the startup and recovery code.

| File | What it limits |
| --- | --- |
| [`rpc-guard.lua`](targets/gl-mt3000/rpc-guard.lua) | Which panel calls can run |
| [`worker-filter.rs`](targets/gl-mt3000/worker-filter.rs) | Which system calls a worker can make |
| [`panel_network.rs`](targets/gl-mt3000/panel_network.rs) | Which network connections nginx and its helpers can open |
| [`ubus-broker.rs`](targets/gl-mt3000/ubus-broker.rs) | Which privileged requests a worker can make |

An opt-in [factory-compatible upload guard](targets/gl-mt3000/factory-upload-guard.lua)
stages replacement upload routes for the factory panel. It preserves the
factory worker's broader file permissions and is separate from the confined
profile above. Its [firmware VM test](tests/firmware/README.md#how-the-comparison-works)
checks unauthenticated deletion and ordinary staged uploads.
On a verified factory GL-MT3000, `make factory-upload-install` applies this
bundle with a 240-second automatic rollback window. It tests no-session
uploads on the router before committing. Use `make factory-upload-status`
to inspect the state and `make factory-upload-rollback` to restore the pinned
factory routes. Rollback retains the inactive wrapper files and backup for
inspection. These commands are separate from `make deploy`.

This excerpt from `rpc-guard.lua` shows one group of read-only panel calls.

```lua
  local reads = {
    cable = { get_ports_config = true },
    ddns = { get_config = true },
    dns = { get_config = true },
    dpi = { get_subscribe_popup = true },
    edgerouter = { get_config = true, get_status = true },
    lan = { get_config_list = true },
    ['local-access'] = { get_config = true },
    logread = { get_config = true, get_module_name = true },
    luci = { get_status = true },
    network = { get_advance_config = true, get_netnat_config = true },
    system = { get_info = true, get_load = true, get_network_status = true,
               get_status = true, get_timezone_config = true, get_timezone_list = true },
    ui = { check_initialized = true, get_lang = true, get_menu_list = true },
    upgrade = { get_config = true, get_online_upgrade_status = true },
    wifi = { get_config = true, get_status = true }
  }
```

These calls take no arguments. A separate list covers calls that accept
arguments, such as reading the log. When `live_board` is enabled, the guard
handles additional calls, including `ui.load_locales`, before checking
either list. It rejects unrecognized calls such as `system.set_password`.
The guard runs inside the worker, so the other three controls must still
hold if an attacker takes over the worker.

### Contribute a profile

You can improve the Beryl AX profile or add another device or firmware
version. Only the Beryl AX on `4.9.0-op24` works today.

1. Fork the repository. Follow the [setup](DEVELOPMENT.md#setup) and
   [contribution guide](CONTRIBUTING.md). For a new device or firmware
   version, read [what it needs](#add-a-device-or-firmware-version) first.
2. Pick one feature and find the calls, files and connections it needs.
   Allow only those.
3. Add a test for what the rule allows and one for what it blocks. For Beryl
   AX panel calls, add both to [`tests/rpc_guard.lua`](tests/rpc_guard.lua) and update the
   `rpc-guard.lua` checksum in [`tests/test_panel_trial.py`](tests/test_panel_trial.py).
4. Run `./cannotlah-dev test run --suite verify`. It doesn’t need a router.
   For Beryl AX panel calls, also run the [firmware tests](tests/firmware/README.md) on
   an Apple silicon Mac. They run `rpc_guard.lua` and compare the panel with
   the factory version.
5. Open a pull request. Include the model, firmware version, test results and
   how to restore the device. List [router results](DEVELOPMENT.md#test-the-beryl-ax)
   separately and say what you didn’t test.

#### Add a device or firmware version

Create a new directory under `targets/` and leave the Beryl AX profile as it is.
The new profile needs:

- checks that stop it on any other model or firmware version
- rules for the services it restricts, with tests for each rule
- startup code that applies the rules before the service takes requests
- recovery code that restores the factory services without your computer
- results from the real device, including a recovery test

The tooling is still written for the Beryl AX, so you’ll need to extend it too.
`make gates` rejects any other directory under `targets/` until you update
[`source_checks.py`](tools/source_checks.py) and its test. The build, deploy,
device and firmware test code also use `gl-mt3000` paths. Start with the
[`Makefile`](Makefile), [`Cargo.toml`](Cargo.toml),
[`web_deploy.py`](tools/web_deploy.py), [`device.py`](tools/device.py) and
[`run.py`](tests/firmware/run.py).

## Why this matters

In [one campaign][dns], attackers changed DNS settings on home and office
routers to steal passwords and email from other computers on the network.
[Arizona State University][asu] estimates that **over a million routers
and cameras** online remain vulnerable even with the latest firmware.

[Cisco Talos][patch] reported an Archer AX53 router flaw to TP-Link on
January 12, 2026. TP-Link released a patch on April 8, **86 days later**.
Across the vulnerabilities in [Mandiant’s 2026 report][mtrends], attackers
began exploiting flaws an average of **seven days before a patch was
available**. Restricting a service in advance gives teams time to test
a fix before rolling it out.

## Quickstart

### Requirements

- **Router:** GL.iNet Beryl AX (GL-MT3000) with factory firmware `4.9.0-op24`,
  about 60 MB of free storage and 64 MB of available memory.
- **Access:** the router’s administrator password and root SSH access with a key.
- **Connection:** an Ethernet cable from your computer to the router’s LAN port.
- **Computer:** a Mac. The deploy command checks the connection with the
  macOS `ipconfig` tool.
- **Build tools:** Python 3.9 or later, Git, Make, `shasum`, a C compiler and
  rustup. The [setup steps](DEVELOPMENT.md#setup) install Rust 1.94.0 and the
  ARM64 target.

### Set up the router

1. Plug in the router and connect your Mac to its LAN port.
2. Open the admin panel, set an administrator password and update the factory firmware to `4.9.0-op24`.
3. Enable SSH on the LAN and add your Mac’s public key for root access.
4. Connect once over SSH to verify the router’s host key and confirm that your key works.

### Configure your Mac

[Install the build tools](DEVELOPMENT.md#setup), then create a file named
`.env` in the repository root. Replace these example values with your own.

```dotenv
CANNOTLAH_ROUTER=192.168.8.1
CANNOTLAH_INTERFACE=en5
CANNOTLAH_SOURCE_IP=192.168.8.100
CANNOTLAH_SSH_KEY=~/.ssh/id_ed25519
```

`CANNOTLAH_SOURCE_IP` is your Mac’s IP address on the Ethernet interface.

### Deploy

**The router will reboot once.** CannotLah applies the restrictions to the
existing admin panel at every boot. It disables the separate LuCI server
and [blocks live DNS and routing changes](docs/architecture.md#worker-permissions).

**Automatic recovery.** If the Mac disconnects before confirmation, the
router’s guard restores factory services after four minutes on that boot.

Run the following command from the repository root. Enter the administrator
password when prompted and stay connected until you see `Committed`.

```sh
make deploy
```

### Check or undo the deployment

| Command | Result |
| --- | --- |
| `make deploy-status` | Checks the running panel. A verified installation reports `committed`. |
| `make rollback` | Restores factory nginx and the previous LuCI startup state. Keeps the package for inspection. |
| `make uninstall` | Restores the factory services and removes CannotLah’s package and recovery hook. Reports `absent`. |

If you lose the connection, reconnect and run `make deploy-status`. If it still
reports `pending` or `restoring` after four minutes, run `make rollback` and
confirm `restored`. Run `make uninstall` before deploying again.
See [startup and recovery](docs/architecture.md#startup-and-recovery).

## Further reading

- [Router demo](docs/demo.md) and [test results](docs/testing.md)
- [Architecture](docs/architecture.md) and [glossary](docs/architecture.md#glossary)
- [Router experiments](DEVELOPMENT.md#router-experiments) and [offline CLI examples](DEVELOPMENT.md#cli-examples)
- [Mozilla Public License 2.0](LICENSE)

[diagram]: https://cannot-lah.github.io/attack-path.html
[pdu]: https://claroty.com/team82/research/jumping-nat-to-shut-down-electric-devices
[asu]: https://news.engineering.asu.edu/2026/07/researchers-race-against-routers-and-hackers/
[mtrends]: https://cloud.google.com/blog/topics/threat-intelligence/m-trends-2026
[patch]: https://talos.talosintelligence.com/vulnerability_reports/TALOS-2025-2306
[dns]: https://www.justice.gov/opa/pr/justice-department-conducts-court-authorized-disruption-dns-hijacking-network-controlled
