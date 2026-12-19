# Compare two versions of the router panel on a Mac

These tests run the GL.iNet administration panel in isolated virtual machines (VMs).
Each VM is a temporary computer that runs on your Mac.
The tests compare the factory panel with a version that has fewer permissions.
They do not connect to a physical router.

**A successful test can reproduce a known failure.**
For example, the panel can report success when a setting stays the same.
The test checks the value again and compares it with the recorded result.

## Prepare the Mac

1. Use a Mac with Apple silicon.
2. Install the Xcode command line tools, including Swift.
3. Complete the [project setup](../../DEVELOPMENT.md#setup).
4. Put the GL-MT3000 `4.9.0-op24` beta 1 update image in `target/firmware-mt3000-op24-beta1.bin`.
   Alternatively, set `FIRMWARE` to the path of your local image.

Keep the image out of Git. Never supply a real router backup or password.
The [test program](run.py) checks the SHA-256 checksum of the image.

The first run downloads two Alpine Linux 3.22 files for ARM64 into `target/vm/`.
Keep `vmlinuz-virt` and `initramfs-virt` together for later use without a network.
If either checksum changes, the test stops. Restore the verified files or review the kernel update before you change the expected results.
The tested guest kernel is `6.12.115-0-virt`.

## Choose a test

Run one command from the project directory.

| Command | What it checks |
| --- | --- |
| `make firmware-vm` | Compare the two panels with the recorded results. |
| `make firmware-test` | Run the local program tests and the VM comparison. |
| `make firmware-parity` | Run both sets of tests. Fail if any result differs or an operation has only a dispatch check. |

A dispatch check identifies where a request goes. It does not run the operation.
The recorded results below cannot pass the strict compatibility check.

## How the comparison works

Each test starts with a new VM. The test runs three configurations twice for each panel.
This gives 12 VMs. Each has one processor, 768 MiB of memory and no network adapter.
The VM has no shared folders or permanent disks. Programs inside it can communicate with each other.

The Swift launcher uses Apple's Virtualization framework and a local signature.
The VM reads the factory file system from a read-only image. It writes changes to memory.
The test starts `ubusd`, `gl-ngx-session` and the nginx web server.
It uses a random password for that VM to sign in, send requests to `/rpc` and sign out.

Both panels listen on port 18086 on the VM's loopback interface.
The candidate uses the [same network policy as the temporary router panel](../../docs/architecture.md#network-rules-for-the-web-server).
The test checks the Linux control group of the nginx master and worker at startup and after a restart.

The test checks the home page and 370 other files against the image.
It checks the identity and permissions of the server process before and after each test.
These checks include the user ID, `NoNewPrivs` and `seccomp`. See the [glossary](../../docs/architecture.md#glossary).
The test does not check browser display, encrypted connections, initial setup or session expiry.
It checks the LuCI menu operations in the main panel. It does not sign in to the separate LuCI application.

All configurations specify automatic DNS settings for the write test.
The configured version also disables the indicator light and enables IPv6.
The VM uses a readable copy of the factory settings and a simplified nginx configuration.
The restricted version uses a worker filter, a broker, a FastCGI gate, an isolated CGI launcher and Lua adapters.
It tests only part of the proposed installation.

The private uHTTPd configuration contains only `uhttpd.main.listen_http` and `listen_https`.
The firewall also reads `listen_https`. The temporary router test accepts only `0.0.0.0:8080` and `0.0.0.0:8443`.

## Interpreting the 320 rows

[coverage.csv](coverage.csv) is both the per-method checklist and the expected
handler inventory. The runner checks the 320 method names in order against a
fixed SHA-256 digest of the factory UI inventory. It joins the `pair` values
with a single newline between entries and no trailing newline. Review any
change against the factory UI before updating the digest in [run.py](run.py).

| Inventory result | Methods | What the test observed |
| --- | ---: | --- |
| Read matched | 72 | The response or specified fields match the fixture in both guests |
| Write/readback | 4 | Language, DNS rebind, edge-route and upgrade preference writes changed the expected settings |
| Unchanged readback | 35 | A successful RPC reply was followed by unchanged state in the candidate |
| RPC error | 25 | The control succeeded and the candidate returned JSON-RPC error -32603 |
| HTTP 500 | 9 | Two reads and seven setters failed in the candidate |
| Dispatch only | 175 | Only the authenticated route and handler lookup were checked |

The 145 functional cases include 69 differences. The additional ui.get_lang
check is outside the 320 pairs. A test covers a particular request and
fixture. It cannot establish parity for every input, UI interaction,
service restart, physical effect or failure mode.

### Defaults and configured profiles

[dispatch.lua](dispatch.lua) intercepts marked calls at oui.rpc.call after
the vendor access and JSON-RPC layers and before argument validation.
It checks the pair and looks for a callable Lua export (229), a native
object file (83), or neither (8). These marked calls do not execute the
operation. A native library alone cannot establish individual method support.

Unmarked calls exercise the real handlers. The baseline must match
[expected.json](expected.json), then the candidate must match the baseline
except for HTTP 500 on network.get_available_address_list and
zerotier.get_status. This profile
hashes serialized JSON over 2,000 bytes. Array order, types and values matter.

Language changes to German then English, DNS rebind protection turns off
then on, and an example edge route is enabled then disabled. The control
invokes vendor setters in RAM. The candidate uses the broker's shadow UCI
operations. Separate UCI reads check each setting after each change.
Language and route state also have RPC readbacks. The candidate checks
that the original language, DHCP, edge-route, uHTTPd and nginx configuration
files remain byte-identical. The candidate also requires an explicit RPC
`-32603` for `local-access.set_config`; that setting path is unavailable.
`local-access.get_config` now matches the factory response through a
digest-pinned, four-listener-line nginx view. On the physical router, [the same read returned HTTP 500](physical.md#router-comparison).
The operations profile also changes only the two Boolean upgrade preference
fields through an authenticated broker writing the private UCI copy. Its
getter confirms both values changed while the original upgrade config stays
byte-identical. This proves the isolated guest's RPC readback, not a live
upgrade service effect or physical panel compatibility.
The test checks both LuCI installation actions. Each must return RPC error `-32603`.
After each action, `/cgi-bin/luci` must return HTTP 403.
The test CGI file and the uHTTPd settings must stay unchanged. After the first panel
exercise in each candidate defaults and configured guest, the harness stops
nginx, waits for the old worker to exit, starts it again, verifies the new
worker is confined before sending a request, and repeats the panel exercise
and protected-file comparisons. `luci.get_status` now matches the
factory response on both VM profiles. Its adapter replaces only the factory
handler's two exact `ps` checks with empty results, because LuCI installation
is forbidden through this panel. A concurrent installer started through
another route could be reported inaccurately; that state and the already
installed LuCI state have not been exercised. This VM result does not prove
the separate LuCI service is unreachable on the device or through alternate
routes. This restart test uses the guest's direct nginx launch, not procd
registration or device reboot.

### Operations profile

[seed](seed) supplies a LAN configuration, DHCP reservation, VPN groups,
parental controls, firewall and port forwarding records on the guest overlay.
[operations.json](operations.json) contains 24 read cases and 53 writes in
workflow order. There are two fresh baseline/candidate pairs per run.
The guest sends unmarked RPCs through nginx. Native requests go through
the installed fcgiwrap and glc in the control. The candidate uses the
project's FastCGI gate, which permits only ddns.get_config. The 25 native
RPC errors are compatibility differences even where denial is intentional.

Each write runs its matching getter before and after the request. The
control must return success and change the observed state. For example,
the port forwarding tests reorder two saved rules, edit one, remove one,
add a new rule and enable a DMZ in the RAM overlay. The candidate returns
success without a visible transition for all five. When a getter is itself
blocked, the test records its error and the setter error. Do not infer
persistence or non-persistence from a blocked read. A failed early step
can affect later steps in the same workflow.

[operation-results.json](operation-results.json) records the expected
control and candidate observations separately. The runner validates all
records in order, including before and after state, and rejects unexpected
changes in either direction. The client projects VPN groups to names,
server configuration to selected non-secret fields, package information
to name/version and package sources to names. The runner validates the
repository clock then discards it, and substitutes a placeholder for the
generated parental group ID and its matching readback. Empty lists can
reflect the absence of clients or a disabled service. They test the empty
state only. No test grants additional privileges to the candidate.

Inspect target/vm/operations-baseline.log and operations-candidate.log for
the latest operations pair, baseline.log and candidate.log for the other
profiles, and untested.txt for dispatch-only pairs. Use the local_result
column in coverage.csv to locate all differences. A changed error, fix or
new mismatch requires review. Keep the strict parity gate closed until
required workflows have matching evidence. Separate service effects and
target kernel behavior still need independent verification.

## What actually needs the router

The validation column in coverage.csv proposes the next evidence needed.
It is a test plan, not proof that every feature is supported on this SKU.

- **Board and radio** require the GL-MT3000 for actual LED, fan, switch,
  thermal, Wi-Fi, channel, repeater and reconnect effects. Use a second AP
  and a client. Check real WAN/LAN port mapping and negotiation with cables.
- **Traffic** can start with virtual interfaces. Final comparisons need the
  vendor kernel, switch and offload paths with separate clients, controlled
  WAN, DHCP renewals, DNS, routing, failover, multicast, firewall, shaping
  and accounting. Compare CPU, RAM and throughput under the same load.
- **Peripheral** needs compatible hardware for USB enumeration, phone
  tethering, modem or SIM behavior. Confirm hardware and package support
  first. Model-specific screen, mesh, power and MLO entries may be inapplicable.
- **Service, peer and external** tests can progress with local daemons,
  CGI/FastCGI integration, test repositories, VPN peers or controlled
  services. A real provider workflow needs its own test account or endpoint.
  A missing fixture is not evidence that a physical router is required.
- **Destructive** reset, reboot and firmware installation are never called
  by the loop. Boot-chain, flash, recovery and persistent configuration
  checks need a spare device and recovery plan.

Before rollout repeat the supported workflows on the exact physical build,
including authenticated writes through the intended live broker, service
restart and rollback. Dispatch checks cannot certify those workflows.

See the [physical comparison checklist](physical.md) for test setup and observations.
