# Compare two versions of the router panel on a Mac

The factory and restricted panels run in isolated virtual machines (VMs) on your Mac.
The tests compare responses and read settings back after writes.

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

A dispatch check identifies the handler for a request.

## How the comparison works

Each test starts with a new VM. The test runs three configurations twice for each panel.
This gives 15 VMs. Each has one processor, 768 MiB of memory and no network adapter.
The VM has no shared folders or permanent disks. Programs inside it can communicate with each other.

The Swift launcher uses Apple's Virtualization framework and a local signature.
The VM reads the factory file system from a read-only image. It writes changes to memory.
The first three guests compare the factory, factory-compatible guarded and
confined upload routes with disposable markers at `/tmp/firmware.img`, under
`/www/js` and in `/tmp/log_feedback`. Multipart
requests send only `path` and `size`, without a session or file part. The
second path contains a raw NUL followed by `wg_upload.conf`. The factory
guest deletes the markers; both protected guests preserve them. The factory
and guarded guests also compare authenticated cellular, OpenVPN, WireGuard
and firmware uploads using disposable bytes and file readback. The guarded
guest rejects authenticated NUL and traversal paths. The trial records HTTP
status and file state. It also rejects a multipart header with an ambiguous
filename before the field name. It does not send feedback to the vendor cloud.

The guarded guest runs the shipped upload handlers with factory worker
permissions. The [bundle renderer](../../tools/factory_upload_guard.py) pins
the factory handlers and nginx route files, then stages replacement routes
and three small Lua wrappers. For an extracted copy of the pinned image:

```sh
python3 -B tools/factory_upload_guard.py --factory-root target/firmware-explore/mnt/rootfs --output target/factory-upload-guard-bundle
```

The renderer does not install or activate files on a router. The confined
profile continues to allow only firmware staging. The factory-compatible
mode has broader worker file authority. The VM checks upload parsing and
file readback, but cannot test vendor cloud delivery or a live cellular or
VPN import after staging.
For an explicitly authorized lab router, `make factory-upload-install` uses
the pinned bundle, checks the target and factory file digests, arms a recovery
process independent of nginx and SSH, then changes the two upload routes.
It sends disposable unauthenticated upload and feedback requests to loopback,
checks the markers, and commits only after those checks pass. A pending
installation restores the original routes after 240 seconds or on reboot.
If a transient validation or reload failure prevents restoration, the guard
retries while the installation remains pending.
`make factory-upload-status` and `make factory-upload-rollback` inspect and
restore an installed bundle. Live authenticated uploads still require an
administrator session and are not part of this installer check.
The test starts `ubusd`, `gl-ngx-session` and the nginx web server.
It uses a random password for that VM to sign in, send requests to `/rpc` and sign out.

Both panels listen on port 18086 on the VM's loopback interface.
The candidate uses the [same network policy as the temporary router panel](../../docs/architecture.md#network-rules-for-the-web-server).
The test checks the Linux control group of the nginx master and worker at startup and after a restart.

The test checks the home page and 370 other files against the image.
It checks the identity and permissions of the server process before and after each test.
These checks include the user ID, `NoNewPrivs` and `seccomp`. See the [glossary](../../docs/architecture.md#glossary).
The suite checks the main panel’s LuCI menu.

All configurations specify automatic DNS settings for the write test.
The configured version also disables the indicator light and enables IPv6.
The VM uses a readable copy of the factory settings and a simplified nginx configuration.
The restricted version uses a worker filter, a broker, a FastCGI gate, an isolated CGI launcher and Lua adapters.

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
| Read matched | 89 | The response or projected fields matched in both guests |
| Write/readback | 56 | The getter changed after the write and matched the factory guest |
| Dispatch | 175 | The test verified the authenticated route and handler lookup |

All 145 functional checks must match. The suite also checks `ui.get_lang`
outside the 320 pairs. Strict parity still fails on dispatch-only methods.

### Private settings in the isolated panel

The candidate installs the [RPC guard](../../targets/gl-mt3000/rpc-guard.lua).
Only this offline profile creates the 1 MiB `panel_shadow` dictionary and
loads the [settings adapter](../../targets/gl-mt3000/panel-shadow.lua).
It verifies a root session via the existing broker and accepts only registered
operations. Each of the 52 additional writes uses a
[closed schema](../../targets/gl-mt3000/shadow-schema.lua) and updates
[private data](../../targets/gl-mt3000/shadow-edit.lua). The guest sends a
second HTTP request to read the result. Values expire after 30 minutes and
are isolated by session. The adapter rejects writes if it cannot store them
without eviction. A new login sees the original settings.

These checks measure the panel's RPC behavior. Changing an LED preference in
the guest does not control a physical LED. Firewall, DNS, VPN and other changes
do not apply to live services. The hardware trial and boot bundle omit this
profile and keep their existing restrictions. They require separate testing.

The [restricted reads](../../targets/gl-mt3000/shadow-reads.lua) project
configuration and installed package metadata. The VM has no remote repository,
WAN discovery or active VPN peers. Disabled-service and empty-list results
cover only that state. The comparison does not establish behavior with
connected peers or populated external services.

### Defaults and configured profiles

[dispatch.lua](dispatch.lua) intercepts marked calls at oui.rpc.call after
the vendor access and JSON-RPC layers and before argument validation.
It checks the pair and looks for a callable Lua export (229), a native
object file (83), or neither (8).

Unmarked calls exercise the real handlers. The baseline must match
[expected.json](expected.json), then the candidate must match the baseline
including the available-address list and ZeroTier status. This profile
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
byte-identical.
The test checks both LuCI installation actions. Each must return RPC error `-32603`.
After each action, `/cgi-bin/luci` must return HTTP 403.
The test CGI file and the uHTTPd settings must stay unchanged. After the first panel
exercise in each candidate defaults and configured guest, the harness stops
nginx, waits for the old worker to exit, starts it again, verifies the new
worker is confined before sending a request, and repeats the panel exercise
and protected-file comparisons. `luci.get_status` now matches the
factory response on both VM profiles. Its adapter replaces only the factory
handler's two exact `ps` checks with empty results, because LuCI installation
is forbidden through this panel.

### Operations profile

[seed](seed) supplies a LAN configuration, DHCP reservation, VPN groups,
parental controls, firewall and port forwarding records on the guest overlay.
[operations.json](operations.json) contains 24 read cases and 53 writes in
workflow order. There are two fresh baseline/candidate pairs per run.
The guest sends unmarked RPCs through nginx. Native requests go through
the installed fcgiwrap and glc in the control. The candidate uses the
project's FastCGI gate, which permits only ddns.get_config. The panel projects the
other supported native reads locally. A private preference change never
runs a native setter.

Each write runs its matching getter before and after the request. The
control must return success and change the observed state. For each new
shadow write the candidate first tries an extra field and checks that
the getter stays unchanged. The guest also checks rejected handler names,
malformed values, a forged session and isolation across logins. Independent
checks compare the underlying configuration tree before and after the panel
runs and again after restart.

[operation-results.json](operation-results.json) records the expected
control and candidate observations separately. The runner validates all
records in order, including before and after state, and rejects unexpected
changes in either direction. The client projects VPN groups to names,
server configuration to selected non-secret fields, package information
to name/version and package sources to names. The runner validates the
repository clock then discards it, and substitutes a placeholder for the
generated parental group ID and its matching readback. An empty list covers the no-client or disabled-service case.
The candidate keeps its restricted permissions throughout.

Inspect target/vm/operations-baseline.log and operations-candidate.log for
the latest operations pair, baseline.log and candidate.log for the other
profiles, and untested.txt for dispatch-only pairs. Use the local_result
column in coverage.csv to locate all differences.

## What actually needs the router

Use the `validation` column in [coverage.csv](coverage.csv) to plan the next check.

- **Board and radio** require the GL-MT3000 for actual LED, fan, switch,
  thermal, Wi-Fi, channel, repeater and reconnect effects. Use a second AP
  and a client. Check real WAN/LAN port mapping and negotiation with cables.
- **Traffic** can start with virtual interfaces. Final comparisons need the
  vendor kernel, switch and offload paths with separate clients, controlled
  WAN, DHCP renewals, DNS, routing, failover, multicast, firewall, shaping
  and accounting. Compare CPU, RAM and throughput under the same load.
- **Peripheral** needs compatible hardware for USB enumeration, phone
  tethering, modem or SIM behavior.
- **Service, peer and external** tests can progress with local daemons,
  CGI/FastCGI integration, test repositories, VPN peers or controlled
  services. A real provider workflow needs its own test account or endpoint.
- **Destructive** reset, reboot and firmware installation are never called
  by the loop. Boot-chain, flash, recovery and persistent configuration
  checks need a spare device and recovery plan.

Before rollout repeat the supported workflows on the exact physical build,
including authenticated writes through the intended live broker, service
restart and rollback.

See the [physical comparison checklist](physical.md) for test setup and observations.
