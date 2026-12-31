# GL-MT3000 comparison on hardware

Use the [method inventory](coverage.csv) to match each panel action to its API calls.

## Router comparison

Of the 72 reads in the earlier VM comparison, [48 also matched on the router](../../docs/testing.md#panel-compatibility).
The confined panel returned HTTP 500 for `local-access.get_config` because its private listener file was missing.
The factory panel returned HTTP 200. One reboot, forced service restart and automatic rollback succeeded.

## Establish the control

Use a lab GL-MT3000 on the intended factory build. Check that you can restore access before the test. Record the exact image
digest, kernel build, model, package versions, boot state, hardware options,
configuration profile and CannotLah revision.
Keep a separate management connection available. Use test data and confirm
the recovery path before any persistent operation.

Compare an unmodified panel with the intended CannotLah deployment on the
same board, then verify restoration. Use the same clients, service versions,
radio conditions, order, workload and inputs. Record unsupported features
separately. Repeat each supported workflow from the same starting state.
Capture sanitized results only. Do not retain credentials, session IDs,
private keys, full configuration dumps or personal client information.

## Device observations

| Test setup | Compare in each run |
| --- | --- |
| Browser on an isolated LAN | GL.iNet sign-in, menu visibility, each affected page, save, refresh, sign-out and sign-in again. Compare field values, request completion, UI errors and listener availability. |
| Available addresses and ZeroTier | Open the address selector and ZeroTier in the panel. Compare the RPC responses and record WAN and ZeroTier daemon state. |
| Local Access page | Check the private listener file and compare the read with the factory panel. The confined panel blocks writes. |
| LuCI activation from the main panel | The device has installed LuCI packages and CGI despite factory `luci.get_status=2`. The booted confined main panel denied both calls with unchanged LuCI status, including after forced runner respawn. Independent checks found no LuCI listener or boot entry and HTTP 403 on CGI. |
| Private settings | The offline profile keeps 52 changes in session memory. Confirm that live handlers remain unavailable. Test any future live operations with independent service and configuration readback. |
| Native methods | Check that only the fixed DDNS configuration read reaches the FastCGI gate. |
| Config and lifecycle | Read, change and restore language, DNS rebind setting and an isolated edge route. Verify the live service applies each change, unrelated settings stay unchanged and restored settings survive service restart. Measure any loss of administration access. |
| Two Ethernet clients plus controlled WAN | Verify port labels, link speed and link changes. Renew DHCP, check static leases, DNS responses and IPv6 prefix delegation. Confirm traffic follows the expected route and recovers after a controlled uplink change. |
| Secondary AP and wireless client | Compare available bands, channels, regional settings and link status. Connect, transfer data, toggle the lab AP and verify reconnect. Check repeater and wired access during the transition. |
| Controlled traffic peers | Compare firewall rule effects, multicast reception, VPN routing, traffic counters and shaping with identical traffic and offload settings. Measure loss, throughput and latency with offload active. |
| Board controls | Observe actual LED changes, switch positions, schedule execution, fan response and temperature at the same workload. Compare displayed values with independent observations. |
| USB devices | Attach a known storage device and a tethering phone. Compare enumeration, USB mode, usable I/O, detach, reattach and forwarding. For cellular features first verify model support and attach compatible hardware with a test SIM. |
| Kernel and resource use | Compare worker restarts, service readiness, CPU, memory, event drops, forwarding throughput and panel latency under idle and sustained load. Check the intended confinement state and actual device kernel capabilities. |
| Reboot and recovery | I rebooted with the restricted nginx startup script and verified automatic rollback to the factory panel. |

## Separate dependencies

Use isolated service instances to test DNS answers, package lifecycle, log
rotation and mock provider metadata. Lab peers can exercise OpenVPN and
WireGuard configuration and connectivity before measuring on-device
offload. Real cloud binding, provider accounts and public-network effects
need controlled external services. Confirm SKU availability before counting
cellular, eSIM, screen, mesh, power or MLO operations as required hardware
workflows. The guest marks a shared library as `native-object`.

## Record the results

For each case record the UI pair or workflow, profile, initial state, inputs,
control observation, candidate observation, independent effect, restoration
result and outcome. Use matched, changed, blocked, untested or unsupported
with evidence. Compare repeated measurements to the control distribution
and the deployment's agreed performance budget.

## Temporary system LED trial

On the matching factory build with the white system LED on and its trigger
disabled, run `./cannotlah-dev test device confined-led`. A detached watchdog pauses only the factory
gl_led instance using procd, restores brightness after twelve seconds and
resumes the instance. Five one-second samples check that brightness holds. The trial checks denial of a forged
panel session, turns the LED off through the SSH operator's copy of the broker
and reads sysfs independently before and after recovery. It checks the LED
daemon and factory health. This does not prove a successful panel login.

For a separate signed-in test use `python3 -B -m tools.panel_trial live-led`
after checking factory health. Wait for readiness and use the loopback SSH
forward on port 18086. Sign in normally, toggle the system LED and compare
the readback to the board. The trial holds for five minutes and restores
brightness on exit with a 315-second watchdog. Verify health again afterward.

## Confined board checks

Run `./cannotlah-dev test device confined-board` on the pinned firmware.
The automated trial collects the 17 startup projections and rejects a
forged switch assignment and an unexpected field. It checks the switch
file independently, verifies protection after restart and checks factory
health. The startup snapshot checks availability, not response parity.

For an interactive test, `python3 -B -m tools.panel_trial live-board` serves
the confined UI over the SSH forward on 127.0.0.1 port 18086 for 30 minutes.
The window starts at readiness. After expiry a visible login form may be
stale. Check the tunnel before retrying. Only fixed challenge, login and
menu status labels are emitted. A missing login event does not establish
a password rejection. No password, cookie or response body is needed.
Use normal panel sign-in. Check the broker decision and the saved
`switch-button.@main[0].func` after Apply and reload. Keep factory and
confined results separate. The test retains successful assignments.

Of the 69 VM differences, 17 are reads and 52 are writes. This profile
covers the 17 read projections at startup and exposes 49 restricted writes for
the hardware button, LED, LED schedule, fan, USB port, repeater prompts
preferences for disabled statistics, SQM and DPI QoS, and creation, rename
and removal of an empty group per VPN client, plus deny-only firewall
and ACL changes and disabled redirect records.
Six other operations cover manual Tor selection, AdGuard Home DNS and Tailscale masquerading with services off, disabling repeater reconnect, a disabled reboot time and screen jobs. Check the generated jobs separately from display behavior.
The default trial switches server masquerading off with access denied.
A held `live-board` trial can select one of `ovpn`, `wg` or `tailscale`
as an additional argument. These preferences persist. OpenVPN permits
local access, WireGuard permits local and peer access, and Tailscale
saves LAN and WAN preferences. These changes affect future activation.
Confirm inactivity, UCI fields and readbacks separately. The default
trial must still reject the three requests. Four local
operations check the temporary DNS record and reservation lifecycle.
Check DNS replies and service recovery after each local change.
The four parental operations start from an empty profile, use the built-in
drop rule for the synthetic client and check the scheduler and kernel table.
This does not test category recognition. Service startup can interrupt
tracked connections. Verify independent management access first.
The network controls save a disabled DMZ and apply runtime WAN drops,
IGMPv2 snooping and a single synthetic MAC block. Verify those controls
separately from the VM access settings and client behavior.
The final three writes change the kernel failover interval or reapply
disabled IPv6 and NAT/SIP preferences. DDNS, DPI content protection and
package source setters only check an already matching profile. They return
an explicit unchanged outcome and do not exercise a state transition.
The firmware scenarios for these three require separate integration. A successful factory write
is only a control. The fan trial accepts 70 or 71 °C with the warning at
76 °C and checks the active service. Check UCI and the running service
even on a failed reply because an edit can persist if the reload fails.
A `board_ok` operation number verifies a reply only. Confirm the displayed
state and the live effect separately.

The separate daily reboot control enables a recurring 03:15 reboot in
router time. Verify the running scheduler, generated job and saved setting.
A scheduled reboot can end temporary trials and discard volatile records.

### Compare authenticated board reads

Use `--compare-local` for the 46 local checks. It excludes factory public
IP discovery, which contacts external services. Each repository clock must
fall within one second of its own request window. All other fields must
match exactly. The full comparison below includes external discovery.

With identity verified, a working factory panel and the SSH trial on loopback
port 18086, run `target/debug/examples/firmware_live_reads --compare-board`
with the lab password on standard input. Build with
`cargo build --frozen --example firmware_live_reads`. The comparison opens
and logs out of separate sessions. It checks 47 distinct reads across the 69 cases, including setting
readbacks in memory, printing only fixed method names and outcome labels.
Differences, transport failures and rejected results fail the comparison.
A match covers one point in time. Verify browser writes and underlying
service changes independently.

### Synthetic parental category

The held `live-board category` trial requires the enabled empty post-test
profile. Only the fixed gambling filter on synthetic client `02:11:22:33:44:55`
and its Test to Edited rename are available for parental writes. The broker
reserves fresh root-owned temporary files before the factory restart, which
can interrupt connections. An interrupted trial can leave files or settings
in place. The rename requires the current trial marker, matching UCI, scheduler
and kernel tables. The domain rows must match the nonempty, duplicate-free list in the
factory-generated rule, including the fixed action and reference count.
The broker compares these locally and never sends domains to the worker.
These checks establish kernel state. Client traffic filtering needs a separate test.

### Physical input checks

Use `live-board preflight` to compare the 15 outstanding factory inputs
without changing service settings. This held profile disables board writes
at the broker. The page calls separate `preflight_` methods. Their arguments
pass through the normal validators with the relevant profile selected.
Only read codes 130 through 135 can leave those methods. The broker checks
the administrator session and the read-only mode. Code 130 reports a guard
rejection. The remaining codes check initial VPN or parental service state.
A matching initial state cannot predict a successful write. A rename requires
a group created in the same trial and will report missing state here.
A private WAN lease alone cannot verify a public IP.

### Single-use malware protection trial

Only the SSH selector `live-board malware` enables the fixed malware-only
action. The profile excludes all other board writes. The privileged broker
checks the administrator session, empty filter files, original firewall
chain, active services, ROM dependencies and bundled Netify package hashes.
It consumes the one attempt before sending a constant factory service
request. The worker cannot select a module, function, category or path.
The factory handler can affect DNS, traffic acceleration and firewall
processing. DNS and Netify are trusted factory services. The DNS run
directory must have the factory owner and permissions. A failed request
can leave partial state. Verify the saved category, the running daemon,
filter file and kernel chain before counting a change. Traffic enforcement
requires a separate client check.

### Upstream IPv4 observation

A trusted administrator-managed gateway monitor may atomically supply
`/tmp/run/cannotlah-nat.json` on the router. Use a root-owned regular
file with mode 0600, one link and at most 512 bytes. The JSON fields
are `interface` (wan or wwan), `wan` (private lease), `gateway` (private
next hop), `public` (observed IPv4 address) and `observed_at` (Unix seconds).
The broker accepts a sample for at most 30 seconds. It compares the lease
to the startup snapshot, current route, next hop and interface uptime on
each read. No observation is inferred from a private address. The panel
cannot populate the record or contact an external observer. No upstream
monitor is installed by the trial. The file owner vouches for its source.
