# GL-MT3000 comparison on hardware

Use this checklist alongside the [method inventory](coverage.csv). A row
describes a panel API. An end-to-end feature often spans several rows and
an effect outside the panel. The checklist is a proposed test plan. No live
test is part of the VM target.

## Router comparison

Of the 72 reads that matched in the VM, [48 also matched on the router](../../docs/architecture.md#panel-compatibility).
The confined panel returned HTTP 500 for `local-access.get_config` because its private listener file was missing.
The factory panel returned HTTP 200. One reboot, forced service restart and automatic rollback succeeded.

## Establish the control

Use a lab GL-MT3000 on the intended factory build. Check that you can restore access before the test. Record the exact image
digest, kernel build, model, package versions, boot state, hardware options,
configuration profile and CannotLah revision. The local beta1 fixture may
differ from the installed release even when the UI version looks similar.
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
| Two remaining read HTTP 500s | Open the available-address selector and ZeroTier. Check the same RPCs in the GL.iNet panel. Record WAN and ZeroTier daemon state. The guest errors arise from a missing command proxy and a denied ZeroTier shell command; see [the two failed read requests](../../docs/architecture.md#panel-compatibility). An unverified replacement response blocks rollout. |
| Local Access page | Check the private listener file and compare the read with the factory panel. The confined setter is denied. A brokered change, service effect and rollback remain untested. |
| LuCI activation from the main panel | The device has installed LuCI packages and CGI despite factory `luci.get_status=2`. The booted confined main panel denied both calls with unchanged LuCI status, including after forced runner respawn. Independent checks found no LuCI listener or boot entry and HTTP 403 on CGI. |
| Writes with unchanged readback | Filter coverage.csv for unchanged readback. In the isolated lab, compare before and after via the GL.iNet panel and a separate configuration observer. Check the actual service effect. Start with DHCP, firewall and ACL rules. Use isolated test networks for any traffic-policy changes. |
| Setter failures | Check the seven setters marked HTTP 500 against real device services and confirm whether any partial change occurred before the error. |
| Native methods | Verify the intended scope of the FastCGI gate against the 25 RPC errors. These are expected restrictions in the trial and still block transparent replacement of the original panel. |
| Config and lifecycle | Read, change and restore language, DNS rebind setting and an isolated edge route. Verify the live service applies each change, unrelated settings stay unchanged and restored settings survive service restart. Measure any loss of administration access. |
| Two Ethernet clients plus controlled WAN | Verify port labels, link speed and link changes. Renew DHCP, check static leases, DNS responses and IPv6 prefix delegation. Confirm traffic follows the expected route and recovers after a controlled uplink change. |
| Secondary AP and wireless client | Compare available bands, channels, regional settings and link status. Connect, transfer data, toggle the lab AP and verify reconnect. Check repeater and wired access during the transition. |
| Controlled traffic peers | Compare firewall rule effects, multicast reception, VPN routing, traffic counters and shaping with identical traffic and offload settings. Measure loss, throughput and latency with offload active. |
| Board controls | Observe actual LED changes, switch positions, schedule execution, fan response and temperature at the same workload. Compare displayed values with independent observations. |
| USB devices | Attach a known storage device and a tethering phone. Compare enumeration, USB mode, usable I/O, detach, reattach and forwarding. For cellular features first verify model support and attach compatible hardware with a test SIM. |
| Kernel and resource use | Compare worker restarts, service readiness, CPU, memory, event drops, forwarding throughput and panel latency under idle and sustained load. Check the intended confinement state and actual device kernel capabilities. |
| Separate spare-device work | One authorized device reboot under the candidate nginx init and automatic factory rollback passed. Reset, firmware installation and flash recovery remain untested. |

## Separate dependencies

Use isolated service instances to test DNS answers, package lifecycle, log
rotation and mock provider metadata. Lab peers can exercise OpenVPN and
WireGuard configuration and connectivity before measuring on-device
offload. Real cloud binding, provider accounts and public-network effects
need controlled external services. Confirm SKU availability before counting
cellular, eSIM, screen, mesh, power or MLO operations as required hardware
workflows. In the guest, native-object means only a shared library was found.
The native CGI method remains unverified until the correct handler executes.

## Record the results

For each case record the UI pair or workflow, profile, initial state, inputs,
control observation, candidate observation, independent effect, restoration
result and outcome. Use matched, changed, blocked, untested or unsupported
with evidence. Compare repeated measurements to the control distribution
and the deployment's agreed performance budget. No universal latency
threshold is assumed. Keep unexplained differences and missing required
evidence open even when every VM test completes.
