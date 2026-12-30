# Test several processes with one monitor

Use the isolated GL-MT3000 with the same verified SSH identity and direct network connection as in the [first test](PILOT.md).
Check the exact firmware build. Monitor only the temporary test processes.
Do not collect program arguments, file contents, network data or information about other processes.

## Limits for each test

Use three perf descriptors per armed trial. Admit the controller for fork
and only gated test child IDs for exec and exit. Run in observation mode
with traffic filtering and enforcement off. Release at most four children per batch. Retire
the IDs after wait. Use bounded userspace delivery with explicit drops.

For a second positive identity, use one transient procd registration for
the fixed diagnostic only. Abort if the name is in use. No init script,
UCI edits, boot activation, respawn, existing service changes or listening
socket. A private FIFO carries its records to the same SSH stream. Apply
a timeout and remove only the test registration and test files on exit.
Check its absence before and after testing. Ctrl-C stops the foreground
driver. On SSH failure wait for the bounded invocation to finish, then
check the process list and service registration through the verified lab
session. Inspect any remaining test registration before deleting it.
Never remove an unrelated instance. Perf descriptors close on exit.
Use the [cleanup procedure for the first test](PILOT.md) for temporary files.

The separate forwarding check requires a second authorized endpoint across
the router. Keep it disabled in the single-host lab. Do not change routes,
bring up WAN or reinterpret local transport bandwidth as forwarding.

## Reproduction

From the project root use `make check evaluate arm64 trace-build`, then
`make repeated-observation`. The latter uses the same Mac, configured interface, pinned SSH host and
key as [the single-process test](PILOT.md). Ensure exclusive lab access during the temporary registration.
The host saves restricted local files in a fresh target/repeated-observation.* directory.
Reject incomplete runs, including any failure of the post-run inventory.
To rescore a completed run use `target/release/examples/score_observation DIRECTORY`.
Raw trials and events contain ephemeral process identities. Keep them local.

For a routed test use `make forwarding PEER=<lab IPv4>` only
with an authorized private iperf3 server on TCP 5201 across the isolated
router, an existing route via the configured router and interface, and iperf3 on the Mac.
Verify the address belongs to the other host and the path crosses the
Beryl. Keep both machines isolated from upstream networks on the test LAN.
The driver checks the Mac route before each client invocation. The Beryl
must still have no default route. Three five-second TCP pairs reverse order
in round two. The armed side holds three probes with empty admission maps.
This measures idle attachment impact. Record per-pair receiver rates
and degradation. Discard results on timeout or incomplete cleanup.
