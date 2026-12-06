# Observe one test process and restore the lab setup

Use an isolated router with the [supported firmware](../../docs/architecture.md#supported-hardware).

1. Use the verified SSH connection on the local network.
2. Check the router identity, firmware version, build and kernel.
3. Check that the router has no default routes.
4. Check the checksum of the program on the router.
5. Use the process filters from the [service identification test](TRACE.md).
6. Restrict access to the results directory on the computer to the operator.

Stop if the build differs. Do not open a network port, enable forwarding, restart a service or change settings.
Do not pin a BPF object. Do not export command lines, credentials, network data or events from unrelated processes.

## Test procedure

Run fixed benign child workloads serially. Use a new controller per trial.
Only the test parent and a gated child are in scope. At most three task
attachments and three single-slot maps exist concurrently. Release the
child to exec BusyBox true, require success, close attachments and export
only validated samples before starting another child. The idle window
keeps the child gated. Its setup and cleanup events are outside the window.
The baseline runs the same workload and membership checks without probes.
Limit each invocation to 30 seconds. Abort on a failed guard, busy tracing
flags, command error, timeout or broken SSH transport. A failed run is
incomplete, never a successful zero-loss run.

Use Ctrl-C to stop. The foreground controller owns the descriptors. There
are no pins or persistent services. Its death releases the child gate and
the kernel references. A broken SSH channel interrupts output and the
router-side timeout bounds an outstanding trial. Use a shell exit trap for
the unique /tmp/cannotlah-trace.* directory. After any interruption run
`make inventory`, verify no trace-test process remains and inspect that
directory before removing only its trace-test binary and empty directory.
Do not change tracing permissions or disable other users' tracing.

## Reproduce

Use the [lab Mac and LAN prerequisites](README.md) and the pinned Rust
toolchain with the ARM64 musl target. Check upstream isolation independently.
From the project root run `make pilot`. The runner alternates baseline-first
and observed-first across three rounds, each including idle, paced and burst
conditions. The six active observed trials produce at most 216 records.

The host pipes SSH stdout to `cannotlah replay` while the trial is running.
The workload witnesses arrive on a separate stderr stream. The runner uses
a private directory, a file size limit and pipeline status checking. The
profiler and scorer run against the collected file after SSH completes.
Keep the directory private and remove it when no longer needed. Only the
sanitized benchmark summary belongs in version control.

To recheck an existing successful run, set `out` to the path printed by
the runner, then use the following commands.

```sh
./bin/cannotlah validate-events < "$out/events.jsonl"
./bin/cannotlah profile < "$out/events.jsonl"
./bin/cannotlah pilot-report "$out/measurements.jsonl" < "$out/events.jsonl"
```

The scorer expects 18 unique trial sessions, three rounds and both arms
per workload. It checks workload membership, actor and subject identity,
ordering, duplicate IDs and counter consistency. Invalid input aborts.
A complete report can contain missing observations. Consult loss explicitly.
See [measurement methods and limitations](../../docs/testing.md#process-observation).
