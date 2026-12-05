# Identify the service that started a process

This test checks whether the monitor can identify the service for one temporary process.

Use one isolated GL-MT3000 with firmware 4.9.0-op24 and Linux 6.6.110 aarch64.
Check the [lab connection requirements](README.md#before-you-start).

Do not use test records or policy data. Do not start a background service or enforce a policy.
Do not export records over the network, install packages or change tracing settings.
Do not use kernel probes (`kprobes`) or persistent pins.

## What the controller observes

The controller attaches a fork probe filtered to itself and spawns a gated
copy. The copy waits on a private stdin pipe. After attaching exec and exit
probes filtered to the copy, the controller releases it to exec BusyBox true.
Use the spawned PID and successful wait status as independent checks.
The kernel can dispatch unrelated tasks to the tracepoint programs. Filter
before reading event fields or updating maps. Store one subject PID, actor TID, service cgroup ID, monotonic time
and count per hook. Return 1 to leave perf delivery unchanged.

Run over verified LAN SSH with no default route. Verify board, kernel,
firmware and executable checksum before execution. Use a private directory
under /tmp and a ten-second timeout. Each map has one fixed array slot.
Close-on-exec file descriptors own all attachments. Closing them or exiting
the controller releases them. EOF on the gate aborts a waiting child.
Check the map counts after a detached control run and compare tracefs enable
flags before and after. Never write to tracefs.

Stop on an unexpected result. Interrupt with Ctrl-C. If SSH breaks, the
router-side timeout bounds the test. After reconnecting, verify the test
has exited and inspect /tmp/cannotlah-trace.* for interrupted cleanup.
Remove only that run's trace-test file and empty directory. Do not disable
other tracing or change perf permissions. Failure to load or attach is a
qualification result. No firmware or kernel settings should be changed.

## Setup and recovery

Use the same gated task and timeout as the initial trial. Limit added
observation to the two test tasks and the current service directory metadata.
The child must be launched through the verified Dropbear session. Confirm
its start ticks and exact cgroup membership while blocked, cross-check the
service member list, and repeat the parent snapshot after detachment.
Use the inode of the existing uHTTPd instance as a mismatched identity
control. Do not attach to, restart or reconfigure either daemon.
Treat unresolved membership, cgroup mismatch or helper rejection as a failed
test. No fallback to PID-only attribution or kernel setting changes.
The additional state is in memory and the same stop and cleanup steps apply.

## Reproduce

Use the [lab connection prerequisites](README.md) and the pinned toolchain.
Run `make trace-build` to compile without device access. Run `make trace-test`
to build and execute one trial. Success requires the three kernel samples
to match the independent child PID in strictly increasing time order,
one count per event, successful child exit and unchanged control counts.
See [process observation results](../../docs/testing.md#process-observation).

This standalone Rust diagnostic emits fixed eBPF instructions and uses the
arm64 Linux syscall ABI directly. It checks the three field layouts before
loading. This avoids needing kernel BTF or a resident loader on the router.
The loader passes GPL as the program license string. Review kernel licensing
before publication. This narrowly scoped test does not select a permanent
backend or validate Aya.

The waiting copy's initial exec precedes the exec attachment. Only its
deliberate second exec is measured. The control fork tests the same parent
filter after detach. The control child has a different PID, so unchanged
exec and exit counts alone cannot independently prove detachment. The
tracefs enable flags track tracefs recording, not eBPF link state. Each
map holds only the latest sample and a count. No stream or throughput
claims follow from this test.
