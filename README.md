# CannotLah

**CannotLah limits what an attacker can do after compromising a service.**
It adds restrictions to closed vendor firmware while keeping the familiar administration
panel in place. On the GL.iNet Beryl AX, the panel displays system logs without giving
its web worker the power to start a shell.

## What’s new here?

Network administrators manage fleets of routers, cameras and power distribution units (PDUs).
A single bug in a vendor’s web panel can put the rest of the network at risk.
I built CannotLah so administrators can restrict a service while the vendor prepares a patch.

The key is to separate the job a service performs from the privileges it uses.
When an administrator clicks **Show log**, the web worker asks for ten lines.
A broker checks the request and a helper reads the log. Linux blocks the worker
from starting programs directly.

Across a fleet, devices with the same model and firmware build share a set of
service rules, compatibility tests and a recovery procedure.
[Compare the approach with existing sandboxing tools](docs/architecture.md#retrofitting-vendor-firmware).

## How a log request led to command execution

**No login required.** On Beryl AX firmware 4.1.0 Release 2, the log viewer ran
commands hidden in requests for log entries. NIST rates
[CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778)
**9.8 out of 10 (Critical)** on the CVSS 3.1 scale.

**On 4.9.0-op24**, I ran the same harmless command twice. Without the filter,
it created a file. With the filter, Linux denied the launch and the file stayed absent.

On the nginx worker, **seccomp blocked direct launches** before and after a restart.
The broker served an authenticated request for ten log lines.
[Read the router demo](docs/demo.md).

![A log request reaches the web worker. Seccomp blocks the shell launch.](docs/attack-path.svg)

Open the [interactive diagram](docs/attack-path.html) in a browser to compare the attack
path with a normal log read. In **Router cutaway**, choose **Connect out** to see where
eBPF stops an outbound connection.

## Project scope

**Why a travel router?** The Beryl AX combines a vendor web panel, administrator logins
and privileged network services on hardware I can restore in the lab.
Its [factory kernel](docs/architecture.md#supported-hardware) supports seccomp and eBPF.

The same principle applies to cameras and PDUs. A camera can stream video without
launching programs. A PDU can display power readings without switching outlets.

### Coverage

[Router tests](docs/testing.md#web-panel) blocked four kinds of actions linked to
**eight CVEs** across LuCI, log reads, uploads and downloads.
[Browse all 46 reports by impact](docs/impact-coverage.md).

## What happens if the web worker is hijacked?

The kernel enforces the worker’s restrictions. The broker checks each privileged
request against the administrator’s session and the rules for that operation.

**The attacker controls what the administrator sees.** A hijacked worker can serve a
fake login form, capture passwords entered there and reuse session tokens it sees.
With a valid session, it can request operations the broker permits.
See the [attacker model](docs/architecture.md#attacker-model).

## What does containment cost?

On the Beryl AX, a read of the time zone list averaged **3.929 ms on the factory panel
and 3.960 ms on the confined panel**. That’s 31 microseconds more per request (0.8%)
averaged over 100 reads each. [See CPU, memory and test conditions](docs/testing.md#performance).

[Quickstart](#quickstart) · [Router demo](docs/demo.md) · [Impact coverage](docs/impact-coverage.md) · [Architecture](docs/architecture.md) · [Development](DEVELOPMENT.md)

## Quickstart

### Watch the router block a command

Run the same harmless command twice on a **Beryl AX with factory firmware 4.9.0-op24**.
A temporary web server on the router’s loopback interface starts a test handler as root.
The handler asks Linux to run `/bin/busybox touch` to create a temporary file.
Only the second request turns on the seccomp launch filter.

Complete [setup](DEVELOPMENT.md#setup) on a Mac. The [runner](targets/gl-mt3000/web-impact.sh)
uses your [lab configuration](DEVELOPMENT.md#test-the-beryl-ax) with the factory `uhttpd` service running.

**Why an SSH key?** The Mac needs root access to copy the test program to the router,
start the temporary server and clean up afterward. The runner uses your local key
specified by `CANNOTLAH_SSH_KEY` to sign in without a password prompt. The router needs the
matching public key, and the Mac checks the router’s host key to verify its identity.
The private key stays on the Mac. The filters run on the router without it.

Run from the repository root.

```sh
./cannotlah-dev test device health && make web-impact-test
```

Look for these consecutive lines in the [test output](targets/gl-mt3000/web-impact-remote.sh).

```text
uid=0
outcome=executed
uid=0
outcome=denied
```

| Same launch as root | Without filter | With filter |
| --- | --- | --- |
| Start BusyBox | `outcome=executed` | `outcome=denied` (Linux returned `EPERM`) |
| Temporary file | Created | Absent |

The runner checks for the file, removes it between requests and checks again.
Both requests complete. Even with root privileges, the second handler cannot start BusyBox.

### Try the confined nginx worker

The nginx worker drops root privileges
and installs its restrictions **before** it accepts requests. Run a temporary copy of
the panel to check that it can still read dynamic DNS settings after confinement and restart.

```sh
./cannotlah-dev test device confined
```

Use the run ID it prints in place of `RUN_ID`.

```sh
./cannotlah-dev test evidence --run RUN_ID --json
```

In `observations`, check that `gate_native_equals_production=yes` and
`restart_gate_native_equals_production=yes` are both true. The [worker trial](targets/gl-mt3000/web-path-remote.sh)
also fails if the worker can launch a program or create the marker by running a command.
Check that `health.result` is `restored`. See [what I tested](docs/testing.md#web-panel)
for the log viewer and recovery results.

### CLI examples

<details>
<summary>Inspect findings, create a policy candidate or replay events</summary>

These examples compare synthetic events with a policy on your computer. They leave the router unchanged.

Run `make build` first. Run this block in one shell. The report uses a separate fixture with four incomplete events.
All four results are `indeterminate`.

```sh
read digest policy < policies/examples/beryl-r1.sha256
./bin/cannotlah audit "$policy" "$digest" < tests/fixtures/offline-audit/withheld.jsonl
./bin/cannotlah report "$policy" "$digest" < tests/fixtures/offline-audit/gaps.jsonl
```

Build a candidate from training events and check its format. Choose a new output filename for each run.
The [evaluation](DEVELOPMENT.md#evaluate-a-policy) uses a separately reviewed policy.

```sh
./bin/cannotlah profile target/candidate.json < tests/fixtures/offline-audit/training.jsonl
./bin/cannotlah validate-policy target/candidate.json
```

Replay five records into a new file. Check for `"complete":true` before validating the copy.
A failed replay can leave a partial file.

```sh
./bin/cannotlah replay target/sample.jsonl < tests/fixtures/events.jsonl
./bin/cannotlah validate-events < target/sample.jsonl
```

Each command prints one JSON object. Input errors include a line number and the count of valid records so far.

| Exit code | Meaning |
| --- | --- |
| 0 | The command completed. Check the audit counts for violations. |
| 1 | Check the input, output path and available storage. |
| 2 | Check the command name and arguments. |

</details>

## How CannotLah works

**Seccomp stops the shell. eBPF stops the panel from opening a new outbound connection.**
The worker can still reply to the browser that connected to it.

| What the service tries to do | What happens on the router |
| --- | --- |
| Start a shell | The [seccomp filter](targets/gl-mt3000/worker-filter.rs) denies the system calls that launch programs, `execve` and `execveat`. |
| Connect to another machine | Linux runs [eBPF network rules](docs/architecture.md#network-rules-for-the-web-server) for the panel’s process group (cgroup). They deny outbound IPv4 and IPv6 connections, even for the nginx master. |
| Show the log | The [broker](targets/gl-mt3000/ubus-broker.rs) checks the administrator’s session and the request. A helper runs a fixed log read. |

**How did I verify that eBPF blocked the connection?** I [test the worker](targets/gl-mt3000/worker-probe.rs)
before it installs seccomp or enters its private network namespace. The trial checks
that Linux already denies TCP connections, UDP socket creation and binding to an
unapproved port over both IPv4 and IPv6.

Separate eBPF programs record process activity. The [offline audit](#cli-examples)
compares recorded events with a policy. It never installs rules. The kernel keeps
enforcing the restrictions when the monitor and audit are off.

See [how worker permissions work](docs/architecture.md#worker-permissions), [which helpers can use the network](docs/architecture.md#helper-network-rules)
and [how the panel talks to other services](docs/architecture.md#how-the-panel-contacts-other-services).

## Further reading

- [Record formats](docs/architecture.md#record-formats) and [glossary](docs/architecture.md#glossary)
- [Mozilla Public License 2.0](LICENSE)
