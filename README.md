# CannotLah

Enterprise networks are full of third-party devices like routers, cameras, and power distribution units (PDUs).
Security issues keep surfacing in these devices, but network administrators have few ways to secure them on their own.
They depend on vendors to find vulnerabilities, release patches, and keep supporting older hardware.

**CannotLah aims to stop a bug in one service from giving an attacker control of the whole device.**
On a router, that starts with a simple question. Why should the code that displays a log
be able to start a shell? I wrote rules that take that power away from the web worker
and give it one narrow way to request log entries.

The same restriction can stop a whole class of attacks while an administrator waits for a vendor fix.
The rules are written by hand. The [offline audit](#cli-examples) helps me check assumptions
about service behavior. It never installs or changes the rules on a device.

## How a log viewer could give an attacker control

**No login required.** An attacker who could reach the GL.iNet Beryl AX (GL-MT3000)
web panel on firmware 4.1.0 Release 2 could hide a command in a request for log entries.
The router would run it. NIST rates [CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778)
**9.8 out of 10 (Critical)** on the CVSS 3.1 scale.

With CannotLah enabled, **Linux blocks the web worker from starting a shell or any other program.**
Even if a bug tricks the worker into trying, the command never runs.

![The same malicious log request reaches two panels. A panel with full privileges can run the hidden command. With CannotLah, Linux blocks the launch.](docs/attack-path.svg)

You can still click **Show log**. The panel sends your request to a separate service.
It checks your permissions and asks a helper to fetch ten lines using a fixed command.
The panel displays the result.

Download the [interactive diagram](docs/attack-path.html) and open it in a browser.
Switch between **Attack path** and **Normal request**, or explore the **Router cutaway**.

## Project scope

**Why a travel router?** The Beryl AX puts a real vendor web panel, administrator logins,
network settings and privileged services on one device I can test and restore in the lab.
Its [factory Linux kernel](docs/architecture.md#supported-hardware) supports the controls
I need. I can check that normal administration still works after taking privileges away.

The same design could let a camera serve video without launching programs or let a PDU
display power readings without switching outlets. Each device needs its own rules, a review
of its kernel features and tests of its normal functions. **The Beryl AX is the only
supported device today.**

## What happens if the web worker is hijacked?

Assume an attacker can send requests to the panel and exploit a bug to run code inside
a worker. I trust the kernel, the software that starts the worker, and the services
that check sessions and carry out privileged requests.

**The attacker still controls what the administrator sees.** They could serve a fake
login form, capture a password entered there or reuse a valid session token that passes
through the worker. They could use that session for operations the broker permits.
Blocking program launches limits the damage even when the worker is compromised.
See the [attacker model](docs/architecture.md#attacker-model).

## What does containment cost?

On the Beryl AX, a read of the time zone list averaged **3.929 ms on the factory panel
and 3.960 ms on the confined panel**. That’s 31 microseconds more per request (0.8%)
in one run of 100 reads per configuration. [See CPU, memory and test conditions](docs/testing.md#performance).

[Quickstart](#quickstart) · [Router demo](docs/demo.md) · [Impact coverage](docs/impact-coverage.md) · [Architecture](docs/architecture.md) · [Development](DEVELOPMENT.md)

## Quickstart

### Watch the router block a command

Run the same harmless command twice on a **Beryl AX with factory firmware 4.9.0-op24**.
A temporary web server on the router’s loopback interface starts a test handler as root.
The handler asks Linux to run `/bin/busybox touch` to create a temporary file.
Only the second request turns on the seccomp launch filter.

Complete [setup](DEVELOPMENT.md#setup) on a Mac. The [runner](targets/gl-mt3000/web-impact.sh)
uses your [lab configuration](DEVELOPMENT.md#test-the-beryl-ax), a verified SSH host key, root access
with `CANNOTLAH_SSH_KEY` and the factory `uhttpd` service running.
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

The first demo isolates one Linux control. The actual nginx worker drops root privileges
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

**I use eBPF for two jobs — observation and enforcement.**
eBPF lets me run small programs inside the Linux kernel, the part of Linux that manages processes and network connections.
One set of eBPF programs records process activity. Another set enforces network rules.
A separate Linux feature called **seccomp** limits what each worker can ask the kernel to do.
For example, the [worker filter](targets/gl-mt3000/worker-filter.rs) denies program launches
and the [broker](targets/gl-mt3000/ubus-broker.rs) checks requests for the fixed log read.
Those controls work even when the process monitor and offline audit are both off.

```mermaid
flowchart TB
    Event["A process starts or exits"] --> Observe["eBPF · Observe processes"]
    Observe --> Record["Record the event"]

    Connect["The server tries to open<br/>an outbound connection"] --> Network["eBPF · Enforce network rules"]
    Network --> Block["Deny the connection"]

    Launch["A worker tries to<br/>run another program"] --> Filter["seccomp · Filter system calls"]
    Filter --> Stop["Deny the program launch"]

    classDef observe fill:#dbeafe,stroke:#2563eb,color:#172554
    classDef enforce fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef filter fill:#fef3c7,stroke:#b45309,color:#78350f
    class Observe observe
    class Network enforce
    class Filter filter
```

See [how worker permissions work](docs/architecture.md#worker-permissions), [which helpers can use the network](docs/architecture.md#helper-network-rules)
and [how the panel talks to other services](docs/architecture.md#how-the-panel-contacts-other-services).

## Further reading

- [Record formats](docs/architecture.md#record-formats) and [glossary](docs/architecture.md#glossary)
- [Mozilla Public License 2.0](LICENSE)
