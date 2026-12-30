# CannotLah

Enterprise networks are full of third-party devices like routers, cameras, and power distribution units (PDUs).
Security issues keep surfacing in these devices, but network administrators have few ways to secure them on their own.
They depend on vendors to find vulnerabilities, release patches, and keep supporting older hardware.

**CannotLah aims to stop a bug in one service from giving an attacker control of the whole device.**
I study what each service needs to do and restrict it to those actions.
Even if an attacker exploits a vulnerability, I want to stop them from taking over the device,
stealing credentials, or using it to attack the rest of the network.

Different vulnerabilities can give an attacker the same power. If a service never needs to launch another program,
I can block that action across many known vulnerabilities (CVEs) and even bugs nobody has discovered yet.
That makes administrators less dependent on how quickly a vendor ships a patch and gives them time to test updates before deployment.

## How a log viewer could give an attacker control

**No login required.** An attacker who could reach the GL.iNet Beryl AX (GL-MT3000)
web panel on firmware 4.1.0 Release 2 could hide a command in a request for log entries.
The router would run it. NIST rates [CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778)
**9.8 out of 10 (Critical)** on the CVSS 3.1 scale.

**Why should a log viewer have that much power?**

With CannotLah enabled, **Linux blocks the web worker from starting a shell or any other program.**
Even if a bug tricks the worker into trying, the command never runs.

![The same malicious log request reaches two panels. A panel with full privileges can run the hidden command. With CannotLah, Linux blocks the launch.](docs/attack-path.svg)

You can still click **Show log**. The panel sends your request to a separate service.
It checks your permissions and asks a helper to fetch ten lines using a fixed command.
The panel displays the result.

Download the [interactive diagram](docs/attack-path.html) and open it in a browser.
Switch between **Attack path** and **Normal request**, or explore the **Router cutaway**.

## Project scope

CannotLah targets the **GL.iNet Beryl AX (GL-MT3000)** with [factory firmware](docs/architecture.md#supported-hardware).
On [firmware 4.9.0-op24](docs/testing.md#web-panel),
the panel served the approved log request while Linux blocked direct program launches, including after a service restart.

[Quickstart](#quickstart) · [Impact coverage](docs/impact-coverage.md) · [Architecture](docs/architecture.md) · [Development](DEVELOPMENT.md)

## Quickstart

### Watch the router block a command

Run a temporary copy of the web panel on a **Beryl AX running 4.9.0-op24**.
The trial asks it to read the dynamic DNS settings, then tries to launch a command
that would create a harmless marker file. The read should work. The file should never appear.

Complete [setup](DEVELOPMENT.md#setup) on a Mac. The [device runner](tools/panel_trial.py)
uses your [lab configuration](DEVELOPMENT.md#test-the-beryl-ax), a verified SSH host key and root access
with `CANNOTLAH_SSH_KEY`. Keep a separate way to recover the router.

1. From the project directory, run `./cannotlah-dev test device health`. Stop if it fails.
2. Run `./cannotlah-dev test device confined`. This builds the ARM64 programs, starts
   the temporary panel, tests it, restarts it and repeats the checks before cleanup.
3. Replace `RUN_ID` with the confined run’s ID and inspect the result.

```sh
./cannotlah-dev test evidence --run RUN_ID --json
```

| What to check | Expected result |
| --- | --- |
| Normal read | `gate_native_equals_production=yes` and `restart_gate_native_equals_production=yes` are both true. The temporary panel returned the same settings as the factory panel. |
| Blocked command | A passing trial requires Linux to return `EPERM` on the worker’s direct launch attempt and the marker file to stay absent, including after restart. The [trial script](targets/gl-mt3000/web-path-remote.sh) checks both internally. |
| Unauthorized change | `shadow_dns_forged_session=denied_no_write` is true. A forged session could not change the test DNS settings. |
| Cleanup | `health.result` is `restored`. The router’s routes and configuration match the starting state. |

See [what I tested](docs/testing.md) for the log viewer results and other checks.

### CLI examples

<details>
<summary>Inspect findings, create a policy candidate or replay events</summary>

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
