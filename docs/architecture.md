# CannotLah architecture

[Web panel](#how-the-web-server-starts) · [Process monitor](#observation-and-offline-audit) · [Event contract](#event-contract) · [Audit](#offline-audit) · [Glossary](#glossary) · [Record formats](#record-formats)

On the Beryl AX, Linux runs two sets of eBPF programs.
The [process monitor](../targets/gl-mt3000/trace.rs) records events for analysis.
The [network programs](../targets/gl-mt3000/panel_network.rs) decide whether the web server or a helper can perform a network operation.
The [seccomp filter](../targets/gl-mt3000/worker-filter.rs) uses classic BPF instructions to restrict system calls in each worker.

## Supported hardware

CannotLah targets the **GL.iNet Beryl AX (GL-MT3000)** with factory firmware `4.9.0-op24`,
OpenWrt 24.10.4 and Linux 6.6.110 on ARM64.

| Function | Mechanism on this build |
| --- | --- |
| Observe processes | eBPF records scheduler events for fork, exec and exit. The [observer](../targets/gl-mt3000/TRACE.md) matches the cgroup ID to a service. |
| Restrict network access | [cgroup v2 programs](../docs/testing.md#isolation) control IPv4 and IPv6 sockets and traffic. |
| Restrict worker actions | Private mount and network namespaces isolate each worker. Seccomp filters system calls. This kernel exposes no usable BPF LSM attachment point. |

## Attacker model

Assume a network client can reach the management panel and exploit a bug in an nginx
worker. Give the attacker all the code execution, memory and open connections of that
worker. A login may come later, when a real administrator visits the compromised panel.

| Boundary | What it means |
| --- | --- |
| Trusted components | The Linux kernel enforces restrictions. The supervisor and nginx master start the workers. The broker, privileged helpers and factory session service validate and perform operations. A compromise of these components falls outside the worker model. |
| Worker access | The attacker can read data available to the worker, change replies, deny service and send data back over an existing browser connection. HTTPS protects traffic in transit. The worker handles the contents. |
| Administrator login | The normal login uses a challenge and response. A malicious worker can replace the page with one that captures a password before the browser computes the response. |
| Active session | The worker can copy session IDs it sees and submit requests with them. A valid administrator session proves access, not that the administrator intended a particular action. The broker still checks the method and arguments. |
| Enforcement | The worker cannot directly start another program. For a log read, the broker checks the session and accepts a fixed ten-line request. The caller cannot supply a command or choose its arguments. |

The [session and log checks](../targets/gl-mt3000/ubus-broker.rs) run outside the worker.
In the [router tests](testing.md#web-panel), logout invalidated the tested session for a
protected DNS read. It cannot undo an earlier action or recall data already disclosed.

## How the web server starts

```mermaid
flowchart TB
    Supervisor["Panel supervisor"] --> Group["Create an empty cgroup"]
    Group --> Policy["Attach eBPF network programs"]
    Policy --> Master["Start the nginx master in the group"]
    Master --> Listen["Open HTTP and HTTPS listeners"]
    Listen --> Workers["Start workers in the same group"]
    Workers --> Filter["Each worker installs seccomp"]
    Filter --> Ready["Accept browser requests"]
    Supervisor --> Local["Attach eBPF rules that block IP traffic"]
    Local --> Helper["Start helpers in the local group"]
    Helper --> Task["Start a separate child for DNS, HTTPS or DHCP"]
    Task --> Limited["Apply the rules for that task before it runs"]
    Ready <-->|Unix sockets| Helper
    classDef enforce fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    classDef filter fill:#fef3c7,stroke:#b45309,color:#78350f
    class Policy,Local,Limited enforce
    class Filter filter
```

The [supervisor](../targets/gl-mt3000/web-boot-supervisor.rs) starts the helpers in a [separate control group](architecture.md#helper-network-rules).
It attaches the network rules before the nginx master opens any listeners.
New workers inherit both the listening sockets and membership in the master’s cgroup.
The [worker startup code](../targets/gl-mt3000/worker-init.lua.in) applies the worker restrictions before request handling starts.

The two filters overlap. For example, seccomp rejects a worker’s request to create an IPv4 socket.
That request stops before the eBPF socket check runs.
The master can create the TCP sockets it needs to listen for browsers. Each worker inherits those sockets.
The cgroup rules cover both the master and its workers.

## Worker permissions

The nginx workers run as UID and GID 60001 with no supplementary groups or capabilities.
Each worker has private mount and network namespaces. It sets no-new-privileges and applies
seccomp before serving requests. The worker can reply on inherited sockets, read the files
visible in its private filesystem and request specific operations from the broker.
A compromised worker can still return sensitive data to a connected client.

### Why use a seccomp deny list?

The factory panel runs vendor code for many settings pages. An allow list built from the
requests I have exercised could break a rarely used page the first time it needs a missing
system call. The [worker filter](../targets/gl-mt3000/worker-filter.rs) takes a narrower
approach. For example, the worker can serve a page without launching a program, so the
filter rejects both Linux program launch calls, `execve` and `execveat`, with `EPERM`.
The log broker handles the one fixed log read separately.

The tradeoff is that unlisted calls pass this filter by default. It blocks `unshare`,
`setns` and `mount`, but leaves `clone`, `clone3`, `fsopen` and `move_mount` to the kernel’s
normal permission checks. A child inherits seccomp, so creating a child does not restore
the ability to launch a program. The deny list alone cannot guarantee that a worker
cannot create a namespace or change mounts. Each new kernel interface needs review.

## Observation and offline audit

**Did I capture the events I expected?** The lab observer compares process
events with a known workload on factory firmware. **Did an event break a
rule?** The host CLI tests that question offline with synthetic data.

Both paths use the same event reader. They draw conclusions from different
evidence. Neither path blocks an operation. A developer must separately change and test
the [worker filter](../targets/gl-mt3000/worker-filter.rs), [network rules](../targets/gl-mt3000/panel_network.rs)
or [broker](../targets/gl-mt3000/ubus-broker.rs) to change enforcement. No audit result or
generated profile is loaded by those controls.

```mermaid
flowchart TB
    subgraph Lab["Beryl AX"]
        Work["Controlled child processes"] --> Hooks["Linux process events"]
        Hooks --> Monitor["eBPF · Observe processes"]
        Work --> Witness["Workload log"]
    end
    subgraph Host["Host · offline analysis"]
        Monitor -->|v3 over SSH| Reader["JSON Lines reader"]
        Fixtures["Synthetic fixtures"] -->|v1 or v2| Reader
        Reader --> Replay["replay"]
        Replay --> File[("New JSON Lines file")]
        File -->|v3| Score["Reconcile event counts"]
        Witness -->|Independent reference| Score
        Reader -->|v2 training| Learn["profile"]
        Reader -->|v2 evaluation| Audit["audit or report"]
        Rules["Reviewed policy and digest"] --> Audit
    end
    classDef observe fill:#dbeafe,stroke:#2563eb,color:#172554
    class Monitor observe
```

The arrows show data dependencies. Each [CLI command](../README.md#cli-examples) runs separately.
For example, `audit` can read a fixture directly from standard input. Saving
a copy with `replay` is optional. The lab uses an existing SSH session with
strict host-key checks. The collector opens no listener and sends no commands.

## Where to process records

The router emits bounded records. A separate computer stores records, builds profiles and checks rules.
Both use the [Rust event reader](../src/events.rs). The offline workflow needs no network connection.
The collector has no command channel back to the router.

## Bounded collector

[Replay](../src/replay.rs) writes records in input order. Two limits control
different parts of the run.

| Limit | What happens at the boundary |
| --- | --- |
| 32 queued records | Reading pauses while the writer drains the batch. A clean end of input drains any smaller batch. |
| 4,096 unique records per run | Replay retains every accepted key even after writing a batch. A further record fails the run. |

![A 32-slot register fills in order, then empties in the same order while replay pauses input.](replay.svg)

For example, with **35 distinct valid records**, replay writes 32 before
reading record 33. It writes the last three at end of input. On success,
`queue_peak` is 32, `full_batches` is 1 and `written` is 35.
If record 35 instead repeats record 1, replay stops with 34 accepted,
32 written and two unwritten. The earlier batch stays in the file.

**Discard incomplete output.** A duplicate `(device_id, session_id, event_id)`,
invalid record, capacity overflow or I/O error stops replay without a retry.
A write can leave a partial line. Even if `written` equals `accepted`, a failed
final flush sets `complete` to false. Check both the exit code and `complete`.

Replay creates a new compact JSON Lines file in schema field order, at most
4,096 × 4,097 bytes including newlines. The operator manages retention.
A successful flush gives no crash durability guarantee. A pipe that closes
cleanly between records looks like a shorter input, so replay alone cannot
establish that the sender delivered every event.

## Event contract

The [reader](../src/events.rs) decodes one flat UTF-8 JSON object per line
with Serde. The limit is **4,096 bytes per line**, excluding LF or CRLF.
The final newline is optional. Empty input, blank lines, duplicate keys and
unknown fields fail validation. Keys are case-sensitive. Integers must use
unsigned decimal tokens without fractions or exponents. Times range from
zero through 2⁶³ − 1.

`validate-events` checks one record at a time. It cannot establish uniqueness,
ordering or whether a process actually existed. Event IDs are local to a
device and session. Monotonic nanoseconds are relative to the session.
Omit `wall_unix_ms` when UTC milliseconds since the Unix epoch are unavailable.
A process identity combines the PID and start tick count as `PID:ticks` to
distinguish reused PIDs within a session.

### Envelope v1

[Version 1](../schemas/event-v1.schema.json) uses synthetic device and session
IDs and source `fixture`. Use `null` for an unknown process. The categories
describe process lifecycle, network connections, configuration access or
sensor health. They carry no payload, file contents or measured counters.
Version 1 rejects attribution fields, cannot supply training evidence and
yields an indeterminate audit decision.

Two fields answer independent questions.

| Field | Interpretation |
| --- | --- |
| `outcome` | `attempted` leaves completion open. `completed` and `denied` require explicit results. `unknown` leaves the result unresolved. `unobservable` means the observer cannot see the result. |
| `coverage` | `observed` means the relevant signal was present, `partial` means incomplete evidence, `unknown` means unassessed and `unobservable` marks a blind spot. |

A gap cannot prove that an operation occurred. Missing health records cannot
establish that collection worked.

### Attributed fixtures v2

[Version 2](../schemas/event-v2.schema.json) adds three required fields to
the fixture format, `firmware`, `role_id` and `resource_class`. Use `unknown`
for a missing label. The fixture supplies the role independently of the PID,
so a null process can still support an audit decision.

### Pilot envelope v3

[Version 3](../schemas/event-v3.schema.json) describes scheduler events on
GL-MT3000 firmware `4.9.0-op24`. The source is `sched_tracepoint`. The event
ID combines a zero-based workload index and hook. The actor is `process`
and the gated child is `subject_process`.

| Hook and resource class | Actor | Subject |
| --- | --- | --- |
| `fork` | Parent | New child |
| `exec` | Child | Same child |
| `exit` | Child | Same child |

The observer maps the event-time cgroup ID through a checked directory
mapping. Unknown IDs yield partial coverage. The controlled SSH session
supplies a separate membership check. A role cannot establish authentication
or intent. A completed transition says nothing about file or network access.

The [pilot scorer](../src/pilot.rs) expects three transitions per child in
an armed trial. It compares workload witnesses, kernel hits, sent events and
stored records. This is how the [observation tests](../docs/testing.md#process-observation)
can detect missing events even when replay finishes successfully.

## Offline audit

[Profiling](../src/profile.rs) groups usable observations by role and counts
each combination of category, resource class and outcome. It rejects mixed
sources and excludes insufficient evidence. A v3 profile cannot become a
fixture policy. A candidate from training requires human review.

The [frozen evaluation](../DEVELOPMENT.md#evaluate-a-policy) uses a separately authored policy
and withheld inputs. Both `audit` and `report` check the supplied policy
digest and require audit mode. They use the same [decision logic](../src/audit.rs).
Only `audit` includes individual decisions.

```mermaid
flowchart TD
    Start{"Usable v2 evidence and<br/>firmware and role in scope?"}
    Start -->|No| Gap["indeterminate"]
    Start -->|Yes| Rule{"Does a rule forbid this<br/>category and resource?"}
    Rule -->|Yes| Ex{"Is this outcome<br/>an exception?"}
    Ex -->|Yes| Allow["exception"]
    Ex -->|No| Violation["violation"]
    Rule -->|No| Match{"Does the baseline include<br/>this observation?"}
    Match -->|Yes| Known["expected"]
    Match -->|No| New["unexpected"]
```

Usable evidence requires all three labels, observed coverage, a known and
observable outcome, and an event other than sensor health. A v3 record
always returns `indeterminate` under a fixture policy.

For example, the [normal fixture](../tests/fixtures/offline-audit/normal.jsonl)
ends with a resolver denied access to management configuration. The
[reviewed rule](../policies/examples/beryl-r1.json) forbids that resource
but explicitly excepts a denied check. The result is `exception`. Without
that exception the result would be `violation`, even if the baseline
included the observation. An `unexpected` result alone cannot prove an attack.

### Policy limits

An audit accepts up to 4,096 distinct events. It rejects empty input, malformed lines and duplicate
event IDs within the same device and session. The [policy validator](../src/policy.rs) accepts
up to 65,536 bytes, 32 roles and 128 expected entries and invariants combined. Each invariant allows
exceptions for up to two outcomes. Names are case-sensitive. The validator rejects duplicate keys,
conflicting rules and repeated IDs. Exception rationales must contain text, fit in 256 bytes
and contain no control characters.

## Network rules for the web server

The [panel policy](../targets/gl-mt3000/panel_network.rs) attaches seven eBPF programs.
If installation fails, the supervisor aborts startup before launching nginx.
One checks socket creation. Separate IPv4 and IPv6 programs check local address and port selection,
outbound connections and UDP sends. Linux calls each program at the corresponding network operation.

```mermaid
flowchart TB
    Action{"Which operation reaches<br/>the eBPF network rules?"}
    Action -->|Create an IP socket| Type{"TCP stream?"}
    Action -->|Connect or send UDP| Deny["Deny"]
    Action -->|Bind a socket| Address{"Approved local<br/>address and port?"}
    Type -->|Yes| Pass["Continue kernel checks"]
    Type -->|No| Deny
    Address -->|No| Deny
    Address -->|Yes| Bind["Continue kernel checks"]
    classDef denied fill:#fee2e2,stroke:#b91c1c,color:#7f1d1d
    classDef allowed fill:#ccfbf1,stroke:#0f766e,color:#134e4a
    class Deny denied
    class Pass,Bind allowed
```

The main profile permits the configured wildcard addresses on ports 80 and 443.
The test profile permits only loopback addresses on ports 18086 and 18087.
Sending a reply over an accepted TCP connection does not initiate a new connection.
The worker can also reach the [broker](../targets/gl-mt3000/ubus-broker.rs) through a local Unix socket.
The broker checks the caller and the request before it runs a fixed operation.

The [worker probe](../targets/gl-mt3000/worker-probe.rs) tests the cgroup rules before seccomp and network isolation take effect.

## Helper network rules

The [supervisor](../targets/gl-mt3000/web-boot-supervisor.rs) installs [eBPF programs](../targets/gl-mt3000/panel_network.rs)
on empty control groups before it starts the helpers. A child joins its group before it runs the program.
The broker stays in the local group while a separate child performs each network operation.

| Task | Direct IP access |
| --- | --- |
| Check requests, read logs, handle settings or stage firmware | None |
| Look up the firmware service | TCP or UDP port 53 on 127.0.0.1 or ::1 |
| Check for an update | TCP port 443 on one public IPv4 address from that lookup |
| Detect a WAN address offer | UDP from port 68 to 255.255.255.255 port 67 on eth0. Accept replies from port 67 to port 68 on eth0 |
| Check local services after the firmware test | HTTP on TCP port 80 and DNS on TCP or UDP port 53 at 127.0.0.1 |

The [metadata helper](../targets/gl-mt3000/firmware-metadata-trial.rs) resolves only firmware-api.gl-inet.com.
It rejects private and reserved addresses. It uses the selected address for both the rule and the connection.
The TLS client checks the certificate and hostname and sends a fixed request through a Unix socket.
The parent removes each temporary group after the child exits.

The [WAN helper](../targets/gl-mt3000/edgerouter-status-trial.rs) binds to eth0 and sends one discovery.
The packet filters check the interface and ports and require a standard 20-byte IPv4 header.
The helper checks the transaction and device identifiers before it reports an offer.
It never requests a lease.

## How the panel contacts other services

The [mediators](../targets/gl-mt3000/bus.rs) use private pairs of Unix sockets.
Each process gets its channel at startup. The request cannot select a new channel or name a socket.

```mermaid
flowchart LR
    Broker["Panel broker"] --> Session["Session operations"]
    Broker --> Read["Approved status reads"]
    Stage["Upload service"] --> Check["Session valid?"]
    Session --> Proxy["Factory web proxy"]
    Read --> Proxy
    Check --> Proxy
    Proxy --> Bus["Factory ubus"]
    Broker --> Fixed["Fixed log or service operation"]
    Fixed --> Bus
    Gate["FastCGI gate"] --> Jail["Start the sandbox"]
    Jail --> Private["Private ubus with no factory services"]
```

The [broker](../targets/gl-mt3000/ubus-broker.rs) checks the caller and reconstructs the approved request before it selects a channel.
The receiving process checks the request again. If a channel fails, the broker cannot send that request directly to the factory socket.
The private bus and the mediators inherit the local eBPF policy.
Shared factory services retain their own network permissions.

| Process | Authority |
| --- | --- |
| Session mediator, user 60005 | Fixed login, challenge and session operations |
| Status mediator, user 60006 | Exact read operations with fixed arguments |
| Upload mediator, user 60007 | Check a session identifier and return one byte |
| Privileged operations process | Check the administrator session and run the fixed log reader. The separate live DNS and routing tests can also enable fixed changes. |
| Private bus, user 60008 | Support the FastCGI sandbox without exposing factory services |

The broker, upload service and FastCGI gate use private views of the runtime directory.
The three non-root mediators see one socket in a read-only filesystem and run with private network namespaces and seccomp.
The factory proxy requires owner write permission. Each mediator keeps only the Linux capability
`CAP_DAC_OVERRIDE` to connect to that socket. The factory permissions stay unchanged.
The privileged operations process still needs root access to the real bus. Its input accepts only fixed operation codes,
session identifiers and the applicable boolean flags. The boot supervisor disables live DNS and routing changes.

## Startup and recovery

The [runner](../targets/gl-mt3000/web-boot-runner.rs) and [supervisor](../targets/gl-mt3000/web-boot-supervisor.rs) check the package,
prepare a private work area and start the restricted server. A restart requires cleanup of
the previous workers. An independent timer can restore the factory server.
The offline audit has no control over startup or enforcement.

Recovery must match the installed paths and init script digest. The one-off
[recovery script](../targets/gl-mt3000/web-boot-recovery.init) and
[guard](../targets/gl-mt3000/web-boot-recovery-guard.sh) only cover the original trial bundle.
They cannot recover a renamed bundle. Check the [recovery plan for the intended change](../DEVELOPMENT.md#risk-tiers).

### Administration after restart

Check sign-in, session expiry and access after a crash and reboot. For DNS, DHCP, LAN,
routing and firewall changes, verify the stored setting, observe its effect from a client
and restore the original state. Confirm that LuCI activation stays blocked. Measure latency
and throughput against the factory server. Reset, firmware installation and flash recovery
require separate testing on a spare device.

### Panel compatibility

The [firmware comparison](../tests/firmware/README.md) covers 320 operations.
Of 145 functional checks, 76 match. The remaining 69 include 35 writes with unchanged
readback, nine HTTP 500 responses and 25 RPC errors. The other 175 checks cover dispatch only.
An accepted request alone cannot establish that a setting changed.

In the guest, `network.get_available_address_list` lacks the vendor command proxy and `zerotier.get_status` requires a denied shell command. `local-access.get_config` reads four listener lines from
a private file. That file was missing on the router. Only 48 of 72 matching guest reads
also matched on the router. Two requests returned HTTP 500, two returned RPC errors
and 20 returned different data. See the [hardware checklist](../tests/firmware/physical.md).

## Disposable process tests

The [seccomp test](../docs/testing.md#isolation) and
[service sandbox test](../docs/testing.md#isolation) restrict disposable
children in private temporary directories. The supervisor stays outside the restriction
and bounds the run. After an interruption, wait for the timeout and check the process
and directory from a fresh SSH session. Remove only confirmed test leftovers.
Leave unrelated services running.

## Glossary

### Events and rules

| Term | Meaning in this project |
| --- | --- |
| Event | A record of an action or an attempt. An attempt can fail. |
| Fixture | Test data that gives each test the same starting conditions. |
| Collector | The program that receives and stores event records. |
| Profile | A summary of the actions that the program observed. |
| Policy | A set of rules for a service. |
| Audit | A comparison of recorded events with a policy. |
| Attribution | The process of identifying which service caused an event. |
| Indeterminate | The evidence is insufficient for a decision. |
| CLI | Command-line interface. Here you type commands for the program `cannotlah`. |
| JSON Lines | A text format with one data record on each line. |
| Digest or checksum | A value that helps you check if the contents of a file changed. |

### Panel tests

| Term | Meaning in this project |
| --- | --- |
| Firmware | The software that the manufacturer supplies for the router. |
| Host | The computer that runs a test. |
| Virtual machine (VM) or guest | An isolated computer that runs in software on the host. |
| Control or baseline | The version or result used for comparison. |
| Candidate | The version under test. |
| Confinement | Limits on the files, programs and services that a process can use. |
| RPC | Remote procedure call. The panel asks a service to perform a named operation. |
| Method pair | A service name and an operation name, such as `led.get_config`. |
| Dispatch | How the panel directs a request to the code that handles it. |
| Readback | A second request to check the value after a change. |
| Shadow write | A change to a test copy of a setting. The original stays in place. |
| Parity | The same observable result for the same operation under the specified conditions. |
| HTTP 500 | The web server reported an internal error. |
| CVE | An identifier for a publicly reported security flaw. Blocking one possible effect does not prove that the flaw is fixed. |

### Router software

| Term | Meaning in this project |
| --- | --- |
| nginx | The web server for the main GL.iNet panel. A worker is a process that handles requests. |
| LuCI and uHTTPd | LuCI is a separate administration interface. The uHTTPd web server serves it on the tested router. |
| CGI and FastCGI | Interfaces through which a web server sends requests to another program. |
| ubus and rpcd | Router services exchange messages through ubus. The rpcd service handles requests for certain operations. |
| Broker | A program that checks a request before it performs a permitted operation for another program. |
| UCI | The system that OpenWrt uses to manage settings. |
| procd | The program that starts and monitors services on this router. |
| eBPF | A Linux facility that can run small programs in the kernel. I use it to observe processes and test network restrictions. |
| cgroup | A Linux control group. Linux can apply a network rule to the processes in the group. |
| BPF LSM | A Linux Security Module that lets eBPF programs participate in kernel security decisions. |
| seccomp | A Linux feature that can restrict the requests a process makes to the kernel. |
| NoNewPrivs (NNP) | A Linux setting that prevents a process from gaining new privileges when it starts another program. |
| SSH | Secure Shell. A way to use a command line on another computer over an encrypted connection. |
| Watchdog | An independent program that checks a deadline and can start recovery. |
| Rollback | The procedure that restores the previous state. |

## Record formats

See the [event contract](#event-contract) for how to interpret fields and [development guide](../DEVELOPMENT.md#task-workflow) for regeneration.

<!-- formats:start -->

### event-v1

[Schema](../schemas/event-v1.schema.json) · [Architecture](#envelope-v1) · [Validator](../src/events.rs) · [Examples](../tests/fixtures/events.jsonl) · [Test cli_contract](../tests/cli.rs)

<details>
<summary>Fields and constraints</summary>

- `record.schema_version` (required) `{"const": 1}`
- `record.device_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.session_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.event_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.monotonic_ns` (required) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`
- `record.category` (required) `{"enum": ["process_lifecycle", "network_connection", "configuration_access", "sensor_health"]}`
- `record.process` (required) `{"pattern": "^[1-9][0-9]{0,9}:[0-9]{1,20}$", "type": ["string", "null"]}`
- `record.source` (required) `{"const": "fixture"}`
- `record.outcome` (required) `{"enum": ["completed", "attempted", "denied", "unknown", "unobservable"]}`
- `record.coverage` (required) `{"enum": ["observed", "partial", "unknown", "unobservable"]}`
- `record.wall_unix_ms` (optional) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`

</details>

### event-v2

[Schema](../schemas/event-v2.schema.json) · [Architecture](#attributed-fixtures-v2) · [Validator](../src/events.rs) · [Examples](../tests/fixtures/offline-audit/training.jsonl) · [Test strict_attribution_and_session_scope](../tests/cli.rs)

<details>
<summary>Fields and constraints</summary>

- `record.schema_version` (required) `{"const": 2}`
- `record.device_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.session_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.event_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.monotonic_ns` (required) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`
- `record.category` (required) `{"enum": ["process_lifecycle", "network_connection", "configuration_access", "sensor_health"]}`
- `record.process` (required) `{"pattern": "^[1-9][0-9]{0,9}:[0-9]{1,20}$", "type": ["string", "null"]}`
- `record.source` (required) `{"const": "fixture"}`
- `record.outcome` (required) `{"enum": ["completed", "attempted", "denied", "unknown", "unobservable"]}`
- `record.coverage` (required) `{"enum": ["observed", "partial", "unknown", "unobservable"]}`
- `record.wall_unix_ms` (optional) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`
- `record.firmware` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.role_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.resource_class` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`

</details>

### event-v3

[Schema](../schemas/event-v3.schema.json) · [Architecture](#pilot-envelope-v3) · [Validator](../src/events.rs) · [Examples](../tools/schema_checks.py) · [Test pilot_rejects_event_file_as_measurements](../tests/cli.rs)

<details>
<summary>Fields and constraints</summary>

- `record.schema_version` (required) `{"const": 3}`
- `record.device_id` (required) `{"const": "beryl-lab"}`
- `record.session_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.event_id` (required) `{"pattern": "^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$", "type": "string"}`
- `record.monotonic_ns` (required) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`
- `record.category` (required) `{"const": "process_lifecycle"}`
- `record.process` (required) `{"pattern": "^[1-9][0-9]{0,9}:[0-9]{1,20}$", "type": "string"}`
- `record.source` (required) `{"const": "sched_tracepoint"}`
- `record.outcome` (required) `{"const": "completed"}`
- `record.coverage` (required) `{"enum": ["observed", "partial"]}`
- `record.wall_unix_ms` (optional) `{"maximum": 9223372036854775807, "minimum": 0, "type": "integer"}`
- `record.firmware` (required) `{"const": "4.9.0-op24"}`
- `record.role_id` (required) `{"enum": ["dropbear", "uhttpd", "cannotlah-lab", "unknown"]}`
- `record.resource_class` (required) `{"enum": ["fork", "exec", "exit"]}`
- `record.subject_process` (required) `{"pattern": "^[1-9][0-9]{0,9}:[0-9]{1,20}$", "type": "string"}`

</details>

### policy-v1

[Schema](../schemas/policy-v1.schema.json) · [Architecture](#offline-audit) · [Validator](../src/policy.rs) · [Examples](../policies/examples/beryl-r1.json) · [Test frozen_inputs_match](../tests/cli.rs)

<details>
<summary>Fields and constraints</summary>

- `record.schema_version` (required) `{"const": 1}`
- `record.revision` (required) `{"maximum": 4294967295, "minimum": 1, "type": "integer"}`
- `record.mode` (required) `{"enum": ["learn", "audit"]}`
- `record.model` (required) `{"const": "GL-MT3000"}`
- `record.firmware` (required) `{"$ref": "#/$defs/label"}`
- `record.roles` (required) `{"items": {"$ref": "#/$defs/role"}, "maxItems": 32, "minItems": 1, "type": "array", "uniqueItems": true}`
- `observation.category` (required) `{"enum": ["process_lifecycle", "network_connection", "configuration_access"]}`
- `observation.resource_class` (required) `{"$ref": "#/$defs/label"}`
- `observation.outcome` (required) `{"$ref": "#/$defs/outcome"}`
- `exception.outcome` (required) `{"$ref": "#/$defs/outcome"}`
- `exception.rationale` (required) `{"maxLength": 256, "minLength": 1, "pattern": "\\S", "type": "string"}`
- `invariant.id` (required) `{"$ref": "#/$defs/label"}`
- `invariant.category` (required) `{"enum": ["process_lifecycle", "network_connection", "configuration_access"]}`
- `invariant.resource_class` (required) `{"$ref": "#/$defs/label"}`
- `invariant.severity` (required) `{"$ref": "#/$defs/severity"}`
- `invariant.exceptions` (required) `{"items": {"$ref": "#/$defs/exception"}, "maxItems": 2, "minItems": 0, "type": "array", "uniqueItems": true}`
- `role.role_id` (required) `{"$ref": "#/$defs/label"}`
- `role.expected` (required) `{"items": {"$ref": "#/$defs/observation"}, "maxItems": 128, "minItems": 0, "type": "array", "uniqueItems": true}`
- `role.unexpected_severity` (required) `{"$ref": "#/$defs/severity"}`
- `role.invariants` (required) `{"items": {"$ref": "#/$defs/invariant"}, "maxItems": 128, "minItems": 0, "type": "array", "uniqueItems": true}`

</details>

<!-- formats:end -->
