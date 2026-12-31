# CannotLah architecture

[Web panel](#how-the-web-server-starts) · [Process monitor](#observation-and-offline-audit) · [Event contract](#event-contract) · [Audit](#offline-audit) · [Backlog rules](#backlog-rule-functions) · [Glossary](#glossary) · [Record formats](#record-formats)

A web worker trying to launch a shell hits the [seccomp filter](../targets/gl-mt3000/worker-filter.rs).
It uses classic BPF instructions. The [cgroup eBPF programs](../targets/gl-mt3000/panel_network.rs)
enforce network rules for the panel and its helpers. A separate [eBPF monitor](../targets/gl-mt3000/trace.rs)
records process events.

## Retrofitting vendor firmware

CannotLah keeps the Beryl AX’s login flow, settings pages and service manager.
It separates the web worker from privileged operations. For **Show log**, the
worker requests ten lines, the broker checks the session and a helper reads the log.

| Existing tool | What it provides | How it relates to CannotLah |
| --- | --- | --- |
| [OpenWrt procd jails](https://github.com/openwrt/openwrt/blob/main/package/system/procd/files/procd.sh) | OpenWrt can start a service in a jail and specify which paths it can see. | I use procd for supervision and [ujail for CGI](../targets/gl-mt3000/cgi-launch.rs). Inside nginx, workers give up privileges after the master opens the listening sockets. |
| [AppArmor](https://docs.kernel.org/admin-guide/LSM/apparmor.html) | Profiles restrict what a process can access. | The CannotLah broker checks application details such as the session and requested log length. |
| [systemd sandboxing](https://man7.org/linux/man-pages/man5/systemd.exec.5.html) | Service units can restrict system calls and filesystem access. | This router uses procd. I keep that startup path and apply restrictions at the points where the master, workers and helpers take on different jobs. |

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
worker. The attacker can then wait for an administrator to sign in.

| Boundary | What it means |
| --- | --- |
| Trusted components | The Linux kernel enforces restrictions. The supervisor and nginx master start the workers. The broker, privileged helpers and factory session service validate and perform operations. A compromise of these components falls outside the worker model. |
| Worker access | The attacker can read data available to the worker, change replies, deny service and send data back over an existing browser connection. HTTPS protects traffic in transit. The worker handles the contents. |
| Administrator login | The normal login uses a challenge and response. A malicious worker can replace the page with one that captures a password before the browser computes the response. |
| Active session | The worker can copy session IDs it sees and submit requests with them. The broker checks the method and arguments on every request. |
| Enforcement | The worker cannot directly start another program. For a log read, the broker checks the session and accepts a fixed ten-line request. The caller cannot supply a command or choose its arguments. |

The [session and log checks](../targets/gl-mt3000/ubus-broker.rs) run outside the worker.
In the [router tests](testing.md#web-panel), logout invalidated the tested session for a
protected DNS read.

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

### Which RPC handlers can run?

Boot and worker trials insert the [RPC guard](../targets/gl-mt3000/rpc-guard.lua)
at the start of `oui.rpc.call`, before lookup of Lua modules or native services.
Only listed object and method pairs can proceed. Network and Wi-Fi reads take
no arguments. DNS and edge routing changes go through the existing adapters and
broker validation. Factory network and Wi-Fi setters, password changes, file
sharing, media services and unknown handlers are unavailable through this path.
Unlisted features are unavailable even to an administrator.

The [FastCGI gate](../targets/gl-mt3000/fcgi-gate.rs) accepts only the internal
`/rpc` DDNS configuration read with empty arguments. It rejects direct
`/cgi-bin/glc` requests and duplicate JSON fields and reconstructs the request.
The worker filter and broker remain necessary if the worker itself is compromised.
These rules do not cover separate service listeners or establish router results
for the [impact reports](impact-coverage.md).

### Isolated firmware settings

The [networkless VM profile](../tests/firmware/README.md#private-settings-in-the-isolated-panel)
uses the same guard with a separate [private settings adapter](../targets/gl-mt3000/panel-shadow.lua).
The VM startup configuration alone creates the shared memory dictionary that enables it.
The adapter checks the root session and maps each supported write to a private
getter. It validates all fields, limits each record to 32 KiB and checks for
conflicting writes before storing it. Unrecognized requests still go through
the guard. The adapter cannot issue a factory write or start a service.
Neither the router trial nor boot configuration installs these modules.
The 145 matched VM cases measure projected RPC values and private readback.
They do not establish live router functionality.

### Why use a seccomp deny list?

The [worker filter](../targets/gl-mt3000/worker-filter.rs) blocks program launches
while preserving the system calls the vendor panel uses to serve requests.
Linux returns `EPERM` for `execve` and `execveat`. Children inherit the filter.

The filter also blocks `unshare`, `setns` and `mount`. Unlisted calls, including
`clone`, `clone3`, `fsopen` and `move_mount`, follow the kernel’s normal permission checks.

## Observation and offline audit

**Did I capture the events I expected?** The lab observer compares process
events with a known workload on factory firmware. **Did an event break a
rule?** The host CLI tests that question offline with synthetic data.

Both paths use the same event reader. Enforcement runs independently in the
[worker filter](../targets/gl-mt3000/worker-filter.rs), [network rules](../targets/gl-mt3000/panel_network.rs)
and [broker](../targets/gl-mt3000/ubus-broker.rs). Changing an audit policy leaves those controls unchanged.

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

The arrows show data dependencies. Each [CLI command](../DEVELOPMENT.md#cli-examples) runs separately.
For example, `audit` can read a fixture directly from standard input. Saving
a copy with `replay` is optional. The lab uses an existing SSH session with
strict host-key checks. The collector reads that stream without opening a listener or sending commands.

## Where to process records

The router emits bounded records. A separate computer stores records, builds profiles and checks rules.
Both use the [Rust event reader](../src/events.rs). The offline workflow needs no network connection.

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

## Event contract

The [reader](../src/events.rs) decodes one flat UTF-8 JSON object per line
with Serde. The limit is **4,096 bytes per line**, excluding LF or CRLF.
The final newline is optional. Empty input, blank lines, duplicate keys and
unknown fields fail validation. Keys are case-sensitive. Integers must use
unsigned decimal tokens without fractions or exponents. Times range from
zero through 2⁶³ − 1.

`validate-events` checks one record at a time. Event IDs are local to a device and session. Monotonic nanoseconds are relative to the session.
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

Treat collection gaps and missing health records as unknowns.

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
supplies a separate membership check. The role identifies the service.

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
included the observation.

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

The [worker probe](../targets/gl-mt3000/worker-probe.rs) tests the cgroup rules before seccomp
and network isolation take effect. The [trial](../targets/gl-mt3000/web-path-remote.sh)
requires the worker to report denied TCP connections, UDP socket creation and
unapproved binds for both IPv4 and IPv6. This ordering lets me attribute those
denials to the cgroup rules even though seccomp later blocks new IP sockets too.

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
The privileged operations process connects to the real bus as root. Its input accepts only fixed operation codes,
session identifiers and the applicable boolean flags. The boot supervisor disables live DNS and routing changes.

## Startup and recovery

The [deployment command](../tools/web_deploy.py) targets the existing nginx
service on factory `4.9.0-op24`. It uses the Mac’s pinned SSH connection,
compares the router’s init script with the known factory digest and renders
the [procd startup script](../targets/gl-mt3000/nginx-procd.init.in) with
the verifier and manifest digests. The original init script stays in
`/usr/lib/cannotlah/factory-nginx.init`.

The [device manager](../targets/gl-mt3000/web-deploy.sh) checks the transfer,
prepares a disposable runtime and runs nginx’s configuration check before
changing the service. It records the original LuCI state and enables the
[recovery guard](../targets/gl-mt3000/web-deploy.init) at startup priority
79, ahead of nginx at 80. Once the guard reports ready, the manager stops
and disables uHTTPd, replaces the nginx init script by atomic rename and
syncs the filesystem. The Mac requests one reboot.

At each startup the [runner](../targets/gl-mt3000/web-boot-runner.rs)
prepares a fresh runtime. The [supervisor](../targets/gl-mt3000/web-boot-supervisor.rs)
applies network policy and checks the workers’ credentials, isolation and
seccomp state. The Mac requires a new boot ID, the same deployment transaction,
two restricted workers, healthy HTTP and HTTPS, DNS, a route back to the Mac,
unchanged configuration hashes and an authenticated log read. The ten-line
request must return a nonempty log of at most 65,536 bytes. The hundred-line
request must return the adapter’s invalid-parameters error (`-32602`).
The Mac logs out before confirming the installation.

A pending deployment has a four-minute deadline on each boot. The guard
runs under procd independently of SSH. Confirmation and rollback take the
same lock. A failed check triggers rollback from the Mac. If the Mac is
gone, the guard restores factory nginx and the original LuCI state. After
commit the guard stays dormant. Later reboots start the protected service
without a Mac. Use SSH for [rollback or removal](../README.md#check-or-undo-the-deployment).
The manager refuses to overwrite an unrelated nginx init script.

The earlier [recovery script](../targets/gl-mt3000/web-boot-recovery.init)
and [guard](../targets/gl-mt3000/web-boot-recovery-guard.sh) belong to the
bounded boot trial. They always restore the factory panel after the trial.

### Administration after restart

Check sign-in, session expiry and access after a crash and reboot. For DNS, DHCP, LAN,
routing and firewall changes, verify the stored setting, observe its effect from a client
and restore the original state. Confirm that LuCI activation stays blocked. Measure latency
and throughput against the factory server.

### Panel compatibility

The [firmware comparison](../tests/firmware/README.md) checks 320 panel methods.
See the [results](testing.md#panel-compatibility) and [hardware checklist](../tests/firmware/physical.md).

## Disposable process tests

The [seccomp test](../docs/testing.md#isolation) and
[service sandbox test](../docs/testing.md#isolation) restrict disposable
children in private temporary directories. The supervisor stays outside the restriction
and bounds the run. After an interruption, wait for the timeout and check the process
and directory from a fresh SSH session. Remove only confirmed test leftovers.
Leave unrelated services running.

## Interactive CVE catalog

The [diagram](attack-path.html) uses the same request and outcome data in
both views. The four featured examples link to the corresponding test results
or RPC policy. The other 60 entries pair the reported impact with a model
of a defensive control. The [impact inventory](impact-coverage.md) groups
the reports and links to their public records.

Each entry supplies an attack path and a normal request. In the cutaway,
the selected path targets storage, execution or service dispatch.
A rejected request stops at the control. An accepted request reaches the
target and returns a response. The URL fragment `#cves/CVE-2023-20198`
selects one report. The `#rules` fragment opens the nine rule examples.

## Backlog rule functions

The [rule functions](../tools/backlog_rules.py) return decisions for all nine
backlog categories. The [tests](../tests/test_backlog_rules.py) cover accepted,
rejected and malformed inputs.

| ID | Backlog category | Rule function |
| --- | --- | --- |
| `auth` | Management authentication and authorization | `allow_operation` returns true for a listed operation and role with `session_verified=true` before expiry. |
| `helper` | Panel commands and privileged helpers | `allow_helper` returns true for a listed helper operation with exact arguments. |
| `service` | Separate network-facing services | `allow_service_capability` returns true for a listed service and capability pair. |
| `firmware` | Firmware, configuration and provisioning input | `allow_firmware_input` returns true for `vendor-update` with `signature_verified=true`, a newer version and the rollback floor satisfied. |
| `secrets` | Credential and configuration disclosure | `allow_secret_read` returns true for a listed service and secret pair. |
| `changes` | Unauthorized network and account changes | `confirm_change` returns true for an approved admin value when `readback_verified=true` and the observed value matches. |
| `persistence` | Persistence and outbound command-and-control | `allow_persistence_or_outbound` returns true for a listed service, action and target. |
| `traffic` | Traffic interception and LAN movement | `allow_traffic` returns true for a listed service, action and destination. |
| `storage` | Destructive writes and availability | `allow_storage_write` returns true for a listed service, action and path. |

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
| CVE | An identifier for a publicly reported security flaw. |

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
| eBPF | A Linux facility that can run small programs in the kernel. I use it to observe processes and enforce network restrictions. |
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

### Temporary system LED control

Only the explicit GL-MT3000 LED trial enables the confined LED adapter.
The broker checks the factory root session on every panel request. Three
fixed operations read, enable or disable the white system LED through sysfs.
The privileged SSH operator can also exercise the off operation locally.
A detached watchdog pauses the gl_led instance to prevent its polling loop
overriding the setting. It disarms the trial under the same file lock as the
broker, restores initial brightness and resumes the instance. No trigger, boot setting or UCI value changes.

### Opt-in board profile

The GL-MT3000 board trial collects a bounded startup snapshot on the SSH
side before serving a request. The [collector](../targets/gl-mt3000/board-read.lua)
receives no browser input. It projects non-secret fields without copying
VPN credentials, full configurations or custom repository URLs to the worker.
The root-only file stays in the private trial directory. The [broker](../targets/gl-mt3000/board.rs)
requires a factory administrator session and selects a single projection by
operation number. A group number selects entries within one client list.
Only exact factory feed lines can return a public ROM URL. The LAN snapshot
contains validated address, MAC, tag and name fields. The repeater view
combines the radio MAC and DFS capability with live reconnect flags.
Address discovery uses a directly assigned public IPv4 address
on a single default route. A private lease needs a fresh upstream observation.
The startup snapshot does not track changes to existing records.
Client group rows come from instantiated groups, excluding provider templates.
Empty providers include typed metadata. The uninitialized WireGuard server
returns empty key fields only when neither key exists. The default OpenVPN
profile includes public DH parameters from a fixed, bounded ROM file.
No credential value or configurable file path enters these projections.
The [group handler](../targets/gl-mt3000/board_groups.rs) supplements the
two group lists with a live read of a single empty test folder per client.
It accepts only creation of Lab, rename to Changed and removal of Changed.
A root-owned marker records creation in the current trial. The mediator
checks the exact group fields and rejects ID collisions and client or peer
sections. It never changes tunnel settings or starts a connection. Remote package indexes, active
DDNS and active ZeroTier are outside this profile.

The broker reads the switch assignment and LED preference directly from UCI.
Only the interactive board trial enables switch assignment. It accepts LED
or no function and refuses to replace a different assignment. The setting
survives trial shutdown. No VM settings module is transferred.

A second private snapshot supplies Wi-Fi, reboot and screen schedules and
an empty tunnel list only for the disabled default routing profile. Switch
synchronization checks compare the live GPIO and LED setting. The broker
does not synchronize hardware on assignment. The switch page uses only the
number of saved repeater networks. The broker returns up to 128 empty
entries without identifiers or credentials. The disabled ZeroTier profile
exposes only three false flags. Successful calls log a fixed operation
number without arguments or response data in the temporary trial log.

The package page uses the same numeric field as the VPN group selector
for a page index from 1 to 128. The collector sorts up to 1024 installed
name and version pairs. Each reply contains at most eight entries.
For the repository totals, the collector counts distinct validated names
absent from the installed set in the bounded root-owned backup list.
Only the count enters the snapshot. Search and details are limited to BusyBox. The collector uses the ROM
package record without the internal Auto-Installed flag when the installed
record matches it. A mismatch returns only the installed name and version. Package management, including
automatic repository updates requested by the UI, remains blocked.

The board's saved failover and IGMP getters check the persistent profile
separately from kernel-only trial changes. The hosts read requires a match
with both ROM and a literal default and returns only that constant. Three
firewall getters can recognize the retained, disabled redirect beside a
disabled DMZ and the exact final deny chain. Recognition never restores
a write marker or permits changes to those rows. New factory-named rejections
use a separate nftables table. The broker requires exact legacy rows, checks
for section collisions and limits deletion to records in the current trial.

Nine factory getters share existing authenticated read operations for
Tor, AdGuard Home, Tailscale, empty parental profiles, disabled DMZ,
WAN drops, blacklist mode, disabled IPv6 and inactive DPI. They accept
no arguments. The parental read can recognize the exact empty profile
from a previous trial without granting edit ownership. A reply can
confirm a current setting without proving the prior write.

Only the interactive board trial serves [live checks](../targets/gl-mt3000/board-check.html)
on the loopback listener. Fixed buttons use the factory client and normal
session checks. They report field checks without copying credentials or
returning raw replies. These checks are separate from stock UI coverage.
The factory numeric selector 1 and the app label both select operation 47.
The broker receives only the operation number and session context.
The weekly statistics preference requires disabled app statistics before
and after commit. It never starts collection or clears data.
On the disabled br-lan CAKE profile, a one-time edit from zero rates
or the earlier reversed trial pair saves 42 Mbps up and 55 Mbps down.
The LAN queue faces clients, so UCI upload is 55000 and download is 42000
in kbit/s. The mediator checks the
disabled state and both rates before and after. It cannot enable shaping,
change interfaces or start the service. The separate disabled DPI QoS
profile stores 23 up and 42 down without scaling. As on the factory
panel, all eight application categories stay at middle priority while
disabled. Other profile shapes fail closed.

The [rule scenarios](../targets/gl-mt3000/board_firewall.rs) use reserved
UCI sections in a fixed order. Inbound and outbound TCP rejections are
applied to the eth0 and br-lan forward path in a separate nftables table.
The mediator checks its saved representation before replacement. It never
invokes the firewall include scripts. It checks the eight expected UCI
include definitions and compares their files with the read-only image. Redirect records stay disabled and
require an initially empty port-forward configuration. The check page
displays trial results only. This leaves ordinary fw4 reload, inbound
forwarding and traffic verification as separate checks. A failed apply
may leave UCI ahead of the kernel. Check both before retrying.

The [preference checks](../targets/gl-mt3000/board_preferences.rs) change
only the live detection interval for the existing failover mode. The
disabled IPv6 default and disabled full-cone NAT and SIP options can be
reapplied without enabling anything. In the default profile, DDNS, DPI and package source requests
only verify matching inactive or empty settings. The reply distinguishes
these checks from writes. Provider activity, feed replacement and
activation of a new filter remain outside that default profile.

The [network trial](../targets/gl-mt3000/board_edge.rs) accepts a disabled
DMZ beside the disabled test redirect. Separate runtime actions add drops
on WAN input, enable LAN snooping with IGMPv2 and block a single synthetic
MAC on an empty active blacklist. Only the DMZ record is persistent. No
client-provided values reach the kernel or the UCI command line.

The [parental control trial](../targets/gl-mt3000/board_parent.rs) checks
the empty starting configuration, factory dependencies and service state.
It enables the scheduler, adds a fixed drop group for a synthetic client,
renames it and removes only that trial group. Startup may clear connection
tracking. Reloads require a separate management connection and recovery plan.
The group uses the built-in drop rule. Category matching is untested.

The [local trial](../targets/gl-mt3000/board_local.rs) owns one temporary
dnsmasq fragment. Each transition verifies prior ownership, the exact content
and the supervised instance. It checks syntax before requesting that procd
replace that instance. The browser waits for a new running process. DNS may
pause for several seconds. Verify resolution separately over SSH. Keep the
test host until testing ends. The previous DHCP records remain in place.
The exact retained host can seed a new sequence. Only a marker from this
run permits moving and removing the synthetic reservation. The second
sequence uses the factory Existing fixture ending in 22. The live LAN
getter combines the base snapshot with the supervised fragment. It does
not change the protected persistent DHCP configuration.
By default the VPN server preferences only switch masquerading off with
local access denied. The operator may select one inactive service in the
manifest for a held board trial. The guard and privileged mediator must
agree on the selected profile. Only fixed settings are accepted, with
tunnel interfaces absent, no VPN server keys or peer sections, and the
selected service inactive before and after the change. The settings
persist and can change access on later activation. No tunnel is started. Inactive service reads use the operations mediator with a fresh
administrator check because the broker cannot see the factory bus.

The trial allows fixed preferences for inactive Tor, AdGuard Home and
Tailscale. The separate Tailscale selection saves LAN and WAN preferences with the daemon off. Only the two
repeater reconnect flags can change, followed by the repeater ubus reload.
Saving the disabled time and activating the daily 03:15 reboot are separate
operations. Activation checks the current generated jobs against the ROM
and fixed schedules, rejects unexpected files and verifies the running
scheduler and combined crontab after restarting the factory timer service. The screen timer uses the factory scheduler
and verifies both generated jobs. This proves scheduling only on a device
without a screen service. Trial getters expose only bounded preferences.

The interactive profile also accepts dismissals of the two repeater tips.
The operations mediator checks the administrator session and exclusively
creates empty markers at the two factory paths in the sticky temporary
directory. It rejects links, nonempty files and unsafe ownership or modes.
This does not change wireless settings or invoke the repeater shell code.

The interactive profile routes four other fixed actions through the privileged
operations mediator, which independently checks the factory session again.
The actions disable the LED, select USB 2.0 on an empty port, set the fan threshold
to 70 or 71 °C with a fixed 76 °C warning and a running service check, or select the
daily 07:00 to 22:15 or 22:16 LED schedule. The factory 70 °C request
may include its unused 80 °C warning field. Only the start threshold reaches
the mediator. Only fixed service scripts from
the read-only firmware image run. The board worker cannot supply commands,
paths, UCI assignments or arbitrary schedule strings. Successful changes
remain in the factory configuration after the trial.

Before sign-in the board profile serves the public UI translations from
42 fixed components under the factory image's read-only i18n directory.
Only the seven installed locale identifiers are valid. The hardware trial
compares each language's component collection to the factory response.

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
