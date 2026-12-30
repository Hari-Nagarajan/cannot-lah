# Can a log viewer start a shell?

I ran the same command twice on a GL.iNet Beryl AX (GL-MT3000). Both times the
web handler ran as root. **Without the filter, the command created a file. With
the filter, Linux refused to start the program.** Both web requests completed.

I picked this test because of [CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778).
On firmware 4.1.0 Release 2, someone who could reach the log viewer could run a
command without logging in. I wanted to know what would happen if a bug gave
an attacker the same opportunity inside a confined service.

I used **factory firmware 4.9.0-op24** for the trials below. I tested the actions
an attacker would need after exploiting a bug. I didn't replay the original
exploits on older firmware.

## I changed one thing and checked the filesystem

I started a temporary web server that only the router could reach. Its
[test handler](../targets/gl-mt3000/web-impact.rs) had one job, to launch
BusyBox and create an empty file in a private test directory. I checked that
the file existed, removed it, then repeated the request with the seccomp filter
enabled. Seccomp lets Linux reject specific system calls.

```mermaid
flowchart TB
    A["Same web handler, running as root"] --> B["Without the filter"]
    A --> C["With the CannotLah launch filter"]
    B --> D["Linux starts BusyBox"]
    C --> E["Linux denies the launch with EPERM"]
    D --> F["File created"]
    E --> G["File absent"]
    classDef allowed fill:#ffe5d6,stroke:#b74714,color:#702700
    classDef blocked fill:#d5f5ed,stroke:#087b69,color:#064c42
    class D,F allowed
    class E,G blocked
```

| What I checked | Without the filter | With the filter |
| --- | --- | --- |
| Handler identity | `uid=0` | `uid=0` |
| Launch result | `outcome=executed` | `outcome=denied` |
| File on disk | Present | Absent |

The file gave me a second way to check the result. A successful HTTP response
alone would have made both requests look the same. You can [run this comparison
on a Beryl AX](../README.md#quickstart).

## Then I broke Show log

The factory panel started a program called `logread` to fetch the logs. When
I put the real nginx worker under CannotLah, Linux blocked that launch too.
**The factory panel showed records. My first confined panel showed an empty log.**

I kept the launch restriction and gave the worker a way to ask a
[broker](../targets/gl-mt3000/ubus-broker.rs) for ten lines. The broker checks
the administrator’s session and the request. A helper runs a fixed command.
The worker never gets to choose the program or its arguments.

```mermaid
sequenceDiagram
    participant A as Administrator
    participant W as Confined worker
    participant K as Linux
    participant B as Broker
    participant H as Log helper
    W->>K: Try to launch a program directly
    K-->>W: Permission denied
    A->>W: Show log
    W->>B: Request ten lines with session ID
    B->>B: Check session and arguments
    B->>H: Read ten lines
    H-->>B: Log records
    B-->>W: Approved result
    W-->>A: Display the log
```

On the router’s normal admin ports, my authenticated ten-line request returned
**1,286 bytes**. A request for 100 lines was denied. I tried a direct program
launch from the worker before and after restarting nginx. Linux blocked it both
times. At the end of the trial, the watchdog restored the factory panel and I
verified HTTP, HTTPS and the original file hashes.

The same launch restriction matters for other command injection reports, including
[CVE-2023-50445](https://nvd.nist.gov/vuln/detail/CVE-2023-50445). It protects the
worker even when the input that triggered the launch changes.

## Where else could a compromised service cause damage?

I compared the factory interfaces with the confined ones. For file transfers,
I inspected how the factory handlers used request paths and tested the restrictions
on temporary copies of the routes.

| Case | Factory behavior | What I saw with CannotLah |
| --- | --- | --- |
| [LuCI](https://nvd.nist.gov/vuln/detail/CVE-2026-11449) | The second admin panel listened on ports 8080 and 8443. | I disabled LuCI and rebooted. Both ports stayed closed to the LAN. The main panel still served authenticated cable and Wi-Fi settings. |
| [Uploads](https://nvd.nist.gov/vuln/detail/CVE-2024-45263) | The root web worker wrote to the path supplied in the upload. | The panel accepted a signed firmware image. It rejected a forged session and a protected destination. Linux denied a direct program launch from the staging parser. |
| [Downloads](https://nvd.nist.gov/vuln/detail/CVE-2025-25684) | The handler took a file path and an optional delete flag from the request. | I retrieved the approved 30-byte test file twice. Between reads, the handler rejected requests for the network configuration and for deletion. The bytes were unchanged. |

The log viewer taught me the most. I could have made the empty page work again
by letting the worker launch programs. Giving it one specific operation instead
kept **Show log** useful and left the launch restriction in place.

[Measured results](testing.md) · [Attacker model](architecture.md#attacker-model) · [Coverage by impact](impact-coverage.md)
