# GL-MT3000 router threat model

This model covers CannotLah on the GL.iNet Beryl AX (GL-MT3000) with factory
firmware `4.9.0-op24`, OpenWrt 24.10.4 and Linux 6.6.110 on ARM64. It describes
the deployed admin panel profile, not every service on the router or other
firmware versions. The [architecture](architecture.md#supported-hardware) and
[router results](testing.md#web-panel) give the implementation and measured scope.

## What is at stake

The router forwards traffic between local clients and upstream networks. Its
configuration controls DNS, routing, firewall rules, Wi-Fi, VPNs and the
management plane. Administrator credentials and sessions, service secrets,
private files, firmware and startup configuration must remain protected. A
successful attacker could intercept or redirect traffic, reach local devices,
extract secrets, interrupt service or make a change survive a restart.

The profile's immediate security goal is narrower: a bug in the admin panel's
nginx worker must not turn network input into unrestricted root commands,
protected file access, arbitrary privileged RPC calls or new outbound network
connections. Normal sign-in, approved reads, fixed privileged operations and
browser replies must still work.

## Attacker and entry points

Assume an untrusted client can reach the router's management HTTP or HTTPS
listener, for example from a local wired or wireless network. Exposure from a
WAN or VPN depends on the owner's configuration; this model does not assume
the factory panel is internet reachable. Requests, uploads, download paths and
RPC parameters are attacker-controlled input. The attacker may start without
an account, or may obtain a valid session through theft or a separate flaw.

For the core compromise case, grant the attacker arbitrary code execution in
one nginx worker, including its memory, files visible in its namespace, open
connections and ability to alter replies. The attacker can wait for an
administrator to use the panel. The model does not require a particular CVE or
assume that authentication prevents worker compromise.

The same router also has other possible entry points, depending on enabled
services: SSH, DNS, DHCP, VPN and vendor services. Deployment disables the
separate LuCI listener. The profile confines the admin panel and selected
helpers. It does not establish isolation of those other service processes or
protect against an attacker already holding root.

## Trust boundaries and controls

| Boundary crossed by attacker input | Protection in this profile | Limit |
| --- | --- | --- |
| Browser request to nginx worker | Workers run as UID/GID 60001 without capabilities, in private mount and network namespaces. [Seccomp](../targets/gl-mt3000/worker-filter.rs) denies `execve`, `execveat` and selected namespace and mount calls. | The attacker still controls the response and data the worker can legitimately read. The seccomp list does not deny every syscall. |
| Worker to privileged router functions | The [RPC guard](../targets/gl-mt3000/rpc-guard.lua) restricts object and method pairs. The [broker](../targets/gl-mt3000/ubus-broker.rs) checks the peer, session, operation and exact arguments, then reconstructs requests for separate mediators and fixed helpers. | An allowed operation remains usable with an eligible session. Factory session validation, broker, mediators and privileged helpers are trusted. |
| Worker or helper to network | [Cgroup eBPF rules](architecture.md#network-rules-for-the-web-server) attach before nginx starts. The panel can bind approved listener ports and reply on inherited connections, but cannot start IPv4 or IPv6 outbound connections. Helpers have separate, task-specific rules. | A malicious worker can send data in a response to a connected browser. Shared factory services keep their own network permissions. |
| Worker to files, sockets and factory bus | The worker's private filesystem hides protected paths and runtime sockets. [Mediators](architecture.md#how-the-panel-contacts-other-services) use assigned Unix channels; a failed channel has no direct factory-bus fallback. | A flaw in a trusted process or a kernel escape would cross this boundary. |
| Deployment to router startup | The [deployment controller](architecture.md#startup-and-recovery) checks the target firmware and factory init script, verifies installed files and uses an independent recovery guard for pending deployment. | Rollback preserves availability during a failed installation; it is not a defense after a trusted root component is compromised. |

The Linux kernel, procd supervisor, nginx master, factory session service,
broker and privileged helpers are in the trusted computing base. A compromise
of any of them is outside the worker compromise guarantee. HTTPS protects the
request in transit, but the worker handles its plaintext content.

## Router-wide scenarios beyond the worker boundary

The [NIST consumer router profile](https://doi.org/10.6028/NIST.IR.8425A)
covers configuration authority, data protection, interface access, software
updates and security state. The [OWASP IoT Security Testing Guide](https://owasp.github.io/blog/2024/03/01/iot-security-testing-guide.html)
separates an attacker's network, account and physical access and maps each to
device interfaces. Applied to this router, those categories expose the
following additional paths. They describe risks to assess, not protections
proved by the CannotLah worker tests.

| Scenario | Why it matters here | Current scope and evidence gap |
| --- | --- | --- |
| Management exposed to an untrusted network | A reachable HTTP, HTTPS, SSH or other administration listener gives a remote client an input path. LAN and Wi-Fi clients may also be hostile; WAN or VPN exposure depends on configuration. | The profile confines nginx and disables the separate LuCI listener. It does not set a router-wide rule that all management is LAN-only. Confirm listening interfaces, firewall exposure and enabled services for each deployment. |
| Compromise of another service | DNS, DHCP, VPN, SSH, vendor services or their shared factory components can handle inputs outside nginx and may have authority over routing or secrets. | The panel's worker rules do not transfer to these processes. Inventory their privileges, network access and trust boundaries separately. |
| Unauthorized configuration change | A DNS, DHCP, route, firewall, Wi-Fi or VPN change can redirect client traffic, expose a LAN host or break connectivity. A session check alone is insufficient if a compromised worker can reuse the session. | The installed guard and broker restrict the panel path; live DNS and routing setters are disabled in the boot profile. Other administrative paths and actual traffic effects need separate evaluation. |
| Firmware or startup persistence | An updater, startup script or privileged service can alter what runs after reboot. A signed upload accepted by the panel is not proof of the entire firmware update chain or rollback protection. | [Upload testing](testing.md#web-panel) checked one signed-image flow and blocked parser execution. CannotLah's startup checks protect its own deployment. Factory update verification, rollback resistance and post-update behavior require separate assessment. |
| Secret or session exposure | A worker sees plaintext requests and can return data over the browser connection. Other services may hold Wi-Fi, VPN, DDNS or administration credentials. | Worker file and socket isolation limits direct reads; it cannot prevent a fake page or misuse of a visible session for allowed actions. Map each service's secret storage and read authority before claiming router-wide protection. |
| Service disruption or observation loss | The worker can stop serving a page or produce false replies. Flooding or a failure in shared services can affect routing for all clients. Missing event records can hide an attempted attack. | The deployment guard addresses a pending installation failure. [Offline audit](architecture.md#observation-and-offline-audit) treats gaps as unknown, but does not prevent denial of service or guarantee complete security logging. |
| Local physical access or compromised operator device | Someone with the router in hand, or control of the administrator's browser or SSH client, crosses a different boundary from a network client attacking nginx. | Physical interfaces, boot chain, keys on the operator computer and recovery credentials are outside this profile. Do not infer hardware tamper resistance or secure boot from worker isolation. |

NIST's router profile recommends limiting management interfaces, validating
data exchanged across components, verifying signed updates and maintaining
security state. These are comparison points for future profiles; this document
does not assert that the factory GL-MT3000 meets every recommendation.

## Concrete attack paths

| Attempt after worker compromise | Expected boundary and remaining effect |
| --- | --- |
| Run a shell from a log viewer or upload parser | Worker `execve` and `execveat` fail. The fixed log helper accepts a checked administrator session and ten lines, not a worker-supplied command. [Hardware checks](testing.md#web-panel) exercised both command denial and normal log reading. |
| Read or delete router configuration through a download path | Worker file isolation and the approved download handler block protected files. [Hardware checks](testing.md#web-panel) exercised a permitted test file and denied private configuration. |
| Call an unlisted RPC method or alter privileged arguments | The RPC guard rejects unlisted handlers; the broker validates and reconstructs requests. The boot profile disables live DNS and routing changes, so a stolen administrator session cannot use those setters through this path. [Architecture](architecture.md#worker-permissions) describes the installed restrictions. |
| Connect to an attacker host or a local device | The panel cgroup denies new outbound IPv4 and IPv6 connections. It can still reply on an existing client connection, which may carry information available to the worker. [Network tests](testing.md#isolation) cover the denial. |
| Show a fake login page or reuse a session ID | The worker controls HTML and sees session IDs. It can capture a password entered into a fake page or call *allowed* operations with a copied session. Broker checks bound the operations, but cannot make the displayed page trustworthy. [Logout testing](testing.md#web-panel) showed the tested session lost access to a protected DNS read. |

## Limits and evidence

Router tests establish the specific denials and allowed requests in
[What I tested](testing.md), not universal resistance to every exploit.
The [isolated firmware comparison](testing.md#panel-compatibility) checks
compatibility without live service effects. Process [observation and offline
audit](architecture.md#observation-and-offline-audit) provide evidence about
events; they do not enforce the panel boundaries. Other listeners, the kernel,
the trusted components above, physical access, firmware supply chain and
attacks on an administrator's browser or computer remain outside this
profile's protection. A compromised worker can still deny panel service and
mislead the administrator through its replies.
