# What I tested

On the GL.iNet Beryl AX (GL-MT3000), the confined web panel could display the system
log while Linux blocked the web worker from launching programs. The hardware tests
used GL.iNet 4.9.0-op24, OpenWrt r28959-29397011cc and Linux 6.6.110 on ARM64.

[Run the router demo](../README.md#quickstart) · [See coverage by impact](impact-coverage.md) · [How the controls work](architecture.md#worker-permissions)

## Web panel

| Test | Result on the router |
| --- | --- |
| Read the log through the normal admin panel | An authenticated request for ten lines returned 1,286 bytes. The panel rejected a request for 100 lines. |
| Launch a program directly from the worker | Linux denied the launch before and after a service restart. The marker file never appeared. |
| Change protected settings or regain root | The worker ran as UID 60001 with no effective capabilities. Attempts to write protected configuration and startup files or change UID failed. |
| Open a new network connection | The worker could reply on inherited sockets. Direct IPv4 and IPv6 socket creation failed. |
| Restore the factory panel | The watchdog restored factory HTTP and HTTPS. File hashes matched, DNS worked and the default route remained in place. |

The log test used the normal management ports during a temporary switch. The
[quickstart](../README.md#quickstart) uses a separate panel and checks a dynamic DNS
read against the factory response. Both exercise the worker’s ability to launch a
program using a harmless marker file.

## Isolation

| Test | Result on the router |
| --- | --- |
| [Counter service](../targets/gl-mt3000/sandbox.rs) | All 12 filtered requests returned the right count. Symbolic links, hard links and connections to a private Unix socket failed in all three trials. The same operations worked before and after filtering. |
| [Network controls](../targets/gl-mt3000/panel_network.rs) | All 12 IPv4 and IPv6 checks worked before attachment and after removal. With each rule attached, Linux denied the operation or dropped the packet. |

## Process observation

The [process monitor](../targets/gl-mt3000/TRACE.md) attributed all 324 expected
transitions from SSH descendants and 108 from a temporary service to the right
group during normal runs. Independent workload counts let the scorer detect
missing records.

## Panel compatibility

The [firmware comparison](../tests/firmware/README.md#interpreting-the-320-rows)
checked 320 panel methods in isolated ARM64 guests. Of 145 functional checks,
72 reads matched and four writes changed the expected settings. The other 69
returned errors or left settings unchanged. The remaining 175 checks covered
routing to the handler only.

On the [physical router](../tests/firmware/physical.md), 48 of those 72 reads
matched. Twenty returned different data, two returned RPC errors and two returned
HTTP 500.
