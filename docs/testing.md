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
| LuCI | The isolated service reported its version but blocked program launches and protected writes. With LuCI disabled, ports 8080 and 8443 stayed closed after reboot. |
| Uploads | The panel accepted a signed firmware image and rejected a forged session. Linux denied the staging parser’s attempt to start a program. |
| Downloads | The panel served a 30-byte test file and denied requests for the router’s network configuration or file deletion. |
| End an administrator session | A protected DNS read succeeded after login and session renewal. After logout the same session could no longer read the setting. |
| Restore the factory panel | The watchdog restored factory HTTP and HTTPS. File hashes matched, DNS worked and the default route remained in place. |

The log test used the normal management ports during a temporary switch. The
[nginx worker trial](../README.md#try-the-confined-nginx-worker) uses a separate panel
and compares its dynamic DNS read with the factory response.

## Performance

The [measurement script](../targets/gl-mt3000/web-operational-bench-remote.sh) sent 100
sequential `system.get_timezone_list` requests over HTTP to the router’s normal admin
listener from the router itself. It measured the confined panel first, then repeated
the workload on factory nginx after rollback.

| Measurement | Factory | Confined |
| --- | ---: | ---: |
| Mean time per request reported by curl | 3.929 ms | 3.960 ms |
| Worker CPU ticks over 100 requests | 32 | 33 |
| Combined worker resident memory | 35,676 KiB | 19,344 KiB |

The difference was **+0.031 ms per read (+0.8%)**. This sample covers one read-only
operation. It includes HTTP handling and excludes the network trip from a client.
The two sets of workers had different warm-up histories. Summing their resident memory
counts shared pages more than once and excludes separate helpers, so the lower figure
does not establish a memory saving for the whole system.

## Isolation

The [launch demo](../targets/gl-mt3000/web-impact.rs) ran the same root CGI handler
twice under a temporary loopback web server. Both HTTP requests completed.
Without the filter, BusyBox created a file. With the filter, Linux returned
`EPERM` and the file stayed absent. The handler installed the filter itself.
The nginx trial above checks the real worker with restrictions in place before input.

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
