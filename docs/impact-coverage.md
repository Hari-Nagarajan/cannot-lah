# What I aim to prevent

**Compromising one service shouldn’t give an attacker control of the router.**
A web panel should be able to show logs without giving anyone a shell.

These 46 CVE reports show how attackers could use a compromised service to take control
of the device or reach private data. In [router tests](testing.md#web-panel) on the
GL-MT3000 (`4.9.0-op24`), CannotLah blocked four kinds of actions linked to eight reports.

| Impact I want to prevent | Progress in router tests | Related CVEs |
| --- | --- | --- |
| Run commands through LuCI | **Partial** · The isolated LuCI service blocked commands and writes to protected files. Disabling uHTTPd at boot closed the LAN entry point. | [CVE-2026-11449](https://nvd.nist.gov/vuln/detail/CVE-2026-11449) |
| Run commands while reading logs | **Partial** · The log reader returned ten lines while blocking attempts to run commands. | [CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778), [CVE-2023-50445](https://nvd.nist.gov/vuln/detail/CVE-2023-50445), [CVE-2026-18598](https://nvd.nist.gov/vuln/detail/CVE-2026-18598), [CVE-2026-18599](https://nvd.nist.gov/vuln/detail/CVE-2026-18599) |
| Run an uploaded file | **Partial** · The web worker accepted an authorized upload and blocked attempts to run programs. | [CVE-2024-45263](https://nvd.nist.gov/vuln/detail/CVE-2024-45263) |
| Download private files | **Partial** · The download handler served the approved file and rejected forged sessions and requests for protected files. | [CVE-2025-25684](https://nvd.nist.gov/vuln/detail/CVE-2025-25684), [CVE-2025-2850](https://nvd.nist.gov/vuln/detail/CVE-2025-2850) |
| Run commands through OpenVPN or WireGuard | Future target | [CVE-2024-39228](https://nvd.nist.gov/vuln/detail/CVE-2024-39228), [CVE-2026-11406](https://nvd.nist.gov/vuln/detail/CVE-2026-11406), [CVE-2026-18601](https://nvd.nist.gov/vuln/detail/CVE-2026-18601), [CVE-2026-18602](https://nvd.nist.gov/vuln/detail/CVE-2026-18602), [CVE-2026-18615](https://nvd.nist.gov/vuln/detail/CVE-2026-18615), [CVE-2026-18616](https://nvd.nist.gov/vuln/detail/CVE-2026-18616) |
| Run commands through network or Wi-Fi settings | Future target | [CVE-2024-39226](https://nvd.nist.gov/vuln/detail/CVE-2024-39226), [CVE-2026-11447](https://nvd.nist.gov/vuln/detail/CVE-2026-11447), [CVE-2026-12186](https://nvd.nist.gov/vuln/detail/CVE-2026-12186), [CVE-2026-156901](https://nvd.nist.gov/vuln/detail/CVE-2026-156901), [CVE-2026-18600](https://nvd.nist.gov/vuln/detail/CVE-2026-18600), [CVE-2026-18614](https://nvd.nist.gov/vuln/detail/CVE-2026-18614), [CVE-2026-19981](https://nvd.nist.gov/vuln/detail/CVE-2026-19981) |
| Run commands through file or media services | Future target | [CVE-2026-11448](https://nvd.nist.gov/vuln/detail/CVE-2026-11448), [CVE-2026-11451](https://nvd.nist.gov/vuln/detail/CVE-2026-11451), [CVE-2026-18686](https://nvd.nist.gov/vuln/detail/CVE-2026-18686), [CVE-2026-19983](https://nvd.nist.gov/vuln/detail/CVE-2026-19983) |
| Inject commands or settings through upgrades, plugins or modems | Future target | [CVE-2026-12187](https://nvd.nist.gov/vuln/detail/CVE-2026-12187), [CVE-2026-18612](https://nvd.nist.gov/vuln/detail/CVE-2026-18612), [CVE-2026-18613](https://nvd.nist.gov/vuln/detail/CVE-2026-18613), [CVE-2026-18684](https://nvd.nist.gov/vuln/detail/CVE-2026-18684), [CVE-2026-18685](https://nvd.nist.gov/vuln/detail/CVE-2026-18685) |
| Run code through scripts, libraries or scheduled tasks | Future target | [CVE-2023-50922](https://nvd.nist.gov/vuln/detail/CVE-2023-50922), [CVE-2024-45262](https://nvd.nist.gov/vuln/detail/CVE-2024-45262), [CVE-2026-11450](https://nvd.nist.gov/vuln/detail/CVE-2026-11450), [CVE-2026-19980](https://nvd.nist.gov/vuln/detail/CVE-2026-19980) |
| Run code through the password handler, `glc` or an unspecified service | Future target | [CVE-2026-11452](https://nvd.nist.gov/vuln/detail/CVE-2026-11452), [CVE-2024-39227](https://nvd.nist.gov/vuln/detail/CVE-2024-39227), [CVE-2024-39225](https://nvd.nist.gov/vuln/detail/CVE-2024-39225) |
| Gain privileges or access restricted services | Future target | [CVE-2023-50921](https://nvd.nist.gov/vuln/detail/CVE-2023-50921), [CVE-2024-45260](https://nvd.nist.gov/vuln/detail/CVE-2024-45260), [CVE-2026-11505](https://nvd.nist.gov/vuln/detail/CVE-2026-11505), [CVE-2026-156898](https://nvd.nist.gov/vuln/detail/CVE-2026-156898) |
| Read, change or delete files without permission | Future target | [CVE-2024-27356](https://nvd.nist.gov/vuln/detail/CVE-2024-27356), [CVE-2024-45259](https://nvd.nist.gov/vuln/detail/CVE-2024-45259), [CVE-2025-25685](https://nvd.nist.gov/vuln/detail/CVE-2025-25685), [CVE-2026-19979](https://nvd.nist.gov/vuln/detail/CVE-2026-19979) |
| Corrupt plugin service memory | Future target | [CVE-2025-2851](https://nvd.nist.gov/vuln/detail/CVE-2025-2851) |

[What I tested on the router](testing.md)
