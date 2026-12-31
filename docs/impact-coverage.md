# CVEs by impact

The same restriction can block an action shared by several vulnerabilities.
The [interactive catalog](https://cannot-lah.github.io/attack-path.html#cves) covers 64 CVEs. Search by ID, vendor or
component. Each entry opens in the attack diagram and the router cutaway.
Select the CVE number under the heading to read the public record.

The GL.iNet inventory groups 46 reports into 13 types of impact.
The [cross-vendor examples](#cross-vendor-examples) cover 18 more reports.

## Router results

On the GL-MT3000 running `4.9.0-op24`, CannotLah blocked four kinds of actions
linked to eight CVEs. [See the tests](testing.md#web-panel).

| Action | Result | Related CVEs |
| --- | --- | --- |
| Run commands through LuCI | The isolated LuCI service blocked commands and writes to protected files. Disabling uHTTPd at boot closed the LAN entry point. | [CVE-2026-11449](https://nvd.nist.gov/vuln/detail/CVE-2026-11449) |
| Run commands while reading logs | The log reader returned ten lines while blocking attempts to run commands. | [CVE-2023-29778](https://nvd.nist.gov/vuln/detail/CVE-2023-29778), [CVE-2023-50445](https://nvd.nist.gov/vuln/detail/CVE-2023-50445), [CVE-2026-18598](https://nvd.nist.gov/vuln/detail/CVE-2026-18598), [CVE-2026-18599](https://nvd.nist.gov/vuln/detail/CVE-2026-18599) |
| Run an uploaded file | The web worker accepted an authorized upload and blocked attempts to run programs. | [CVE-2024-45263](https://nvd.nist.gov/vuln/detail/CVE-2024-45263) |
| Download private files | The download handler served the approved file and rejected forged sessions and requests for protected files. | [CVE-2025-25684](https://nvd.nist.gov/vuln/detail/CVE-2025-25684), [CVE-2025-2850](https://nvd.nist.gov/vuln/detail/CVE-2025-2850) |

## Other reports by impact

| Action | Related CVEs |
| --- | --- |
| Run commands through OpenVPN or WireGuard | [CVE-2024-39228](https://nvd.nist.gov/vuln/detail/CVE-2024-39228), [CVE-2026-11406](https://nvd.nist.gov/vuln/detail/CVE-2026-11406), [CVE-2026-18601](https://nvd.nist.gov/vuln/detail/CVE-2026-18601), [CVE-2026-18602](https://nvd.nist.gov/vuln/detail/CVE-2026-18602), [CVE-2026-18615](https://nvd.nist.gov/vuln/detail/CVE-2026-18615), [CVE-2026-18616](https://nvd.nist.gov/vuln/detail/CVE-2026-18616) |
| Run commands through network or Wi-Fi settings | [CVE-2024-39226](https://nvd.nist.gov/vuln/detail/CVE-2024-39226), [CVE-2026-11447](https://nvd.nist.gov/vuln/detail/CVE-2026-11447), [CVE-2026-12186](https://nvd.nist.gov/vuln/detail/CVE-2026-12186), [CVE-2026-156901](https://nvd.nist.gov/vuln/detail/CVE-2026-156901), [CVE-2026-18600](https://nvd.nist.gov/vuln/detail/CVE-2026-18600), [CVE-2026-18614](https://nvd.nist.gov/vuln/detail/CVE-2026-18614), [CVE-2026-19981](https://nvd.nist.gov/vuln/detail/CVE-2026-19981) |
| Run commands through file or media services | [CVE-2026-11448](https://nvd.nist.gov/vuln/detail/CVE-2026-11448), [CVE-2026-11451](https://nvd.nist.gov/vuln/detail/CVE-2026-11451), [CVE-2026-18686](https://nvd.nist.gov/vuln/detail/CVE-2026-18686), [CVE-2026-19983](https://nvd.nist.gov/vuln/detail/CVE-2026-19983) |
| Inject commands or settings through upgrades, plugins or modems | [CVE-2026-12187](https://nvd.nist.gov/vuln/detail/CVE-2026-12187), [CVE-2026-18612](https://nvd.nist.gov/vuln/detail/CVE-2026-18612), [CVE-2026-18613](https://nvd.nist.gov/vuln/detail/CVE-2026-18613), [CVE-2026-18684](https://nvd.nist.gov/vuln/detail/CVE-2026-18684), [CVE-2026-18685](https://nvd.nist.gov/vuln/detail/CVE-2026-18685) |
| Run code through scripts, libraries or scheduled tasks | [CVE-2023-50922](https://nvd.nist.gov/vuln/detail/CVE-2023-50922), [CVE-2024-45262](https://nvd.nist.gov/vuln/detail/CVE-2024-45262), [CVE-2026-11450](https://nvd.nist.gov/vuln/detail/CVE-2026-11450), [CVE-2026-19980](https://nvd.nist.gov/vuln/detail/CVE-2026-19980) |
| Run code through the password handler, `glc` or an unspecified service | [CVE-2026-11452](https://nvd.nist.gov/vuln/detail/CVE-2026-11452), [CVE-2024-39227](https://nvd.nist.gov/vuln/detail/CVE-2024-39227), [CVE-2024-39225](https://nvd.nist.gov/vuln/detail/CVE-2024-39225) |
| Gain privileges or access restricted services | [CVE-2023-50921](https://nvd.nist.gov/vuln/detail/CVE-2023-50921), [CVE-2024-45260](https://nvd.nist.gov/vuln/detail/CVE-2024-45260), [CVE-2026-11505](https://nvd.nist.gov/vuln/detail/CVE-2026-11505), [CVE-2026-156898](https://nvd.nist.gov/vuln/detail/CVE-2026-156898) |
| Read, change or delete files without permission | [CVE-2024-27356](https://nvd.nist.gov/vuln/detail/CVE-2024-27356), [CVE-2024-45259](https://nvd.nist.gov/vuln/detail/CVE-2024-45259), [CVE-2025-25685](https://nvd.nist.gov/vuln/detail/CVE-2025-25685), [CVE-2026-19979](https://nvd.nist.gov/vuln/detail/CVE-2026-19979) |
| Corrupt plugin service memory | [CVE-2025-2851](https://nvd.nist.gov/vuln/detail/CVE-2025-2851) |


## Cross-vendor examples

Select a component to open its diagram. The control column names the
defense illustrated in the comparison.

| Vendor | Component | Public record | Control |
| --- | --- | --- | --- |
| Cisco | [IOS XE accounts](https://cannot-lah.github.io/attack-path.html#cves/CVE-2023-20198) | [CVE-2023-20198](https://nvd.nist.gov/vuln/detail/CVE-2023-20198) | Admin session |
| Cisco | [IOS XE web commands](https://cannot-lah.github.io/attack-path.html#cves/CVE-2023-20273) | [CVE-2023-20273](https://nvd.nist.gov/vuln/detail/CVE-2023-20273) | Fixed operations |
| Tenda | [N300 admin pages](https://cannot-lah.github.io/attack-path.html#cves/CVE-2023-4498) | [CVE-2023-4498](https://nvd.nist.gov/vuln/detail/CVE-2023-4498) | Page access |
| TOTOLINK | [X5000R Telnet](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-13184) | [CVE-2025-13184](https://nvd.nist.gov/vuln/detail/CVE-2025-13184) | Service policy |
| Cisco | [RV web interface](https://cannot-lah.github.io/attack-path.html#cves/CVE-2022-20842) | [CVE-2022-20842](https://nvd.nist.gov/vuln/detail/CVE-2022-20842) | Request validation |
| Cisco | [RV web filter](https://cannot-lah.github.io/attack-path.html#cves/CVE-2022-20827) | [CVE-2022-20827](https://nvd.nist.gov/vuln/detail/CVE-2022-20827) | Fixed updater |
| Cisco | [RV provisioning](https://cannot-lah.github.io/attack-path.html#cves/CVE-2022-20841) | [CVE-2022-20841](https://nvd.nist.gov/vuln/detail/CVE-2022-20841) | Provisioning schema |
| DrayTek | [Vigor CGI parser](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-10547) | [CVE-2025-10547](https://nvd.nist.gov/vuln/detail/CVE-2025-10547) | Argument checks |
| Zyxel | [EX3510-B0 UPnP](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-13942) | [CVE-2025-13942](https://nvd.nist.gov/vuln/detail/CVE-2025-13942) | UPnP action list |
| TP-Link | [ER605 PPTP login](https://cannot-lah.github.io/attack-path.html#cves/CVE-2024-5227) | [CVE-2024-5227](https://nvd.nist.gov/vuln/detail/CVE-2024-5227) | Username handling |
| TP-Link | [ER605 DHCPv6 client](https://cannot-lah.github.io/attack-path.html#cves/CVE-2024-1179) | [CVE-2024-1179](https://nvd.nist.gov/vuln/detail/CVE-2024-1179) | Option length |
| ASUS | [Firmware upload](https://cannot-lah.github.io/attack-path.html#cves/CVE-2024-3912) | [CVE-2024-3912](https://nvd.nist.gov/vuln/detail/CVE-2024-3912) | Update authority |
| TP-Link | [Archer configuration](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-6982) | [CVE-2025-6982](https://nvd.nist.gov/vuln/detail/CVE-2025-6982) | Device credentials |
| TP-Link | [Aginet web access](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-30237) | [CVE-2025-30237](https://nvd.nist.gov/vuln/detail/CVE-2025-30237) | Session check |
| TP-Link | [Aginet user roles](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-30238) | [CVE-2025-30238](https://nvd.nist.gov/vuln/detail/CVE-2025-30238) | Role check |
| TP-Link | [Aginet key storage](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-30239) | [CVE-2025-30239](https://nvd.nist.gov/vuln/detail/CVE-2025-30239) | Key isolation |
| TP-Link | [Aginet USB sharing](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-30240) | [CVE-2025-30240](https://nvd.nist.gov/vuln/detail/CVE-2025-30240) | Share boundary |
| TP-Link | [Aginet web commands](https://cannot-lah.github.io/attack-path.html#cves/CVE-2025-30241) | [CVE-2025-30241](https://nvd.nist.gov/vuln/detail/CVE-2025-30241) | Typed settings |
