# NemeSIIS
AI Generated PowerShell script to check for signs of NemeSIIS infection

This ReadMe file was also almost entirely AI generated.

# Hunting NemesIIS on IIS: what a triage script can actually tell you

NemesIIS (CVE-2026-142748) is a pre-authentication remote code execution flaw in classic ASP.NET on .NET Framework under IIS. It was reported by Searchlight Cyber and OpenAI on 2 December 2026, patched on 8 December, and added to the CISA KEV catalogue a day later ([Blackpoint Cyber](https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/), [Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet)). The companion HTTP.sys information leak, iis2bleed (CVE-2026-145705), exposes ASP.NET machine keys from the same servers.

This article walks through `NemesIIS-Hunt.ps1`, a read-only PowerShell script that answers two questions about a Windows host: is there evidence this server was compromised through this flaw, and is it actually patched. It is meant to be readable by the people who have to run it at 2am, so it explains the reasoning behind each check rather than just listing them.

## Why request logs are not evidence of compromise

The injected code runs inside the ASP.NET type initializer, before the framework raises its error. That means the HTTP response tells you nothing: a 500, a 404 and a 200 are all compatible with successful exploitation ([Huntress](https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet), [Elastic Security Labs](https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection)). Public tooling and proof-of-concept requests circulate widely, so any internet-facing IIS server will collect exploit-shaped junk in its logs within days.

The script therefore splits evidence into two classes and scores them separately:

- **Attempt evidence** comes from IIS W3C and HTTP.sys HTTPERR logs. It drives the preliminary verdict and the yes/no question "was this host targeted", but it cannot make the final verdict say the host is infected.
- **Host evidence** comes from processes, files, compiler output, Security and Sysmon event records, and network connections. Only host evidence contributes to the infection score.

That distinction is the single most important design decision in the script, and it is the one most likely to be argued about by whoever reads the report.

## How it runs

The script runs two passes on purpose. A fast pass covers everything that only needs file reads and cheap queries, then prints a preliminary verdict of `SYSTEM IS INFECTED` or `NO INITIAL STRONG SIGNS OF INFECTION` with elapsed time. The in-depth pass follows for the checks that need event logs, hashing or recursive directory walks. No check runs twice, and `-SkipDeep` stops after the first pass, which is useful when sweeping a large server estate.

Before any of that, it discovers targets instead of assuming defaults. It parses `applicationHost.config` for every `virtualDirectory` physical path, including per-site overrides, and for every `<logFile directory>` value so log directories on other drives are picked up. Roots that do not resolve produce a warning rather than a silent fallback, because a scan of an empty directory listing looks exactly like a clean server.

Files and log lines are then bounded by date. IIS writes one log file per day with the date in the filename, so log files are selected by name rather than by `LastWriteTime`, which is unreliable after a copy or a restore. Any file created or modified on or after 1 November 2026 is inspected; anything older is never opened, hashed or reported.

## Fast pass

| Check | What it looks for |
| --- | --- |
| P1 IIS W3C logs | Ten request shapes: the leading curly-quote `,1)` break-out, `Shared Sub New` plus `HttpContext.Current.Response`, the `Sub R(__ctrl)` wrapper tail, three-or-more dot segments into `WinSxS\...aspnet_webadmin...\default.aspx`, the `X-Marker` header, `WScript.Shell`, the `NEMESIIS` marker family, and `o_xxxxxx.txt` read-backs. Each line is URI-decoded up to three times before matching, because the payload is double-encoded. |
| P2 HTTPERR | The same shapes where HTTP.sys rejected the request before IIS logged it: URL length, bad request, and the `...` segment patterns. |
| P3 Temp artifacts | `o_<6>.txt` (command output redirect), `KB<digits>.tmp` (`whoami` output), and a short list of named payloads: `svchost.exe`, `gp.exe`, `nm-helper.exe`, `install.ps1`. |
| P4 Processes | Children of `w3wp.exe` (Exchange cmdlet runners scored low), known payload process names, `nw.exe` running from a staging directory, and command lines matching post-exploitation patterns such as `findstr machineKey`, `reg query` against ASP.NET keys, or the `169.254.169.254` metadata endpoint. |
| P5 Network | Established connections to the published infrastructure addresses and DNS cache entries for the associated domains. |

Two behaviours worth calling out. A single PowerShell process being present is not suspicious, because the script itself is one. The script counts its own process ID and asks the analyst to close other PowerShell windows, then flags only a genuine second instance at low weight. And an `o_xxxxxx.txt` read-back in the logs is scored as host evidence at 25, because fetching that file only makes sense if a command ran and wrote it.

## In-depth pass

| Check | What it looks for |
| --- | --- |
| D1 Payload-named files | Parses the exploit requests for file paths and URLs, then resolves each candidate against temp directories, `inetsrv`, `System32` and every discovered web root. Matches against the TDGate SHA-256 are decisive; a file newer than the request that named it scores 35. |
| D2 Security 4663 | The highest-fidelity host signal available: `w3wp.exe` reading the WinSxS `aspnet_webadmin` carrier file. The script also reports when file system success auditing is off, since absence of 4663 events then proves nothing. |
| D3 Compiler artifacts | Generated `.vb`/`.cs` source and `App_Web_*` assemblies under `Temporary ASP.NET Files`, matched against payload strings including the unicode breakout sequence. |
| D4 Time correlation | Files created or modified within a configurable window (default 120 seconds) of an exploit request, excluding known noise extensions. |
| D5 TDGate implant | A recursive walk for `nw.exe` and `.dsync_rs.cache`, with hashing and string matching for `td-enc-v1`, `td-gate.local`, `td-tun.local`, `888317.xyz` and `Dadian1000`. |
| D6 Process telemetry | Security 4688 and Sysmon events 1, 11 and 23 for `w3wp.exe` children, plus the `vbc.exe` pattern: ASP.NET compiles occur in pairs, once at the attacker's request and once for the legitimate site. |
| D7 Persistence | Web shells (recent files in a web root containing two or more execution primitives, three in vendor directories), local accounts with a password set inside the window, scheduled tasks registered inside the window, and IIS global modules whose image sits outside `System32\inetsrv`. |
| D8 Machine key exposure | Access to ASP.NET config files, the presence of `AutoGenKeys`, and a reminder that patching does not invalidate keys an attacker already copied. |

## Patch verification

This part always runs, and it checks both CVEs.

For the .NET flaw it reads the `System.Web.dll` file version in both the 64-bit and 32-bit framework directories and compares it to the fixed build for the installed branch: 4.7.4152.0 for 4.6.2 through 4.7.2, 4.8.4813.0 for 4.8, 4.8.9366.0 for 4.8.1. The 3.5 branch is checked against 2.0.50727.8990/9077/9192 and reported as `VERIFY` when the build sits between the variants, because the fixed revision depends on the Windows version. `Get-HotFix` is used only as corroboration: superseded updates roll the KB out of that list, so the file build is authoritative.

The script also checks for a pending reboot, and it inspects the `System.Web.dll` version actually loaded into each running `w3wp.exe`. A worker process that loaded the vulnerable build before the patch keeps serving it until it recycles, so a patched-on-disk server can still be exploitable in memory.

For iis2bleed it compares the OS build and UBR against the published fixed-build table. Windows Server 2016 (build 14393) is not in that table, so the script reports it as unpatched and appends a note that no Server 2016 fix exists yet, rather than implying the host is simply out of date.

## Server roles

The same script runs on plain web servers, RD Gateway hosts and Exchange servers, and those roles look different on the wire. It detects the role from the Exchange setup registry key, `RpcProxy.dll`, and the web roots it discovered, printing the result in the banner; `-Role Exchange`, `-Role RDGateway` or `-Role IIS` overrides detection when a host is unusual.

Exchange matters most. Control Panel and OWA execute Exchange cmdlets by starting `powershell.exe` from `w3wp.exe`, which is indistinguishable at the process level from the pattern this flaw produces. On an Exchange host, a PowerShell child scores 3 instead of 35 when its command line references Exchange, and stays at full weight otherwise: `Get-ExchangeServer | fl` is expected, `whoami` or a download cradle is not. `cmd.exe` from a worker is never treated as expected.

RD Gateway hosts write RAS session files such as `OProcSessId.dat` into `C:\Windows\Temp` whenever sessions start, so those are excluded from time correlation. Vendor page directories, meaning Exchange `ClientAccess` and `FrontEnd`, `C:\Windows\Web` for RDWeb and `RpcProxy` for the gateway, are patched in place and therefore need three execution primitives rather than two before a web shell finding is raised, and never produce age-only findings.

## Scoring

Only host-category findings are scored. Each finding carries a weight: a TDGate hash match or a generated-source payload match is 45, a 4663 carrier read 40, a web shell 40, a connection to published infrastructure 35, a name-only `nw.exe` in temp 10. Findings are grouped by check name, the highest weight in each group counts, and the groups are summed to a maximum of 100. Because the maximum per group is used, a host with four hundred correlated files does not outrank a host with one confirmed carrier read.

The thresholds are 25 or more for `PROBABLE COMPROMISE` and 10 or more for `SUSPICIOUS`. Both numbers are visible in the output next to the contributing checks, so a reader can see exactly which two findings produced the score.

## Five false-positive traps

Building this surfaced three problems that are worth knowing about before writing your own version.

**Name-only matching is nearly worthless.** `nw.exe` is also the NW.js runtime filename, and a `.dsync_rs.cache` can be left over from unrelated software. Both are reported at medium weight and only escalate when the hash matches or the embedded strings are present.

**Old timestamps are not evasion.** No vendor reporting on this campaign describes timestomping; the only timestomp reference in the surrounding research belongs to an unrelated campaign. A 2016 file in `C:\Windows\Temp` with the right name is a pre-existing file, and treating it as an artifact buries the real findings. Files outside the inspection window are not read at all now.

**Generic .NET type names are not payload markers.** A compiled page assembly contains `HttpResponse` by definition, and `MachineName` appears wherever machine keys are handled. Requiring two of those produced a 45-point finding against a perfectly ordinary RDWeb page assembly that had just been recompiled by a .NET update. Only payload-specific strings raise a finding now.

**Time correlation collapses under sustained attack.** With 516 requests spread across six hours, "a file appeared within 120 seconds of a request" describes the whole afternoon, not a specific event. Files that sit inside a burst of more than six requests are skipped, and each finding records how many requests shared its window so a reader can judge the specificity.

**`-Include` behaves differently on PowerShell 5.1.** Combined with `-LiteralPath`, it can return every file in the tree instead of the matching ones, which caused unrelated system shortcuts to be labelled as implant artifacts. Both recursive scans now filter by name and extension with explicit `Where-Object` comparisons that behave identically on 5.1 and 7.x.

## Running it

```
powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1
powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -SkipDeep
powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -DaysBack 30 -LogSince 2026-11-01 -FileSince 2026-11-01 -OutputDir D:\IR
powershell.exe -ExecutionPolicy Bypass -File .\NemesIIS-Hunt.ps1 -Role Exchange -SkipDeep
```

It writes three files to `-OutputDir` and nothing else: a findings CSV, an evidence CSV holding every matched request line, and a text summary. Local administrator rights are needed for the Security log, Sysmon and process module inspection; without them those sections report that telemetry was unavailable instead of reporting nothing found.

## What it cannot tell you

Absence of findings is not proof of cleanliness. 4663 auditing is off by default, Sysmon may not be installed, IIS logs may have rolled, and an attacker who cleaned up leaves only gaps. A negative result means the checks that could run found nothing.

Patching is also not remediation. If exploitation succeeded, the machine keys were the objective, and stolen keys stay valid after the update. A confirmed compromise means rotating pool identities, machine keys and any credential reachable from the worker process, then deciding between rebuild and clean based on how long the attacker had ([Recon InfoSec](https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/), [Palo Alto Unit 42](https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/)).

## References

- Blackpoint Cyber, NemesIIS exploitation attempts and ASP.NET machine key targeting: https://blackpointcyber.com/blog/nemesiis-exploitation-attempts-and-asp-net-machine-key-target/
- Huntress, NemesIIS exploitation of IIS and ASP.NET: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Recon InfoSec, NemesIIS exploited in the wild: https://www.reconinfosec.com/articles/nemesiis-cve-2026-142748-exploited-in-the-wild/
- Palo Alto Unit 42, NemesIIS analysis: https://unit42.paloaltonetworks.com/nemesiis-cve-2026-142748/
- Cisco Talos, UAT-11473 KeyDrift: https://blog.talosintelligence.com/uat-11473-keydrift/
- Microsoft, code injection using publicly disclosed ASP.NET machine keys: https://www.microsoft.com/en-us/security/blog/2025/02/06/code-injection-attacks-using-publicly-disclosed-asp-net-machine-keys/
- Rapid7, emergent threat response: https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/
- SentinelOne, detection coverage: https://www.sentinelone.com/blog/detecting-nemesiis-flaw-how-sentinelone-protects-against-unauthenticated-requests-running-code-on-iis-servers/
- Elastic Security Labs, NemesIIS and iis2bleed detection: https://www.elastic.co/security-labs/threat-command/nemesiis-iis2bleed-detection
- Phoenix Security, detection and patch matrix: https://phoenix.security/nemesiis-cve-2026-142748-iis-exploit-detection-patch-matrix/
- ThreatDefence, patching and hunting notes: https://threatdefence.com/article/nemesiis-cve-2026-142748-iis-aspnet-rce-patching-hunting
- offseq, nemesiis-check: https://github.com/offseq/nemesiis-check
- zeroed.tech, ViewState and the unpatchable IIS forever day: https://zeroed.tech/blog/viewstate-the-unpatchable-iis-forever-day-being-actively-exploited/
