# DFIR - Full Incident Report (Atomic Red Team scenario)

**Analyst:** G.M.I   **Date:** 2026-11-27
**Lab:** DFIR Sessions 3-5 (Disk Analysis, Memory Analysis, Super Timeline) - Prof. Taha AIT TCHAKOUCHT
**Host:** VICTIM - Windows 10 Enterprise Evaluation (19045.2006), user `test`, IP 192.168.29.131
**Evidence:** VICTIM-FOR snapshot (memory `VICTIM-FOR-Snapshot1.vmem` 4 GB; disk `VICTIM-FOR.vmdk` 18.6 GB)

---

## 1. Executive summary
On 2026-02-24, starting 14:21:33 UTC, the Atomic Red Team adversary-emulation framework was executed on the victim via PowerShell launched from a VMware shared folder (`PWF-main\AtomicRedTeam`). The session compiled C# in-memory (csc.exe), ran discovery commands (hostname, whoami), created a child `powershell -> cmd` chain, and wrote an `AtomicRedTeam` registry key. Activity was captured in both memory and the Sysmon event log, which corroborate each other.

## 2. Methodology & tooling (reproducible, no admin)
This analysis was performed **host-side without administrator rights and without booting the victim** (booting evidence runs the malware and alters timestamps):
- **Memory:** Volatility 3 v2.28.2. The VMware snapshot `.vmsn` metadata was stranded in the `.vmx.lck` folder; it was restored beside the `.vmem` so Volatility could resolve the kernel layer.
- **Disk:** the `dissect` forensic framework read the NTFS filesystem **directly out of the VMDK in userspace** (no mounting, no admin). Sysmon / PowerShell / Security event logs and the user's registry hives were extracted.
- **Event logs:** parsed with `dissect.eventlog` (tolerant of the dirty final chunk, which a strict parser rejected).

## 3. Memory analysis (Session 4)
Volatility `windows.info`, `pstree`, `pslist`, `psscan`, `cmdline`, `registry.*`.

Process chain (active + exited via psscan):
```
explorer.exe (4712)
  |- powershell.exe (8012)   14:21:33   Atomic Red Team (from PWF-main share)
  |    |- powershell.exe (6756)  14:25:34 created+exited
  |         |- cmd.exe (4448)    14:25:34 created+exited
  |- powershell.exe (5560)   Sysmon deployment (C:\sysmon)
```
- PID 8012 cmdline: `powershell.exe -noexit -command Set-Location -literalPath '\\vmware-host\Shared Folders\forensics tools\PWF-main\PWF-main\AtomicRedTeam'`
- PIDs 6756 / 4448 only visible via `psscan` (exited before capture).
- Registry: `UsrClass.dat` (user `test`, offset 0x8d875d48b000) contains the key `HKCU\Software\Classes\AtomicRedTeam` (empty value in this snapshot).

## 4. Disk analysis (Session 3)
Source: Sysmon Operational log carved from `VICTIM-FOR.vmdk` (2,363 events recovered; final chunk was mid-write and unrecoverable). Event-ID profile: 11 FileCreate (1422), 13 RegSetValue (708), 1 ProcessCreate (143), 22 DNS (32), 3 NetConn (24), 8 CreateRemoteThread (9), others.

Attack process creations (noise filtered out):
| Time (UTC) | Process | Parent | Note |
|---|---|---|---|
| 14:21:33 | powershell.exe | explorer.exe | Atomic Red Team session (T1059.001) |
| 14:22:57 | csc.exe | powershell.exe | compile C# from `...\Temp\2bjrwha0\` (payload build) |
| 14:22:58 | cvtres.exe | csc.exe | resource link for that compile |
| 14:25:07 | hostname.exe | powershell.exe | discovery (T1082) |
| 14:25:07 | whoami.exe | powershell.exe | discovery (T1033) |

Honest notes:
- The 9 `CreateRemoteThread` (ID 8) events are `VMwareResolutionSet.exe -> csrss.exe` (benign VMware tooling), **not** the attack injection.
- The populated `ART` registry value and the injection thread occurred ~14:25, inside the **unrecoverable final Sysmon chunk**, so they are not present in the parsed disk evidence; the `AtomicRedTeam` key's existence is confirmed from memory.

## 5. Super timeline (Session 5) - memory + disk merged
| Time (UTC) | Source | Event |
|---|---|---|
| 2026-02-22 14:55 | disk | Host boot |
| 2026-02-22 14:59 | disk/mem | Sysmon deployed (powershell -> C:\sysmon) |
| 2026-02-24 14:21:33 | mem+disk | powershell.exe (8012) <- explorer.exe -> Atomic Red Team |
| 2026-02-24 14:22:57 | disk | csc.exe compiles C# payload from Temp\2bjrwha0 |
| 2026-02-24 14:22:58 | disk | cvtres.exe (resource link) |
| 2026-02-24 14:25:07 | disk | hostname.exe + whoami.exe (discovery) |
| 2026-02-24 14:25:34 | mem | powershell (6756) -> cmd (4448) spawned + exited |
| 2026-02-24 14:25:35 | mem | Memory snapshot captured |

(A full plaso super-timeline was not generated: plaso is not installed and the EZTools build requires .NET 9, which cannot be installed without admin. The timeline above is built directly from the recovered memory and Sysmon artifacts.)

## 6. MITRE ATT&CK
- T1059.001 - PowerShell
- T1027.004 / T1055 - compile-after-delivery / process injection prep (csc.exe in-memory build)
- T1082 - System Information Discovery (hostname)
- T1033 - System Owner/User Discovery (whoami)
- Registry key `HKCU\Software\Classes\AtomicRedTeam` (Atomic Red Team marker)

## 7. Conclusion
The victim executed the Atomic Red Team framework from a mounted VMware share under user `test`, built a payload via in-memory C# compilation, performed host/user discovery, and left an Atomic Red Team registry key. Memory and disk evidence are consistent. Limitations (unrecoverable final log chunk; no plaso/admin) are documented above rather than papered over.

## Appendix - key commands
```
# memory
vol -f VICTIM-FOR-Snapshot1.vmem windows.info | pstree | pslist | psscan | cmdline
vol -f ... windows.registry.hivelist ; ... printkey --offset 0x8d875d48b000 --key AtomicRedTeam
# disk (userspace, no admin)
target-fs VICTIM-FOR.vmdk cp sysvol/Windows/System32/winevt/Logs/Microsoft-Windows-Sysmon%4Operational.evtx -o <out>
# parsed with dissect.eventlog (tolerant of dirty chunk)
```
