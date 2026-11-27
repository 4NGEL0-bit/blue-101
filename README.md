# DFIR — Atomic Red Team Intrusion (Memory & Disk Forensics)

Forensic reconstruction of a PowerShell-driven Atomic Red Team attack on a Windows 10 host, analysed **host-side, without administrator rights and without booting the evidence**.

- **Memory** — Volatility 3 against a VMware snapshot (`.vmem`)
- **Disk** — NTFS read directly from the 18 GB VMDK in userspace with `dissect` (no mounting, no admin)
- **Correlation** — Sysmon event log carved from disk, merged with memory into one incident timeline

Open **`index.html`** for the full interactive case-file report. `DFIR-Incident-Report-FULL.md` is the plain-text version. Limitations (a corrupt final log chunk; no plaso) are documented rather than omitted.

3rd/4th-year coursework (2024–25), consolidated and published 2026.

— G.M.I
