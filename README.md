# SOC Detection & Incident Response Lab

**Status: In progress — Days 1 and 2 completed, Day 3 not started**  
**Focus:** Windows Event Logs · Sysmon · PowerShell · KQL · Microsoft Sentinel (planned)  
**Scope:** Independent cybersecurity portfolio project, separate from university team work.

## Objective
Build a reproducible beginner SOC investigation workflow: configure Windows endpoint logging, generate harmless test activity, examine genuine events, document the evidence, practise KQL and, if suitable access and billing safeguards permit, test a detection in Microsoft Sentinel.

This is a six-lesson, UK SOC employability-focused project. Wazuh was considered but **is not part of the current implementation**: it would add server setup time, while current learning priorities are Windows endpoint telemetry, KQL and Microsoft security workflows.

## Architecture and boundary

```text
Windows 11 host (Lenovo laptop)
    └── VMware Workstation
          └── SOC-WIN11 (dedicated Windows 11 guest)
                ├── Windows Security Event Log
                ├── Microsoft Sysmon / Operational log
                ├── PowerShell / Event Viewer
                └── Isolated during safe test scenarios

Later, separate learning environments:
  ├── Microsoft KQL sample datasets (not the local VM telemetry)
  └── Microsoft Sentinel (conditional on trial/licence and budget limits)
```

**Safety:** The student reported VM guest isolation and network disconnection; a clean baseline snapshot was created before Windows auditing changes. No live malware, phishing or unauthorised activity is planned. Virtualisation is not a guarantee of containment. Do not put a VM's entire disk, credentials, private logs or tokens in this repository.

## Progress

| Day | Work | Status |
|---|---|---|
| 1 | SOC fundamentals and bounded review of 5 existing Windows *host* System events | **Completed 14 Oct 2026** |
| 2 | VMware guest, Windows audit policy, built-in Sysmon and real benign process event | **Completed 22 Oct 2026** |
| 3 | Generate and investigate harmless authentication/process events | Not started |
| 4 | KQL against clearly labelled Microsoft sample data | Not started |
| 5 | Hands-on Sentinel analytics *if* access and billing controls permit | Not started |
| 6 | Final incident report and portfolio review | Not started |

## Verified work

### Day 1 — Windows event triage
- A read-only PowerShell query retrieved five actual events from the **host System log**.
- The records included three `nhi` power-management informational entries and two `hcmon` USB-monitoring warnings.
- Examining messages found **no evidence sufficient to establish a security incident in these five records**. This does not prove the wider host was free of threats.
- **No attack was simulated and no SIEM alert occurred.** See [Day 1 case note](investigations/D1-001-windows-system-events.md).

### Day 2 — Windows telemetry verification
- In the dedicated `SOC-WIN11` VM, Logon auditing was verified as `Success and Failure` (already enabled at first check).
- Process Creation auditing changed from `No Auditing` to `Success`.
- Built-in Sysmon was enabled and started; its Windows service was verified `Running`.
- Launching Notepad from PowerShell produced a **real Sysmon Event ID 1** with `powershell.exe` as the parent. This proves an event was collected, **not** a threat was detected.
- The initial event was captured **before** the VM clock was corrected. Its absolute timestamp is not reliable for cross-system correlation.
- See [Day 2 telemetry case note](investigations/D2-001-sysmon-notepad.md).

## Documentation

- [Cumulative master notebook (Days 1–2)](notes/SOC_Master_Notebook.md) — detailed lessons, commands and explanations, evidence register, answer keys and progress.
- [Evidence index](evidence/README.md) — selected, privacy-reviewed screenshots mapped to the exact claims they support.
- [Day 1 case](investigations/D1-001-windows-system-events.md)
- [Day 2 case](investigations/D2-001-sysmon-notepad.md)
- [Roadmap](docs/roadmap.md)

## Integrity and limitations
The screenshots are from genuine learner-supplied tests. They do not demonstrate a working Wazuh/Sentinel deployment, malicious activity, brute-force detection, an incident or production-grade isolation. Some screenshots are intentionally withheld from the public repository; one published Sysmon screenshot has local machine/account identifiers obscured. The original unmodified files remain in a separate private evidence archive.

**Next step:** Day 3 — generate fresh, correctly timed benign events and investigate Windows Security/Sysmon records.
