# SOC Detection & Incident Response Lab

**Status: In progress — Days 1–3 completed (3/6), Day 4 not started**  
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
| 3 | Generate and investigate harmless authentication/process events; correlate Security and Sysmon by session | **Completed 29 Nov 2026** |
| 4 | KQL against clearly labelled Microsoft sample data | Not started |
| 5 | Hands-on Sentinel analytics *if* access and billing controls permit | Not started |
| 6 | Final incident report and portfolio review | Not started |

## Verified work

### Day 1 — Windows event triage
- A read-only PowerShell query retrieved five actual events from the **host System log**.
- The records included three `nhi` power-management informational entries and two `hcmon` USB-monitoring warnings.
- Examining messages found **no evidence sufficient to establish a security incident in these five records**. This does not prove the wider host was free of threats.
- **No attack was simulated and no SIEM alert occurred.** See [Day 1 case note](investigations/D1-001-windows-system-events.md).

**D1-03 — Windows System log — five recent events**

![Windows System log — five recent events](evidence/day-01/D1-03_system_event_summary.png)

**D1-04 — Windows System log — expanded driver messages**

![Windows System log — expanded driver messages](evidence/day-01/D1-04_system_event_details.png)

### Day 2 — Windows telemetry verification
- In the dedicated `SOC-WIN11` VM, Logon auditing was verified as `Success and Failure` (already enabled at first check).
- Process Creation auditing changed from `No Auditing` to `Success`.
- Built-in Sysmon was enabled and started; its Windows service was verified `Running`.
- Launching Notepad from PowerShell produced a **real Sysmon Event ID 1** with `powershell.exe` as the parent. This proves an event was collected, **not** a threat was detected.
- The initial event was captured **before** the VM clock was corrected. Its absolute timestamp is not reliable for cross-system correlation.
- See [Day 2 telemetry case note](investigations/D2-001-sysmon-notepad.md).

**D2-05 — Logon auditing — Success and Failure verified**

![Logon auditing — Success and Failure verified](evidence/day-02/D2-05_logon_audit_verified.png)

**D2-06 — Process Creation auditing — before and after**

![Process Creation auditing — before and after](evidence/day-02/D2-06_process_creation_audit.png)

**D2-08 — Built-in Sysmon optional feature — Enabled**

![Built-in Sysmon optional feature — Enabled](evidence/day-02/D2-08_sysmon_feature_enabled.png)

**D2-09 — Sysmon installation and Running service**

![Sysmon installation and Running service](evidence/day-02/D2-09_sysmon_service_running.png)

**D2-10 — Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)**

![Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)](evidence/day-02/D2-10_sysmon_event_1_notepad_redacted.png)

**D2-13 — UK time zone and corrected VM clock display**

![UK time zone and corrected VM clock display](evidence/day-02/D2-13_timezone_and_clock_corrected.png)

### Day 3 — Authentication investigation and process correlation

Three genuine local 4625 failures for SOC-Test (wrong password), followed by a 4624 success at 12:20:34. A **separate** successful session at 14:03:39 was correlated to whoami.exe and hostname.exe using Logon ID 0x12A9A5. The first Sysmon query returned no records; a broader query recovered both processes. The intended cmd.exe event remains unverified. This was an authorised simulation, not an attack or SIEM detection.

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](evidence/day-03/D3-06_authentication_summary.png)

**D3-11 — Event 4624 — 12:20:34, session 0x5DE10A**

![Event 4624 — 12:20:34, session 0x5DE10A](evidence/day-03/D3-11_successful_logon_122034_redacted.png)

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](evidence/day-03/D3-13_initial_query_empty.png)

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](evidence/day-03/D3-14_sysmon_process_events_redacted.png)

**D3-15 — Event 4624 — 14:03:39, session 0x12A9A5**

![Event 4624 — 14:03:39, session 0x12A9A5](evidence/day-03/D3-15_correlated_logon_redacted.png)

See the [complete Day 3 investigation with all 15 screenshots](investigations/D3-001-authentication-and-process-correlation.md).

## Documentation

- [Cumulative master notebook (Days 1–3)](notes/SOC_Master_Notebook.md) — detailed lessons, commands and explanations, evidence register, answer keys and progress.
- [Evidence index](evidence/README.md) — selected, privacy-reviewed screenshots mapped to the exact claims they support.
- [Day 1 case](investigations/D1-001-windows-system-events.md)
- [Day 2 case](investigations/D2-001-sysmon-notepad.md)
- [Day 3 case](investigations/D3-001-authentication-and-process-correlation.md)
- [Roadmap](docs/roadmap.md)

## Integrity and limitations
The screenshots are from genuine learner-supplied tests. They do not demonstrate a working Wazuh/Sentinel deployment, malicious activity, brute-force detection, an incident or production-grade isolation. Some screenshots are intentionally withheld from the public repository; selected screenshots have local identifiers obscured; the Day 3 Event Viewer filter screenshot is cropped. The original unmodified files remain in a separate private evidence archive.

**Next step:** Day 4 — KQL fundamentals using clearly labelled practice data.
