# SOC Detection & Incident Response Lab

**Status: In progress — Days 1–4 completed (4/6), Day 5 not started**  
**Focus:** Windows Event Logs · Sysmon · PowerShell · KQL · Microsoft Sentinel (planned)  
**Scope:** Independent cybersecurity portfolio project, separate from university team work.

## Objective
I'm building a SOC investigation workflow to practise how to configure Windows endpoint logging, generate harmless test activity, examine genuine events, document the evidence, practise KQL and, if suitable access and billing safeguards permit, test a detection in Microsoft Sentinel.

I decided to focus this six-lesson project on Windows endpoint telemetry, KQL and Microsoft security workflows. I considered Wazuh, but it is not part of the current implementation. It remains an option for a separate extension.

## Architecture and boundary

```text
Windows 11 host (Lenovo laptop)
    └── VMware Workstation
          └── SOC-WIN11 (dedicated Windows 11 guest)
                ├── Windows Security Event Log
                ├── Microsoft Sysmon / Operational log
                ├── PowerShell / Event Viewer
                └── Isolated during safe test scenarios

Separate learning environments:
  ├── Microsoft KQL sample datasets — tested (not the local VM telemetry)
  └── Microsoft Sentinel (conditional on trial/licence and budget limits)
```

**Safety:** I disconnected the VM network, configured guest isolation and created a clean baseline snapshot before changing Windows auditing settings. No live malware, phishing or unauthorised activity is planned. Virtualisation is not a guarantee of containment. Do not put a VM's entire disk, credentials, private logs or tokens in this repository.

## Progress

| Day | Work | Status |
|---|---|---|
| 1 | SOC fundamentals and bounded review of 5 existing Windows *host* System events | **Completed** |
| 2 | VMware guest, Windows audit policy, built-in Sysmon and real benign process event | **Completed** |
| 3 | Generate and investigate harmless authentication/process events; correlate Security and Sysmon by session | **Completed** |
| 4 | KQL filtering, aggregation, hunting queries and correlation using Microsoft sample data | **Completed** |
| 5 | Hands-on Sentinel analytics *if* access and billing controls permit | Not started |
| 6 | Final incident report and portfolio review | Not started |

## Verified work

### Day 1 — Windows event triage
- I used a read-only PowerShell query to retrieve five events from the **host System log**.
- The records included three `nhi` power-management informational entries and two `hcmon` USB-monitoring warnings.
- After reading the messages, I found **no evidence sufficient to establish a security incident in these five records**. This does not prove the wider host was free of threats.
- **No attack was simulated and no SIEM alert occurred.** See [Day 1 case note](investigations/D1-001-windows-system-events.md).

**D1-03 — Windows System log — five recent events**

![Windows System log — five recent events](evidence/day-01/D1-03_system_event_summary.png)

**D1-04 — Windows System log — expanded driver messages**

![Windows System log — expanded driver messages](evidence/day-01/D1-04_system_event_details.png)

### Day 2 — Windows telemetry verification
- In my `SOC-WIN11` VM, I verified Logon auditing as `Success and Failure` (already enabled at first check).
- I changed Process Creation auditing from `No Auditing` to `Success`.
- I enabled and started built-in Sysmon and verified that the service was `Running`.
- Launching Notepad from PowerShell produced a **real Sysmon Event ID 1** with `powershell.exe` as the parent. This proves an event was collected, **not** a threat was detected.
- I captured the initial event **before** correcting the VM clock. Its absolute timestamp is not reliable for cross-system correlation.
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

I generated three local failed logons (4625) for `SOC-Test` by entering an incorrect password, then logged in successfully (4624). In a separate session, I correlated `whoami.exe` and `hostname.exe` with the successful logon using Logon ID `0x12A9A5`. My first Sysmon query returned no records, so I broadened the filter and found both process events. I could not verify the `cmd.exe` event. This was a controlled test, not an actual attack or a SIEM detection.

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](evidence/day-03/D3-06_authentication_summary.png)

**D3-11 — Event 4624 — first successful session 0x5DE10A**

![Event 4624 — first successful session 0x5DE10A](evidence/day-03/D3-11_successful_logon_redacted.png)

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](evidence/day-03/D3-13_initial_query_empty.png)

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](evidence/day-03/D3-14_sysmon_process_events_redacted.png)

**D3-15 — Event 4624 — separate successful session 0x12A9A5**

![Event 4624 — separate successful session 0x12A9A5](evidence/day-03/D3-15_correlated_logon_redacted.png)

See the [complete Day 3 investigation with all 15 screenshots](investigations/D3-001-authentication-and-process-correlation.md).

### Day 4 — KQL authentication analysis

I used Azure Data Explorer's public SecurityLogs practice database to inspect, filter, aggregate and correlate authentication records. I counted **2,177 failed rows**, found **seven** groups matching my repeated-failure threshold, **zero** matching my multi-account threshold and **ten** displayed failure-to-success groups. These are practice dataset results, not confirmed attacks or live Sentinel alerts.

**D4-10 — 2,177 failed records**

![2,177 failed records](evidence/day-04/D4-10_total_failures.png)

**D4-13 — Seven repeated-failure groups**

![Seven repeated-failure groups](evidence/day-04/D4-13_password_guessing.png)

**D4-14 — Zero multi-account groups**

![Zero multi-account groups](evidence/day-04/D4-14_password_spraying_empty.png)

**D4-15 — Ten displayed correlation groups**

![Ten displayed correlation groups](evidence/day-04/D4-15_failure_to_success_join.png)

See my [Day 4 investigation](investigations/D4-001-kql-authentication-analysis.md) and [tested KQL query library](queries/README.md).

## Documentation

- [Cumulative master notebook (Days 1–4)](notes/SOC_Master_Notebook.md) — my technical notes, commands, evidence, reference questions and progress.
- [Evidence index](evidence/README.md) — selected, privacy-reviewed screenshots mapped to the exact claims they support.
- [Day 1 case](investigations/D1-001-windows-system-events.md)
- [Day 2 case](investigations/D2-001-sysmon-notepad.md)
- [Day 3 case](investigations/D3-001-authentication-and-process-correlation.md)
- [Day 4 case](investigations/D4-001-kql-authentication-analysis.md)
- [Tested KQL query library](queries/README.md)
- [Roadmap](docs/roadmap.md)

## Integrity and limitations
I captured the screenshots during my lab exercises. They do not demonstrate a working Wazuh/Sentinel deployment, malicious activity, validated production detection, an incident or production-grade isolation. I have kept some screenshots private and obscured local identifiers in selected public copies. I cropped the Day 3 Event Viewer filter screenshot. The unmodified originals are stored separately.

**Next step:** Day 5 — Microsoft Sentinel detection engineering, conditional on access and billing safeguards.
