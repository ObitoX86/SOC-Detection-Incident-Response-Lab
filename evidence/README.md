# Evidence register — selected public screenshots

Screenshots originate from actual learner-submitted lab output. They are not simulated, recreated or fabricated.

**Privacy:** The original Day 1–2 evidence ZIP is retained separately; Day 3 raw screenshots are kept outside this public repository. This public-ready subset excludes setup screenshots with unnecessary host details. `D2-10` is redacted over local machine/account strings and is **not byte-identical** to the private original; the underlying process-event fields and timestamps remain as captured. Day 3 selected copies obscure machine names and account SIDs where present, and the Event Viewer filter is cropped. The underlying event values used for analysis remain visible.

| Evidence ID | File | What it supports | Limits |
|---|---|---|---|
| D1-03 | [Day 1 event summary](day-01/D1-03_system_event_summary.png) | Five genuine host System events | Not a security alert or VM evidence |
| D1-04 | [Day 1 messages](day-01/D1-04_system_event_details.png) | Driver messages contextualised | Cannot conclude host-wide security |
| D2-05 | [Logon audit](day-02/D2-05_logon_audit_verified.png) | Logon Success and Failure | Was already enabled before change |
| D2-06 | [Process Creation audit](day-02/D2-06_process_creation_audit.png) | From No Auditing to Success | Does not alone show 4688 records |
| D2-08 | [Sysmon feature](day-02/D2-08_sysmon_feature_enabled.png) | Feature enabled | Not proof telemetry is produced |
| D2-09 | [Sysmon service](day-02/D2-09_sysmon_service_running.png) | Service running | Not proof of analytics/detection |
| D2-10 | [Sysmon Event 1](day-02/D2-10_sysmon_event_1_notepad_redacted.png) | Genuine benign Notepad process event with PowerShell parent | Captured before clock correction; local identity redacted |
| D2-13 | [Time correction](day-02/D2-13_timezone_and_clock_corrected.png) | UK time zone and corrected clock | A separate screenshot, not direct cross-host synchronisation proof |

Evidence IDs D2-01–D2-04, D2-07 and D2-11–D2-12 remain documented in the private original evidence archive but are not included in this public-ready subset.

## Day 1 — Windows System event triage

**D1-03 — Windows System log — five recent events**

![Windows System log — five recent events](day-01/D1-03_system_event_summary.png)

**D1-04 — Windows System log — expanded driver messages**

![Windows System log — expanded driver messages](day-01/D1-04_system_event_details.png)

## Day 2 — Windows auditing and Sysmon

**D2-05 — Logon auditing — Success and Failure verified**

![Logon auditing — Success and Failure verified](day-02/D2-05_logon_audit_verified.png)

**D2-06 — Process Creation auditing — before and after**

![Process Creation auditing — before and after](day-02/D2-06_process_creation_audit.png)

**D2-08 — Built-in Sysmon optional feature — Enabled**

![Built-in Sysmon optional feature — Enabled](day-02/D2-08_sysmon_feature_enabled.png)

**D2-09 — Sysmon installation and Running service**

![Sysmon installation and Running service](day-02/D2-09_sysmon_service_running.png)

**D2-10 — Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)**

![Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)](day-02/D2-10_sysmon_event_1_notepad_redacted.png)

**D2-13 — UK time zone and corrected VM clock display**

![UK time zone and corrected VM clock display](day-02/D2-13_timezone_and_clock_corrected.png)


## Day 3 — Authentication and process correlation

| ID | Evidence | Limitation |
|---|---|---|
| D3-01 | [Baseline date/time, Sysmon Running and audit-policy verification](day-03/D3-01_baseline.png) | Configuration and displayed clock only |
| D3-02 | [SOC-Test account created; membership Users, last logon Never](day-03/D3-02_test_account.png) | No password disclosed |
| D3-03 | [Lockout threshold 10; duration and observation window 10 minutes](day-03/D3-03_lockout_policy.png) | Policy check, not an observed lockout |
| D3-04 | [Recorded start time 12:19:57 GMT](day-03/D3-04_test_start.png) | Guest clock display |
| D3-05 | [Event Viewer filter configuration (cropped)](day-03/D3-05_event_viewer_filter_cropped.png) | Cropped to dialog for privacy; filter is not itself an event |
| D3-06 | [Security log list: three 4625 failures then 4624 success](day-03/D3-06_authentication_summary.png) | Account identity verified by detailed records |
| D3-07 | [Event 4625 — 12:20:21, incorrect password](day-03/D3-07_failed_logon_122021_redacted.png) | Local workstation identifier masked |
| D3-08 | [Event 4625 — 12:20:25, incorrect password](day-03/D3-08_failed_logon_122025_redacted.png) | Local workstation identifier masked |
| D3-09 | [Event 4625 — 12:20:28, incorrect password](day-03/D3-09_failed_logon_122028_redacted.png) | Local workstation identifier masked |
| D3-10 | [PowerShell authentication query and exact time window](day-03/D3-10_security_query.png) | Query only; results in D3-07–09 and D3-11 |
| D3-11 | [Event 4624 — 12:20:34, session 0x5DE10A](day-03/D3-11_successful_logon_122034_redacted.png) | Machine identifier and unique account SID masked |
| D3-12 | [SOC-Test runs whoami and hostname; cmd test entered](day-03/D3-12_process_test_redacted.png) | Machine identifier masked; cmd output not shown |
| D3-13 | [Initial filtered Sysmon query returned no displayed records](day-03/D3-13_initial_query_empty.png) | Does not establish absence of execution |
| D3-14 | [Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](day-03/D3-14_sysmon_process_events_redacted.png) | Machine identifiers masked; cmd.exe not verified |
| D3-15 | [Event 4624 — 14:03:39, session 0x12A9A5](day-03/D3-15_correlated_logon_redacted.png) | Machine identifier and unique account SID masked |

**D3-01 — Baseline date/time, Sysmon Running and audit-policy verification**

![Baseline date/time, Sysmon Running and audit-policy verification](day-03/D3-01_baseline.png)

**D3-02 — SOC-Test account created; membership Users, last logon Never**

![SOC-Test account created; membership Users, last logon Never](day-03/D3-02_test_account.png)

**D3-03 — Lockout threshold 10; duration and observation window 10 minutes**

![Lockout threshold 10; duration and observation window 10 minutes](day-03/D3-03_lockout_policy.png)

**D3-04 — Recorded start time 12:19:57 GMT**

![Recorded start time 12:19:57 GMT](day-03/D3-04_test_start.png)

**D3-05 — Event Viewer filter configuration (cropped)**

![Event Viewer filter configuration (cropped)](day-03/D3-05_event_viewer_filter_cropped.png)

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](day-03/D3-06_authentication_summary.png)

**D3-07 — Event 4625 — 12:20:21, incorrect password**

![Event 4625 — 12:20:21, incorrect password](day-03/D3-07_failed_logon_122021_redacted.png)

**D3-08 — Event 4625 — 12:20:25, incorrect password**

![Event 4625 — 12:20:25, incorrect password](day-03/D3-08_failed_logon_122025_redacted.png)

**D3-09 — Event 4625 — 12:20:28, incorrect password**

![Event 4625 — 12:20:28, incorrect password](day-03/D3-09_failed_logon_122028_redacted.png)

**D3-10 — PowerShell authentication query and exact time window**

![PowerShell authentication query and exact time window](day-03/D3-10_security_query.png)

**D3-11 — Event 4624 — 12:20:34, session 0x5DE10A**

![Event 4624 — 12:20:34, session 0x5DE10A](day-03/D3-11_successful_logon_122034_redacted.png)

**D3-12 — SOC-Test runs whoami and hostname; cmd test entered**

![SOC-Test runs whoami and hostname; cmd test entered](day-03/D3-12_process_test_redacted.png)

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](day-03/D3-13_initial_query_empty.png)

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](day-03/D3-14_sysmon_process_events_redacted.png)

**D3-15 — Event 4624 — 14:03:39, session 0x12A9A5**

![Event 4624 — 14:03:39, session 0x12A9A5](day-03/D3-15_correlated_logon_redacted.png)

