# Evidence register — selected public screenshots

Screenshots originate from actual learner-submitted lab output. They are not simulated, recreated or fabricated.

**Privacy:** The original Day 1–2 evidence ZIP is retained separately. This public-ready subset excludes setup screenshots with unnecessary host details. `D2-10` is redacted over local machine/account strings and is **not byte-identical** to the private original; the underlying process-event fields and timestamps remain as captured. Review screenshots again before publishing.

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
