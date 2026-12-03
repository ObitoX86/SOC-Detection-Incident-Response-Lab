# Evidence register — selected public screenshots

I use this index to keep track of screenshots from my lab and the results each one supports.

**Privacy:** I keep my original screenshots separately and exclude setup images with unnecessary host details from the public repository. `D2-10` is redacted over local machine/account strings and is **not byte-identical** to the private original; the underlying process-event fields and timestamps remain as captured. Day 3 selected copies obscure machine names and account SIDs where present, and the Event Viewer filter is cropped. The underlying event values used for analysis remain visible.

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

I have kept D2-01–D2-04, D2-07 and D2-11–D2-12 in my private evidence archive.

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
| D3-04 | [Test start recorded](day-03/D3-04_test_start.png) | Guest clock display |
| D3-05 | [Event Viewer filter configuration (cropped)](day-03/D3-05_event_viewer_filter_cropped.png) | Cropped to dialog for privacy; filter is not itself an event |
| D3-06 | [Security log list: three 4625 failures then 4624 success](day-03/D3-06_authentication_summary.png) | Account identity verified by detailed records |
| D3-07 | [Event 4625 — first incorrect password](day-03/D3-07_failed_logon_first_redacted.png) | Local workstation identifier masked |
| D3-08 | [Event 4625 — second incorrect password](day-03/D3-08_failed_logon_second_redacted.png) | Local workstation identifier masked |
| D3-09 | [Event 4625 — third incorrect password](day-03/D3-09_failed_logon_third_redacted.png) | Local workstation identifier masked |
| D3-10 | [PowerShell authentication query with a bounded window](day-03/D3-10_security_query.png) | Query only; results in D3-07–09 and D3-11 |
| D3-11 | [Event 4624 — first successful session 0x5DE10A](day-03/D3-11_successful_logon_redacted.png) | Machine identifier and unique account SID masked |
| D3-12 | [SOC-Test runs whoami and hostname; cmd test entered](day-03/D3-12_process_test_redacted.png) | Machine identifier masked; cmd output not shown |
| D3-13 | [Initial filtered Sysmon query returned no displayed records](day-03/D3-13_initial_query_empty.png) | Does not establish absence of execution |
| D3-14 | [Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](day-03/D3-14_sysmon_process_events_redacted.png) | Machine identifiers masked; cmd.exe not verified |
| D3-15 | [Event 4624 — separate successful session 0x12A9A5](day-03/D3-15_correlated_logon_redacted.png) | Machine identifier and unique account SID masked |

**D3-01 — Baseline date/time, Sysmon Running and audit-policy verification**

![Baseline date/time, Sysmon Running and audit-policy verification](day-03/D3-01_baseline.png)

**D3-02 — SOC-Test account created; membership Users, last logon Never**

![SOC-Test account created; membership Users, last logon Never](day-03/D3-02_test_account.png)

**D3-03 — Lockout threshold 10; duration and observation window 10 minutes**

![Lockout threshold 10; duration and observation window 10 minutes](day-03/D3-03_lockout_policy.png)

**D3-04 — Test start recorded**

![Test start recorded](day-03/D3-04_test_start.png)

**D3-05 — Event Viewer filter configuration (cropped)**

![Event Viewer filter configuration (cropped)](day-03/D3-05_event_viewer_filter_cropped.png)

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](day-03/D3-06_authentication_summary.png)

**D3-07 — Event 4625 — first incorrect password**

![Event 4625 — first incorrect password](day-03/D3-07_failed_logon_first_redacted.png)

**D3-08 — Event 4625 — second incorrect password**

![Event 4625 — second incorrect password](day-03/D3-08_failed_logon_second_redacted.png)

**D3-09 — Event 4625 — third incorrect password**

![Event 4625 — third incorrect password](day-03/D3-09_failed_logon_third_redacted.png)

**D3-10 — PowerShell authentication query with a bounded window**

![PowerShell authentication query with a bounded window](day-03/D3-10_security_query.png)

**D3-11 — Event 4624 — first successful session 0x5DE10A**

![Event 4624 — first successful session 0x5DE10A](day-03/D3-11_successful_logon_redacted.png)

**D3-12 — SOC-Test runs whoami and hostname; cmd test entered**

![SOC-Test runs whoami and hostname; cmd test entered](day-03/D3-12_process_test_redacted.png)

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](day-03/D3-13_initial_query_empty.png)

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](day-03/D3-14_sysmon_process_events_redacted.png)

**D3-15 — Event 4624 — separate successful session 0x12A9A5**

![Event 4624 — separate successful session 0x12A9A5](day-03/D3-15_correlated_logon_redacted.png)


## Day 4 — KQL on Microsoft practice data

I executed these queries against the public help cluster. These screenshots are not my VM telemetry. Public copies are resized and colour-quantised; account headers and password-hash values are obscured where applicable.

| ID | Evidence | Limitation |
|---|---|---|
| D4-01 | [Five StormEvents rows](day-04/D4-01_environment.png) | Environment check only; weather sample |
| D4-02 | [Eight SecurityLogs tables](day-04/D4-02_tables.png) | Database inventory only |
| D4-03 | [Five sample authentication records](day-04/D4-03_authentication_sample_redacted.png) | Sample data; password hash values obscured |
| D4-04 | [Seven string columns](day-04/D4-04_schema.png) | Column types, not detections |
| D4-05 | [Ten failed logins](day-04/D4-05_failed_logins_redacted.png) | Limited rows; hash values obscured |
| D4-06 | [Ten failures on MAIL-SERVER01](day-04/D4-06_host_filter_redacted.png) | Limited rows; hash values obscured |
| D4-07 | [Five projected fields](day-04/D4-07_project.png) | Selected output fields only |
| D4-08 | [Timestamp conversion](day-04/D4-08_convert_timestamp.png) | Displayed conversions; full-table conversion failures not measured |
| D4-09 | [Ten latest failures](day-04/D4-09_sort.png) | Latest within historical sample |
| D4-10 | [2,177 failed records](day-04/D4-10_total_failures.png) | Full matching sample rows, not attack count |
| D4-11 | [Counts by user](day-04/D4-11_group_by_user.png) | Dataset-wide totals |
| D4-12 | [Counts by IP](day-04/D4-12_group_by_source.png) | Dataset-wide totals; no IP reputation conclusion |
| D4-13 | [Seven repeated-failure groups](day-04/D4-13_password_guessing.png) | Training threshold; no confirmed attack |
| D4-14 | [Zero multi-account groups](day-04/D4-14_password_spraying_empty.png) | No group met chosen threshold |
| D4-15 | [Ten displayed correlation groups](day-04/D4-15_failure_to_success_join.png) | Capped output; matched pairs, not verified sessions |

**D4-01 — Five StormEvents rows**

![Five StormEvents rows](day-04/D4-01_environment.png)

**D4-02 — Eight SecurityLogs tables**

![Eight SecurityLogs tables](day-04/D4-02_tables.png)

**D4-03 — Five sample authentication records**

![Five sample authentication records](day-04/D4-03_authentication_sample_redacted.png)

**D4-04 — Seven string columns**

![Seven string columns](day-04/D4-04_schema.png)

**D4-05 — Ten failed logins**

![Ten failed logins](day-04/D4-05_failed_logins_redacted.png)

**D4-06 — Ten failures on MAIL-SERVER01**

![Ten failures on MAIL-SERVER01](day-04/D4-06_host_filter_redacted.png)

**D4-07 — Five projected fields**

![Five projected fields](day-04/D4-07_project.png)

**D4-08 — Timestamp conversion**

![Timestamp conversion](day-04/D4-08_convert_timestamp.png)

**D4-09 — Ten latest failures**

![Ten latest failures](day-04/D4-09_sort.png)

**D4-10 — 2,177 failed records**

![2,177 failed records](day-04/D4-10_total_failures.png)

**D4-11 — Counts by user**

![Counts by user](day-04/D4-11_group_by_user.png)

**D4-12 — Counts by IP**

![Counts by IP](day-04/D4-12_group_by_source.png)

**D4-13 — Seven repeated-failure groups**

![Seven repeated-failure groups](day-04/D4-13_password_guessing.png)

**D4-14 — Zero multi-account groups**

![Zero multi-account groups](day-04/D4-14_password_spraying_empty.png)

**D4-15 — Ten displayed correlation groups**

![Ten displayed correlation groups](day-04/D4-15_failure_to_success_join.png)


## Day 5 — Microsoft Sentinel deployment and ingestion checks

I kept selected technical screenshots only. These are cropped monochrome copies; they show deployment and troubleshooting, not successful end-to-end detection. Account and subscription identifiers are omitted.

| ID | Evidence | Limitation |
|---|---|---|
| D5-01 | [Log Analytics workspace created](day-05/D5-01_workspace_created.png) | Workspace deployment only; not ingestion |
| D5-02 | [Sentinel selected workspace](day-05/D5-02_sentinel_workspace.png) | Sentinel enabled; not a working connector |
| D5-03 | [Successful Write tags operation](day-05/D5-03_source_event.png) | Event exists at the Azure source only |
| D5-04 | [Seven-day AzureActivity count of zero](day-05/D5-04_ingestion_zero.png) | No records returned in the tested window |
| D5-05 | [Azure Activity connector not connected](day-05/D5-05_connector_status.png) | No last log received; root cause unresolved |

**D5-01 — Log Analytics workspace created**

![Log Analytics workspace created](day-05/D5-01_workspace_created.png)

**D5-02 — Sentinel selected workspace**

![Sentinel selected workspace](day-05/D5-02_sentinel_workspace.png)

**D5-03 — Successful Write tags operation**

![Successful Write tags operation](day-05/D5-03_source_event.png)

**D5-04 — Seven-day AzureActivity count of zero**

![Seven-day AzureActivity count of zero](day-05/D5-04_ingestion_zero.png)

**D5-05 — Azure Activity connector not connected**

![Azure Activity connector not connected](day-05/D5-05_connector_status.png)

