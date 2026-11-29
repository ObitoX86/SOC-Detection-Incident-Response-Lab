# D3-001 — Local authentication and process correlation

**Completed:** 29 November 2026; learner explicitly confirmed completion.  
**Case:** D3-001 — local authentication and endpoint activity, authorised simulation.  
**Scope:** Dedicated SOC-WIN11 Windows 11 VMware guest; no real attacker, no automated SIEM alert, no confirmed compromise. All event records below were actually collected in the lab. Original screenshots remain separate; public copies selectively obscure local identifiers or crop the Event Viewer dialog.

## Objectives
- Verify readiness, create a least-privilege local test account and collect real failed/successful authentication records.
- Interpret logon type, status/substatus, source, user and session fields.
- Validate benign process activity using Sysmon, troubleshoot an empty query, and correlate process and authentication events by Logon ID.
- Reconstruct a two-session timeline and document evidence, MITRE ATT&CK behavioural analogues and investigation limits.

## Step 1 — Verify lab readiness

Run in elevated PowerShell on SOC-WIN11:

```powershell
Get-Date
Get-TimeZone
Get-Service -Name "Sysmon"
auditpol /get /subcategory:"Logon"
auditpol /get /subcategory:"Process Creation"
```

`Get-Date` and `Get-TimeZone` inspect clock display; `Get-Service` checks the monitoring service; `auditpol /get` reads current audit settings. Observed: 29 November 2026, 12:00:25; GMT Standard Time, Sysmon Running, Logon Success and Failure, Process Creation Success. Clock consistency with the host was not independently measured. The later Sysmon UTC and local displays agree at GMT.

Clipboard sharing troubleshooting: VMware copy/paste had been disabled during Day 2 isolation. Temporary clipboard sharing for benign testing was suggested, keeping drag/drop, shared folders and network disconnected. Whether sharing was actually enabled was not independently verified; this is not evidence of changed isolation settings. Never reuse this allowance for malware testing.

**D3-01 — Baseline date/time, Sysmon Running and audit-policy verification**

![Baseline date/time, Sysmon Running and audit-policy verification](../evidence/day-03/D3-01_baseline.png)

## Step 2 — Dedicated standard user

```powershell
net user SOC-Test * /add
net user SOC-Test
```

`net user` manages local accounts; `*` prompts for a password without exposing it on screen; `/add` creates the account. The verification command showed the account active, password required, local Users membership, no Administrators membership listed, and last logon Never. No password is included. Least privilege separates the test from the analyst administrator account.

**D3-02 — SOC-Test account created; membership Users, last logon Never**

![SOC-Test account created; membership Users, last logon Never](../evidence/day-03/D3-02_test_account.png)

## Step 3 — Generate controlled authentication events

```powershell
net accounts
Get-Date
```

`net accounts` reports account policy. Observed threshold 10, lockout duration 10 minutes, observation window 10 minutes. The exercise began at 12:19:57 GMT. The learner signed out of SOC-Analyst, entered three incorrect passwords manually for SOC-Test, entered the correct password, and returned to the analyst account. Three failures were below the threshold. No password cracking tool, automated attack or remote target was used.

**D3-03 — Lockout threshold 10; duration and observation window 10 minutes**

![Lockout threshold 10; duration and observation window 10 minutes](../evidence/day-03/D3-03_lockout_policy.png)

**D3-04 — Recorded start time 12:19:57 GMT**

![Recorded start time 12:19:57 GMT](../evidence/day-03/D3-04_test_start.png)

The learner opened Event Viewer (`eventvwr.msc`), Windows Logs → Security → Filter Current Log, and entered 4624, 4625, 4634, 4647 and 4672. The list showed three failures followed by success. Other logoff/special-privilege records were visible, but their target identities were not examined here.

**D3-05 — Event Viewer filter configuration (cropped)**

![Event Viewer filter configuration (cropped)](../evidence/day-03/D3-05_event_viewer_filter_cropped.png)

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](../evidence/day-03/D3-06_authentication_summary.png)

## Step 4 — Investigate the Security log

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = 4624, 4625
    StartTime = [datetime]"2026-11-29T12:19:57"
    EndTime = [datetime]"2026-11-29T12:20:40"
} | Sort-Object TimeCreated |
    Format-List TimeCreated, Id, Message
```

`-FilterHashtable` restricts log, event IDs and time window; `Sort-Object TimeCreated` orders records; `Format-List` expands the recorded message. This read-only query returned the detailed events.

**D3-10 — PowerShell authentication query and exact time window**

![PowerShell authentication query and exact time window](../evidence/day-03/D3-10_security_query.png)

### Three failed logons — Event 4625

All three records: target SOC-Test, Logon Type 2 (interactive), Status 0xC000006D (logon failure), Sub Status 0xC000006A (wrong password), loopback source 127.0.0.1, port 0, caller svchost.exe, logon process User32, authentication package Negotiate. The Subject account is the requesting local system context, not the target account. The failure target is in Account For Which Logon Failed. The source is consistent with local interaction; it does not establish attacker identity. Substatus is more specific than the generic message.

**D3-07 — Event 4625 — 12:20:21, incorrect password**

![Event 4625 — 12:20:21, incorrect password](../evidence/day-03/D3-07_failed_logon_122021_redacted.png)

**D3-08 — Event 4625 — 12:20:25, incorrect password**

![Event 4625 — 12:20:25, incorrect password](../evidence/day-03/D3-08_failed_logon_122025_redacted.png)

**D3-09 — Event 4625 — 12:20:28, incorrect password**

![Event 4625 — 12:20:28, incorrect password](../evidence/day-03/D3-09_failed_logon_122028_redacted.png)

### Subsequent successful logon — Event 4624

At 12:20:34, New Logon Account Name SOC-Test, Logon Type 2, Elevated Token No, source 127.0.0.1, session Logon ID 0x5DE10A. The first failure to success took 13 seconds. A failure-success pattern warrants triage but is not proof of compromise; this activity was intentionally generated.

**D3-11 — Event 4624 — 12:20:34, session 0x5DE10A**

![Event 4624 — 12:20:34, session 0x5DE10A](../evidence/day-03/D3-11_successful_logon_122034_redacted.png)

## Step 5 — Process activity and troubleshooting

In a separate standard-user SOC-Test session, run:

```powershell
Get-Date
whoami
hostname
cmd.exe /c "echo SOC-DAY3-PROCESS-TEST"
```

`whoami` shows the current account; `hostname` shows the computer name; `cmd.exe /c` executes a command then exits. The screenshot confirms the first two commands' output; the cmd test line appears but its output is not visible. Do not claim it executed successfully.

**D3-12 — SOC-Test runs whoami and hostname; cmd test entered**

![SOC-Test runs whoami and hostname; cmd test entered](../evidence/day-03/D3-12_process_test_redacted.png)

Initial elevated analyst query:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
    StartTime = (Get-Date).AddMinutes(-15)
} | Where-Object {
    $_.Message -match 'SOC-Test' -and
    $_.Message -match 'SOC-DAY3-PROCESS-TEST'
} | Format-List TimeCreated, Id, Message
```

No records displayed. A narrow keyword filter can exclude legitimate evidence; it is not proof of non-execution.

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](../evidence/day-03/D3-13_initial_query_empty.png)

Broader query:

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
    StartTime = [datetime]"2026-11-29T14:04:00"
    EndTime = [datetime]"2026-11-29T14:06:30"
} | Where-Object {
    $_.Message -match 'whoami.exe|hostname.exe|cmd.exe'
} | Format-List TimeCreated, Id, Message
```

The broader executable-name search produced two genuine process creation records. `Where-Object` evaluates records; `-match` uses regex (the dot in this particular search is a wildcard, not escaped). The results were manually verified against Image and User fields, rather than trusting the text search alone.

| Field | whoami.exe | hostname.exe |
|---|---|---|
| UTC time | 14:04:16.493 | 14:04:16.537 |
| Sysmon Event ID | 1 | 1 |
| Process ID | 7900 | 1992 |
| User | SOC-Test | SOC-Test |
| Parent image | powershell.exe | powershell.exe |
| Parent PID | 4464 | 4464 |
| Integrity | Medium | Medium |
| Logon ID | 0x12A9A5 | 0x12A9A5 |
| Hash | SHA-256 field present | SHA-256 field present |

The shared parent PID, parent ProcessGuid and session ID support the process-tree relationship. Medium integrity is consistent with a non-elevated process, not a maliciousness indicator. No cmd.exe matching event was returned; its execution is unverified. A visible command line is not equivalent to a confirmed process event.

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](../evidence/day-03/D3-14_sysmon_process_events_redacted.png)

## Step 6 — Cross-log correlation

```powershell
Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = 4624
    StartTime = [datetime]"2026-11-29T00:00:00"
    EndTime = [datetime]"2026-11-29T14:04:17"
} | Where-Object {
    $_.Message -match '0x12A9A5'
} | Format-List TimeCreated, Id, Message
```

The returned 4624 at 14:03:39 showed SOC-Test in New Logon, matching Logon ID 0x12A9A5, Logon Type 2, Elevated Token No, source 127.0.0.1 and Negotiate. Matching the New Logon ID to Sysmon LogonId on the same endpoint in the bounded time window provides direct evidence linking the session to those processes. Logon IDs are local identifiers, not globally unique across systems/reboots. The earlier session 0x5DE10A is different; it is incorrect to describe the two sessions as one attack chain.

**D3-15 — Event 4624 — 14:03:39, session 0x12A9A5**

![Event 4624 — 14:03:39, session 0x12A9A5](../evidence/day-03/D3-15_correlated_logon_redacted.png)

### Reconstructed timeline — 29 November 2026, GMT/UTC

| Time | Source / Event | Observed action | Session |
|---|---|---|---|
| 12:20:21 | Security 4625 | Incorrect password for SOC-Test | Failed, no successful target session |
| 12:20:25 | Security 4625 | Incorrect password for SOC-Test | Failed |
| 12:20:28 | Security 4625 | Incorrect password for SOC-Test | Failed |
| 12:20:34 | Security 4624 | Successful local interactive logon | 0x5DE10A |
| 14:03:39 | Security 4624 | Separate successful local interactive logon | 0x12A9A5 |
| 14:04:16.493 | Sysmon 1 | whoami.exe, parent PID 4464 | 0x12A9A5 |
| 14:04:16.537 | Sysmon 1 | hostname.exe, parent PID 4464 | 0x12A9A5 |

```text
Session 0x5DE10A: three preceding failed logons, then successful logon (12:20)
Session 0x12A9A5: successful logon (14:03:39)
    powershell.exe (parent PID 4464, as recorded in the child events)
        ├── whoami.exe (PID 7900)
        └── hostname.exe (PID 1992)
```

Processes appeared approximately 37 seconds after the second successful authentication. The parent was reconstructed from child-event metadata; no separate parent event was examined.

## Step 7 — Investigation disposition

Case D3-001, Windows Security and Sysmon, standard test account SOC-Test. Three failed logons, two successful logons examined, two verified process creations. The failure-success pattern and discovery-like activity are genuine Windows records generated by an authorised training simulation. No remote attack, compromise or automated SIEM alert is established. Expected benign test activity; document and close. In a live SOC, verify authorisation, baseline, source, target privileges and further activity before closure/escalation.

| Behavioural training analogue | MITRE ATT&CK |
|---|---|
| Repeated incorrect passwords (manual controlled simulation) | T1110.001 Password Guessing |
| whoami.exe | T1033 System Owner/User Discovery |
| hostname.exe | T1082 System Information Discovery |

Technique mapping describes analogous behaviour, not attribution of an attacker or proof of successful detection.

**Limitations:** The cmd.exe test is unverified; Windows 4688 appears in the Event Viewer list but no specific test-process 4688 was correlated. No alert rule, Sentinel ingestion, KQL query or real compromise was tested. VM isolation was reported, not independently revalidated. The recorded activities are distinct sessions, not a continuous attack. No host-wide all-clear is inferred.

## Knowledge check — model answers

- **Why investigate failures followed by success?** It may indicate password guessing, but user error is a legitimate alternative. Correlate account, time, source and subsequent activity.
- **Does success prove compromise?** No; validate authorisation and context.
- **Why separate test account?** Least privilege, easier filtering and reduced risk of locking the administrator.
- **Why check lockout policy?** Prevent the controlled test from disabling access.
- **Why logon type?** It distinguishes local interactive from network or remote interactive access, among others.
- **Why substatus?** It distinguishes wrong password from other possible failures.
- **Is whoami malicious?** No; it is legitimate and may also be used for discovery.
- **Why parent process?** It reconstructs execution relationships.
- **Why Logon ID rather than just username?** The same user can have multiple sessions; match IDs in the same endpoint/time context.
- **Does medium integrity imply malice?** No; normal standard-user execution is usually medium.
- **Does an empty query prove nothing happened?** No; revisit filters, time windows, telemetry configuration and evidence.

These are model answers, not claimed as the learner's verbatim responses.

## Day 3 evidence register
| ID | Evidence | Limitation |
|---|---|---|
| D3-01 | [Baseline date/time, Sysmon Running and audit-policy verification](../evidence/day-03/D3-01_baseline.png) | Configuration and displayed clock only |
| D3-02 | [SOC-Test account created; membership Users, last logon Never](../evidence/day-03/D3-02_test_account.png) | No password disclosed |
| D3-03 | [Lockout threshold 10; duration and observation window 10 minutes](../evidence/day-03/D3-03_lockout_policy.png) | Policy check, not an observed lockout |
| D3-04 | [Recorded start time 12:19:57 GMT](../evidence/day-03/D3-04_test_start.png) | Guest clock display |
| D3-05 | [Event Viewer filter configuration (cropped)](../evidence/day-03/D3-05_event_viewer_filter_cropped.png) | Cropped to dialog for privacy; filter is not itself an event |
| D3-06 | [Security log list: three 4625 failures then 4624 success](../evidence/day-03/D3-06_authentication_summary.png) | Account identity verified by detailed records |
| D3-07 | [Event 4625 — 12:20:21, incorrect password](../evidence/day-03/D3-07_failed_logon_122021_redacted.png) | Local workstation identifier masked |
| D3-08 | [Event 4625 — 12:20:25, incorrect password](../evidence/day-03/D3-08_failed_logon_122025_redacted.png) | Local workstation identifier masked |
| D3-09 | [Event 4625 — 12:20:28, incorrect password](../evidence/day-03/D3-09_failed_logon_122028_redacted.png) | Local workstation identifier masked |
| D3-10 | [PowerShell authentication query and exact time window](../evidence/day-03/D3-10_security_query.png) | Query only; results in D3-07–09 and D3-11 |
| D3-11 | [Event 4624 — 12:20:34, session 0x5DE10A](../evidence/day-03/D3-11_successful_logon_122034_redacted.png) | Machine identifier and unique account SID masked |
| D3-12 | [SOC-Test runs whoami and hostname; cmd test entered](../evidence/day-03/D3-12_process_test_redacted.png) | Machine identifier masked; cmd output not shown |
| D3-13 | [Initial filtered Sysmon query returned no displayed records](../evidence/day-03/D3-13_initial_query_empty.png) | Does not establish absence of execution |
| D3-14 | [Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](../evidence/day-03/D3-14_sysmon_process_events_redacted.png) | Machine identifiers masked; cmd.exe not verified |
| D3-15 | [Event 4624 — 14:03:39, session 0x12A9A5](../evidence/day-03/D3-15_correlated_logon_redacted.png) | Machine identifier and unique account SID masked |

A low-value Run dialog screenshot was not published; the Event Viewer screenshot was cropped. Raw originals are not included in the public repository. Redacted fields do not change the recorded timestamps, event IDs, account test name, status codes, or session IDs used in the findings.

**Outcome:** All seven steps completed; learner confirmed Day 3. Day 4 (KQL) is next, not started.
