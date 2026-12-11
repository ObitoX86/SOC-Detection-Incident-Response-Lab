# D3-001 — Local authentication and process correlation

[All investigations](README.md) · [Project overview](../README.md) · [Evidence register](../evidence/README.md)

**Status:** Completed.  
**Case:** D3-001 — local authentication and endpoint activity, authorised simulation.  
**Scope:** Dedicated SOC-WIN11 Windows 11 VMware guest; no real attacker, no automated SIEM alert, no confirmed compromise. All event records below were actually collected in the lab. Original screenshots remain separate; public copies selectively obscure local identifiers or crop the Event Viewer dialog.

## Findings at a glance

I recorded three failed logons (4625) and a subsequent successful logon (4624). In a separate successful session I matched two Sysmon Event ID 1 records to the Security log using Logon ID `0x12A9A5`. The initial Sysmon query was empty; broadening the filter returned the process records. I could not verify the `cmd.exe` event. This was a controlled test, not a confirmed incident.

## Objectives
- Verify readiness, create a least-privilege local test account and collect real failed/successful authentication records.
- Interpret logon type, status/substatus, source, user and session fields.
- Validate benign process activity using Sysmon, troubleshoot an empty query, and correlate process and authentication events by Logon ID.
- Reconstruct a two-session timeline and document evidence, MITRE ATT&CK behavioural analogues and investigation limits.

## Step 1 — Verify lab readiness

I ran the following in elevated PowerShell on `SOC-WIN11`:

```powershell
Get-Date
Get-TimeZone
Get-Service -Name "Sysmon"
auditpol /get /subcategory:"Logon"
auditpol /get /subcategory:"Process Creation"
```

`Get-Date` and `Get-TimeZone` inspect clock display; `Get-Service` checks the monitoring service; `auditpol /get` reads current audit settings. I verified the UK time-zone setting, Sysmon running, Logon Success and Failure, and Process Creation Success. Clock consistency with the host was not independently measured. The later Sysmon UTC and local displays agree at GMT.

I had disabled VMware copy/paste during setup. Temporary clipboard sharing was an option for benign tests, but I did not document whether I enabled it. I would not use that option for malware testing.

**D3-01 — Baseline date/time, Sysmon Running and audit-policy verification**

![Baseline date/time, Sysmon Running and audit-policy verification](../evidence/day-03/D3-01_baseline.png)

## Step 2 — Dedicated standard user

```powershell
net user SOC-Test * /add
net user SOC-Test
```

`net user` manages local accounts; `*` prompts for a password without exposing it on screen; `/add` creates the account. I checked the account and found the account active, password required, local Users membership, no Administrators membership listed, and last logon Never. No password is included. Least privilege separates the test from the analyst administrator account.

**D3-02 — SOC-Test account created; membership Users, last logon Never**

![SOC-Test account created; membership Users, last logon Never](../evidence/day-03/D3-02_test_account.png)

## Step 3 — Generate controlled authentication events

```powershell
net accounts
Get-Date
```

`net accounts` reports account policy. Observed threshold 10, lockout duration 10 minutes, observation window 10 minutes. I recorded the start of the test, signed out of SOC-Analyst, entered three incorrect passwords manually for SOC-Test, then entered the correct password and returned to the analyst account. Three failures were below the threshold. No password cracking tool, automated attack or remote target was used.

**D3-03 — Lockout threshold 10; duration and observation window 10 minutes**

![Lockout threshold 10; duration and observation window 10 minutes](../evidence/day-03/D3-03_lockout_policy.png)

**D3-04 — Test start recorded**

![Test start recorded](../evidence/day-03/D3-04_test_start.png)

I opened Event Viewer (`eventvwr.msc`), Windows Logs → Security → Filter Current Log, and entered 4624, 4625, 4634, 4647 and 4672. The list showed three failures followed by success. I also saw logoff and special-privilege records, but did not investigate their target identities.

**D3-05 — Event Viewer filter configuration (cropped)**

![Event Viewer filter configuration (cropped)](../evidence/day-03/D3-05_event_viewer_filter_cropped.png)

**D3-06 — Security log list: three 4625 failures then 4624 success**

![Security log list: three 4625 failures then 4624 success](../evidence/day-03/D3-06_authentication_summary.png)

## Step 4 — Investigate the Security log

I used a bounded window for each query. The commands below use prompted date/time inputs instead of hard-coded values; the screenshots retain the original query and event details.

```powershell
$start = [datetime](Read-Host 'Enter the start of the test window')
$end = [datetime](Read-Host 'Enter the end of the test window')
Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = 4624, 4625
    StartTime = $start
    EndTime = $end
} | Sort-Object TimeCreated |
    Format-List TimeCreated, Id, Message
```

`-FilterHashtable` restricts log, event IDs and time window; `Sort-Object TimeCreated` orders records; `Format-List` expands the recorded message. This read-only query returned the detailed events.

**D3-10 — PowerShell authentication query with a bounded window**

![PowerShell authentication query with a bounded window](../evidence/day-03/D3-10_security_query.png)

### Three failed logons — Event 4625

All three records: target SOC-Test, Logon Type 2 (interactive), Status 0xC000006D (logon failure), Sub Status 0xC000006A (wrong password), loopback source 127.0.0.1, port 0, caller svchost.exe, logon process User32, authentication package Negotiate. The Subject account is the requesting local system context, not the target account. The failure target is in Account For Which Logon Failed. The source is consistent with local interaction; it does not establish attacker identity. Substatus is more specific than the generic message.

**D3-07 — Event 4625 — first incorrect password**

![Event 4625 — first incorrect password](../evidence/day-03/D3-07_failed_logon_first_redacted.png)

**D3-08 — Event 4625 — second incorrect password**

![Event 4625 — second incorrect password](../evidence/day-03/D3-08_failed_logon_second_redacted.png)

**D3-09 — Event 4625 — third incorrect password**

![Event 4625 — third incorrect password](../evidence/day-03/D3-09_failed_logon_third_redacted.png)

### Subsequent successful logon — Event 4624

I found a successful logon for SOC-Test (New Logon Account Name), Logon Type 2, Elevated Token No, source 127.0.0.1 and session Logon ID 0x5DE10A. It followed the three failed attempts. A failure-success pattern warrants triage but is not proof of compromise; this activity was intentionally generated.

**D3-11 — Event 4624 — first successful session 0x5DE10A**

![Event 4624 — first successful session 0x5DE10A](../evidence/day-03/D3-11_successful_logon_redacted.png)

## Step 5 — Process activity and troubleshooting

In a separate standard-user SOC-Test session, I entered:

```powershell
Get-Date
whoami
hostname
cmd.exe /c "echo SOC-DAY3-PROCESS-TEST"
```

`whoami` shows the current account; `hostname` shows the computer name; `cmd.exe /c` executes a command then exits. I confirmed the output of the first two commands. The screenshot shows the cmd test line but not its output, so I could not confirm that it executed successfully.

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

My query returned no displayed records. A narrow keyword filter can exclude legitimate evidence; it is not proof of non-execution.

**D3-13 — Initial filtered Sysmon query returned no displayed records**

![Initial filtered Sysmon query returned no displayed records](../evidence/day-03/D3-13_initial_query_empty.png)

Broader query:

```powershell
$start = [datetime](Read-Host 'Enter the start of the test window')
$end = [datetime](Read-Host 'Enter the end of the test window')
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
    StartTime = $start
    EndTime = $end
} | Where-Object {
    $_.Message -match 'whoami.exe|hostname.exe|cmd.exe'
} | Format-List TimeCreated, Id, Message
```

I broadened the executable-name search and recovered two process creation records. `Where-Object` evaluates records; `-match` uses regex (the dot in this particular search is a wildcard, not escaped). I checked the Image and User fields rather than relying on the text search alone.

| Field | whoami.exe | hostname.exe |
|---|---|---|
| Sysmon Event ID | 1 | 1 |
| Process ID | 7900 | 1992 |
| User | SOC-Test | SOC-Test |
| Parent image | powershell.exe | powershell.exe |
| Parent PID | 4464 | 4464 |
| Integrity | Medium | Medium |
| Logon ID | 0x12A9A5 | 0x12A9A5 |
| Hash | SHA-256 field present | SHA-256 field present |

The shared parent PID, parent ProcessGuid and session ID support the process-tree relationship. Medium integrity is consistent with a non-elevated process, not a maliciousness indicator. I did not find a matching cmd.exe event, so its execution remains unverified. A visible command line is not equivalent to a confirmed process event.

**D3-14 — Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session**

![Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](../evidence/day-03/D3-14_sysmon_process_events_redacted.png)

## Step 6 — Cross-log correlation

```powershell
$start = [datetime](Read-Host 'Enter the start of the test window')
$end = [datetime](Read-Host 'Enter the end of the test window')
Get-WinEvent -FilterHashtable @{
    LogName = "Security"
    Id = 4624
    StartTime = $start
    EndTime = $end
} | Where-Object {
    $_.Message -match '0x12A9A5'
} | Format-List TimeCreated, Id, Message
```

I found a separate 4624 showing SOC-Test in New Logon, matching Logon ID 0x12A9A5, Logon Type 2, Elevated Token No, source 127.0.0.1 and Negotiate. Matching the New Logon ID to Sysmon LogonId on the same endpoint in the bounded time window provides direct evidence linking the session to those processes. Logon IDs are local identifiers, not globally unique across systems/reboots. The earlier session 0x5DE10A is different; it is incorrect to describe the two sessions as one attack chain.

**D3-15 — Event 4624 — separate successful session 0x12A9A5**

![Event 4624 — separate successful session 0x12A9A5](../evidence/day-03/D3-15_correlated_logon_redacted.png)

### Event sequence

| Sequence | Source / Event | Observed action | Session |
|---|---|---|---|
| 1 | Security 4625 | Incorrect password for SOC-Test | Failed, no successful target session |
| 2 | Security 4625 | Incorrect password for SOC-Test | Failed |
| 3 | Security 4625 | Incorrect password for SOC-Test | Failed |
| 4 | Security 4624 | Successful local interactive logon | 0x5DE10A |
| 5 | Security 4624 | Separate successful local interactive logon | 0x12A9A5 |
| 6 | Sysmon 1 | whoami.exe, parent PID 4464 | 0x12A9A5 |
| 7 | Sysmon 1 | hostname.exe, parent PID 4464 | 0x12A9A5 |

```text
Session 0x5DE10A: three preceding failed logons, then successful logon
Session 0x12A9A5: successful logon
    powershell.exe (parent PID 4464, as recorded in the child events)
        ├── whoami.exe (PID 7900)
        └── hostname.exe (PID 1992)
```

Both processes appeared after the second successful authentication. I reconstructed the parent from child-event metadata and did not examine a separate parent event.

## Step 7 — Investigation disposition

Case D3-001, Windows Security and Sysmon, standard test account SOC-Test. Three failed logons, two successful logons examined, two verified process creations. The failure-success pattern and discovery-like activity are genuine Windows records generated by an authorised training simulation. No remote attack, compromise or automated SIEM alert is established. I classified the activity as expected benign testing and closed the case. In a live SOC, verify authorisation, baseline, source, target privileges and further activity before closure/escalation.

| Behavioural training analogue | MITRE ATT&CK |
|---|---|
| Repeated incorrect passwords (manual controlled simulation) | T1110.001 Password Guessing |
| whoami.exe | T1033 System Owner/User Discovery |
| hostname.exe | T1082 System Information Discovery |

Technique mapping describes analogous behaviour, not attribution of an attacker or proof of successful detection.

**Limitations:** The cmd.exe test is unverified; Windows 4688 appears in the Event Viewer list but no specific test-process 4688 was correlated. No alert rule, centralised SIEM ingestion, KQL query or real compromise was tested. I did not revalidate VM isolation settings during this investigation. The recorded activities are distinct sessions, not a continuous attack. No host-wide all-clear is inferred.

## Reference questions and explanations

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

These are reference explanations for revision, not additional lab findings.

## Day 3 evidence register
| ID | Evidence | Limitation |
|---|---|---|
| D3-01 | [Baseline date/time, Sysmon Running and audit-policy verification](../evidence/day-03/D3-01_baseline.png) | Configuration and displayed clock only |
| D3-02 | [SOC-Test account created; membership Users, last logon Never](../evidence/day-03/D3-02_test_account.png) | No password disclosed |
| D3-03 | [Lockout threshold 10; duration and observation window 10 minutes](../evidence/day-03/D3-03_lockout_policy.png) | Policy check, not an observed lockout |
| D3-04 | [Test start recorded](../evidence/day-03/D3-04_test_start.png) | Guest clock display |
| D3-05 | [Event Viewer filter configuration (cropped)](../evidence/day-03/D3-05_event_viewer_filter_cropped.png) | Cropped to dialog for privacy; filter is not itself an event |
| D3-06 | [Security log list: three 4625 failures then 4624 success](../evidence/day-03/D3-06_authentication_summary.png) | Account identity verified by detailed records |
| D3-07 | [Event 4625 — first incorrect password](../evidence/day-03/D3-07_failed_logon_first_redacted.png) | Local workstation identifier masked |
| D3-08 | [Event 4625 — second incorrect password](../evidence/day-03/D3-08_failed_logon_second_redacted.png) | Local workstation identifier masked |
| D3-09 | [Event 4625 — third incorrect password](../evidence/day-03/D3-09_failed_logon_third_redacted.png) | Local workstation identifier masked |
| D3-10 | [PowerShell authentication query with a bounded window](../evidence/day-03/D3-10_security_query.png) | Query only; results in D3-07–09 and D3-11 |
| D3-11 | [Event 4624 — first successful session 0x5DE10A](../evidence/day-03/D3-11_successful_logon_redacted.png) | Machine identifier and unique account SID masked |
| D3-12 | [SOC-Test runs whoami and hostname; cmd test entered](../evidence/day-03/D3-12_process_test_redacted.png) | Machine identifier masked; cmd output not shown |
| D3-13 | [Initial filtered Sysmon query returned no displayed records](../evidence/day-03/D3-13_initial_query_empty.png) | Does not establish absence of execution |
| D3-14 | [Sysmon Event 1: hostname.exe and whoami.exe, shared parent and session](../evidence/day-03/D3-14_sysmon_process_events_redacted.png) | Machine identifiers masked; cmd.exe not verified |
| D3-15 | [Event 4624 — separate successful session 0x12A9A5](../evidence/day-03/D3-15_correlated_logon_redacted.png) | Machine identifier and unique account SID masked |

I left out the Run dialog screenshot and cropped the Event Viewer filter image. I keep the original files separately. Redacted fields do not change the recorded timestamps, event IDs, account test name, status codes, or session IDs used in the findings.

**Outcome:** I completed all seven steps. Next I plan to practise KQL.
