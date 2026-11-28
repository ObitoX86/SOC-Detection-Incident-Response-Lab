# SOC Detection & Incident Response Lab — Master Course Notebook

**Project:** Independent UK-focused SOC learning course and portfolio project  
**Student:** MSc Computer Science and Cyber Security, University of Hull  
**Started:** 14 October 2026  
**Status:** **Day 1 COMPLETE (2026-10-14); Day 2 COMPLETE (2026-10-22).** Day 3 not started.  
**Version:** 0.5 — Day 2 learner-confirmed complete; cumulative evidence preserved  
**Scope:** Independent of the university's team project

> **Evidence integrity:** Never present an example, course dataset, hypothetical scenario, suggested query, unexecuted command or sample output as real lab evidence. Actual observations and executed work must be verified and documented with dates, source and limitations. Do not publish personal usernames, device identifiers, log contents or security-sensitive details unredacted.

---

## Project direction and platform decision

**Current goal:** Complete a credible SOC investigation portfolio with an efficient learning path focused on skills transferable to UK junior security analyst roles. The student specifically requested a shorter course due to limited time.

**Selected path:** Windows Event Logs → Sysmon on an isolated Windows VM → real benign test events → KQL on Microsoft sample data → Microsoft Sentinel hands-on *only if suitable trial/access and cost safeguards are available* → professional case report and GitHub documentation. Familiarisation with Microsoft Defender XDR concepts may be included, but hands-on experience must not be claimed without actual access.

**Wazuh:** Initially proposed as a free local SIEM and documented in the early Day 1 planning discussion. **Superseded for the default six-lesson track on 14 October 2026** to reduce setup time and prioritise Microsoft tooling and KQL. Wazuh remains a possible future extension, not a Day 2 prerequisite.

**Cloud cost caution:** Sentinel may require a paid Azure subscription/workspace and has limited trial terms; verify current offer and cost exposure before enabling anything. KQL learning can be done with Microsoft's demonstration data, which is *sample data*, not local endpoint evidence.

## Six-lesson roadmap

| Day | Lesson | Planned portfolio output | Status |
|---|---|---|---|
| 1 | SOC fundamentals and lab planning | Architecture/scope notes; real, read-only host event investigation | **Completed 2026-10-14** |
| 2 | Isolated Windows VM, Windows logging and Sysmon | Setup screenshots and verified event source | **Completed 2026-10-22** |
| 3 | Generate safe test events and investigate Windows logs | Genuine event screenshots, timestamps and findings | Not started |
| 4 | KQL fundamentals using Microsoft-provided sample data | Executed queries explicitly labelled sample dataset | Not started |
| 5 | Sentinel detection/investigation if access is feasible | Screenshots and queries only if hands-on verified; otherwise a clearly labelled design exercise | Not started |
| 6 | Write final incident response case and publish portfolio | Evidence-backed incident report; README and detection explanations | Not started |

**Timing:** Approximately 45–60 minutes of guided lesson content per day, excluding unexpected setup or troubleshooting. This is not a guarantee that installing a VM or obtaining cloud access will fit inside one hour.

**Progress rule:** Start the next day only after the student explicitly says the current day is complete. Every confirmed completion triggers a cumulative notebook update.

---

# Day 1 — SOC Fundamentals and Lab Planning

**Opened:** 14 October 2026  
**Status:** **COMPLETE — explicitly confirmed by student on 14 October 2026.**

### Objectives

- Understand a SOC's collect → detect → triage → investigate → respond/escalate → document cycle.
- Distinguish security events from alerts and confirmed incidents.
- Explain basic SIEM, Windows telemetry, Sysmon and KQL/Sentinel roles.
- Observe one genuine existing Windows event using read-only tools; distinguish it from a hypothetical attack scenario.
- Agree on isolated VM safety boundaries for upcoming safe test activity.

### Theory: SOC fundamentals

A **Security Operations Centre (SOC)** monitors security-relevant activity, validates detection output, investigates unusual behaviour and supports incident response. Analysts work from evidence, not assumptions.

| Term | Meaning |
|---|---|
| Security event | A recorded action, such as an authentication failure or service start. |
| Alert | A signal generated because detection logic or an analytics condition matched observed activity. |
| Incident | Activity assessed under defined criteria as a security issue requiring a response. |
| SIEM | Security Information and Event Management: central log analysis, detection and investigations. |
| Triage | Initial prioritisation and validity assessment of a potential security issue. |
| False positive | A detection that looks concerning but is benign or not an actual security issue in context. |
| Telemetry | Operational or security activity data collected from systems and software. |
| KQL | Kusto Query Language: query language used across Microsoft security/data services, including Sentinel-related investigations. |

**Hypothetical example, NOT lab evidence:** Eight failed logons within three minutes cause a detection to fire. The repeated failures are *events*; the rule output is an *alert*. The case is not automatically a confirmed incident, because an analyst must examine login source, account, timestamps, failures/successes, legitimate explanations and business context.

### Tools and platform roles

- **Windows Event Viewer:** built-in tool to view Windows logs (e.g., System and Security).
- **Windows Security Event ID 4625:** commonly represents a failed logon when the relevant audit logging is enabled. Occurrence depends on events and audit configuration.
- **Sysmon:** Sysinternals service that can record additional process/network telemetry; Event ID 1 is commonly process creation when configured. Scheduled for isolated VM on Day 2.
- **Microsoft Sentinel:** cloud security analytics/SIEM solution, potentially used for hands-on detection and investigation on Day 5 subject to safe access and costs.
- **Microsoft Defender XDR:** separate Microsoft incident/alert investigation environment; conceptual reference only unless actual licensed access is used.
- **KQL:** used to filter, summarize and investigate structured log datasets; initial practice will use Microsoft sample data.

### Planned safe lab boundary — conceptual, NOT deployed

```text
Personal Windows 11 host (no intentional test-event generation)
   |
   +-- Isolated Windows 11 VM (Day 2): Windows Event Logs + Sysmon
   |      +-- Safe test activity and investigations (Day 3)
   |
   +-- Browser-based Microsoft KQL demo dataset (Day 4)
   |
   +-- Separate Azure/Sentinel training environment only if approved
       access and billing controls are confirmed (Day 5)
```

- Run test activity in a VM rather than on the personal Windows host.
- Configure internal/isolated VM networking during tests, with **no Bridged adapter**.
- If downloading updates or official tools requires connectivity, use a carefully controlled temporary connection then disconnect it before tests.
- Disable unnecessary shared clipboard, drag-and-drop and shared folders for test VM; take snapshots before significant modifications.
- Use safe administrative simulations, not live malware or untrusted binaries.
- Do not connect personal or university accounts/data to lab ingestion; do not publish secrets, identifying log data or tokens.
- No installation, virtual machine creation, Windows audit-policy modification or cloud subscription is required on Day 1.

### Student's system record (self-reported)

Lenovo Legion; Windows 11; Intel Core i9 13th generation; 32 GB DDR5; NVIDIA RTX 4090 laptop GPU; approximately 500 GB SSD. The student requested to skip further capacity checks. SSD *free* space and virtualization state have not been independently verified; these may only need attention if actual deployment runs into a problem.

### Day 1 practical exercise — completed on actual Windows host

**Evidence classification:** Genuine student-supplied screenshots showing a read-only query of the personal Windows 11 **host's System log**. These are **not** isolated lab-VM events, not simulated attack events, and not SIEM/Sentinel detections.

**Command 1 — query the five most recent System records and select relevant fields:**

```powershell
Get-WinEvent -LogName System -MaxEvents 5 |
    Select-Object TimeCreated, Id, ProviderName, LevelDisplayName
```

**D1-03 — Windows System log — five recent events**

![Windows System log — five recent events](../evidence/day-01/D1-03_system_event_summary.png)

**Command 2 — retrieve event details, including full messages:**

```powershell
Get-WinEvent -LogName System -MaxEvents 5 |
    Format-List TimeCreated, Id, ProviderName, LevelDisplayName, Message
```

**D1-04 — Windows System log — expanded driver messages**

![Windows System log — expanded driver messages](../evidence/day-01/D1-04_system_event_details.png)

| Syntax | Function |
|---|---|
| `Get-WinEvent` | Reads Windows event records. Does not generate an attack or modify the logs. |
| `-LogName System` | Chooses the System channel, **not** the Security channel. |
| `-MaxEvents 5` | Returns at most five records, starting with the newest. |
| `|` | Pipes retrieved event objects to another PowerShell command. |
| `Select-Object` | Selects a subset of properties for a compact display. |
| `Format-List` | Formats each event as a set of fields for easier reading. |
| `TimeCreated` | Time recorded on the user's Windows host. |
| `Id` | Provider-specific event identifier; ID `0` alone does not mean a threat. |
| `ProviderName` | Provider/component that logged the record. |
| `LevelDisplayName` | Windows severity label (e.g., Information or Warning); severity alone is not a security verdict. |
| `Message` | Provider's human-readable event description; key context for triage. |

**Actual output from screenshots (timestamps as displayed in Windows local time, 14 October 2026):**

| Time | Event ID | Provider | Level | Message summary |
|---|---:|---|---|---|
| 18:56:23 | 9007 | `nhi` | Information | Driver entered RTD3; connected devices expected to generate disconnect events. |
| 18:56:17 | 9008 | `nhi` | Information | Driver exited RTD3; connected devices expected to generate connect events. |
| 18:56:17 | 0 | `hcmon` | Warning | `Detected unrecognized USB driver (\Driver\PnpManager).` |
| 18:56:17 | 0 | `hcmon` | Warning | `Detected unrecognized USB driver (\Driver\nssvpd).` |
| 18:39:47 | 9007 | `nhi` | Information | Driver entered RTD3; connected devices expected to generate disconnect events. |

**Observation:** Three informational `nhi` entries and two `hcmon` warnings appeared. The screenshots support these values; they do **not** establish what application, peripheral, or specific driver state caused each record.

### Day 1 mini-investigation — Case D1-001

**Case title:** Windows System log triage: device-power events and USB-monitor warnings  
**Source:** Personal Windows 11 host (outside isolated SOC lab)  
**Time window observed:** 2026-10-14 18:39:47–18:56:23 (Windows local display)  
**Trigger:** Educational inspection of five latest System log entries; **no detection engine generated an alert**.  
**Actions taken:** Read-only PowerShell event queries, inspection of provider names, IDs, severity and expanded messages. No remediation or settings changes made.

**Interpretation and reasoning:**

1. `nhi` messages refer to driver transitions into and out of **RTD3 (Runtime D3)**, a device low-power state. These records are *consistent* with routine power-state management; we did not confirm the exact hardware from the event messages alone.
2. `hcmon` is commonly associated with VMware USB-monitoring components. Its messages report unrecognized USB drivers `\Driver\PnpManager` and `\Driver\nssvpd`. The screenshots alone do not identify these drivers as malicious or prove an interoperability fault.
3. Timing overlaps at **18:56:17**, but temporal coincidence does **not** prove causation between power-state transitions and the USB-monitor warnings.
4. **Security decision:** The five records do not provide evidence of an attack or justify declaring a security incident. They also cannot establish the absence of threats elsewhere. Follow-up on the warnings would be operational troubleshooting **if** there are relevant USB/VM problems.

**Disposition:** Educational triage closed: *no security incident established from the inspected evidence*. Do not describe this as a confirmed false positive of a SIEM rule, because no SIEM detection took place. No attacker, source IP, affected account or malicious process was observed or asserted.

### Knowledge check — questions and model answers

**Q1. Would eight failed login attempts within three minutes automatically prove an attack?**  
**Model answer:** No. They may indicate password guessing, but also user error or a stale saved password. Context and correlation are needed. This is a **hypothetical scenario**, **not** something observed in the student's Day 1 System log.

**Q2. What evidence would help investigate repeated authentication failures?**  
**Model answer:** Account identity and privileges, source system/address if logged, timestamps, whether failures occurred for other accounts, subsequent successful logins, known administrative activity and potential legitimate causes.

**Q3. What distinguishes an event, alert and incident?**  
**Model answer:** Event = recorded activity; alert = rule/analytics-driven signal worth triage; incident = situation assessed against security-response criteria and requiring a response. Not all events produce alerts, and alerts are not automatically incidents.

**Q4. Why shouldn't the two `hcmon` warnings be called a cyberattack?**  
**Model answer:** They describe unrecognized drivers but give no evidence of unauthorized access, attacker behaviour or compromise. A Warning severity is not a threat attribution.

**Exercise participation note:** The user submitted and inspected their real PowerShell outputs. Model answers were supplied by the assistant for comparison; do **not** attribute those written answers to the user.

### Day 1 evidence register

| Evidence ID | Item | Status | Reproducibility / limitation |
|---|---|---|---|
| D1-01 | Course scope, six-lesson plan and platform decision | Documented design decision | Not an implemented system |
| D1-02 | Host specification: 13th-gen i9, 32 GB DDR5, ~500 GB SSD | User self-report | Not independently benchmarked; free SSD capacity not confirmed |
| D1-03 | Screenshot of `Get-WinEvent ... | Select-Object ...` output | **Genuine user-submitted evidence** | [D1-03_system_event_summary.png](../evidence/day-01/D1-03_system_event_summary.png) |
| D1-04 | Screenshot of `Get-WinEvent ... | Format-List ... Message` output | **Genuine user-submitted evidence** | [D1-04_system_event_details.png](../evidence/day-01/D1-04_system_event_details.png) |
| D1-05 | Case D1-001 analysis and findings | Documented interpretation of D1-03/D1-04 | Limited to five System events |
| D1-06 | Isolated Windows test VM | **Not yet created at Day 1 completion** | Subsequently created on Day 2 (student-reported) |
| D1-07 | Failed-login event simulation | **Not performed** | Day 3 planned |
| D1-08 | Sentinel/KQL telemetry investigation | **Not performed** | Days 4–5 planned, access-dependent |

The two screenshot files are kept as original user-supplied images retained in the private companion evidence bundle; selected images are reproduced in this public repository after privacy review (and redaction where noted). Review screenshots for sensitive content before publishing a public portfolio.

### Day 1 completion checklist

- [x] Learned the event → alert → triage → investigation → response/reporting workflow.
- [x] Chose the six-day Microsoft-focused curriculum and documented why Wazuh is deferred.
- [x] Reviewed intended isolation boundaries (setup **not** yet implemented).
- [x] Ran read-only commands and inspected five **actual** host System log records.
- [x] Examined detailed messages and recorded a bounded, evidence-based conclusion.
- [x] Received model answers to the analyst reasoning questions for comparison.
- [x] Student explicitly said **"day 1 complete"** on 14 October 2026.

**Completion date:** 2026-10-14.  
**Next day:** Day 2 — Isolated Windows VM, Windows security logging and Sysmon. **See Day 2 notes below; setup verified on 22 October 2026.**

---


---

# Day 2 — Isolated Windows VM, Windows Security Auditing and Sysmon

**Working date:** 22 October 2026  
**Status:** **COMPLETE — explicitly confirmed by student on 22 October 2026.** All planned technical objectives were completed, with verified outputs as specified below.  
**System:** Dedicated Windows 11 VM named `SOC-WIN11`, managed with VMware Workstation.  
**Evidence:** Genuine screenshots supplied by the student; see `evidence/day-02/` in companion ZIP. Configuration steps without screenshots are recorded as **student-reported**, not independently validated. This is a benign endpoint monitoring lab, not evidence of a detected intrusion or a Microsoft Sentinel deployment.

## Day 2 objectives and outcomes

- [x] Create an independent Windows 11 VM for SOC exercises (student-reported).
- [x] Configure UEFI / Secure Boot / virtual TPM, guest isolation, and disconnected network (student-reported; initial VMware configuration screen and TPM setup prompt provided).
- [x] Create a clean pre-telemetry VMware snapshot named `SOC-WIN11-Clean-Install` (student-reported).
- [x] Verify logon auditing for success and failure (screenshots).
- [x] Enable process creation auditing and verify `Success` (screenshot).
- [x] Enable the Windows built-in Sysmon optional feature and start the Sysmon service/driver (screenshots).
- [x] Generate one harmless Notepad process and retrieve a real Sysmon Event ID 1 (screenshot).
- [x] Diagnose and correct the Windows VM time-zone and system clock (screenshots).
- [x] Student explicitly confirmed **“Day 2 complete”** on 22 October 2026. Day 3 is not yet started.

## Architecture and safety configuration

```text
Personal Lenovo Legion / Windows 11 host
    |
    +-- VMware Workstation
           +-- SOC-WIN11 (Windows 11 guest)
                  - 6 GB RAM planned; 2 vCPUs planned; 80 GB virtual disk planned
                  - UEFI + Secure Boot + virtual TPM (user-reported enabled)
                  - VMware guest drag/drop + clipboard disabled (user-reported)
                  - Shared folders disabled (user-reported)
                  - VM NIC 'Connect at power on' disabled (user-reported)
                  - Clean baseline VMware snapshot (user-reported)
                  - Windows Security log + built-in Sysmon running
```

The planned memory/CPU/disk values come from the build instructions. An exported machine configuration proving those exact current allocations was not provided. The VM was installed from a Windows 11 x64 ISO. A disconnected virtual network adapter is appropriate for these local, harmless events. **Do not mistake a disconnected adapter for an absolute containment guarantee**; do not run malware as part of this six-day course.

### VM setup observations

1. Windows 11 installer ISO was acquired and attached (student-confirmed).
2. VMware's setup wizard required encryption for a virtual TPM. The user selected **encrypt only files needed to support vTPM**; a password was provided locally and is **not stored here**.
3. Initial firmware screenshot showed UEFI chosen but Secure Boot control disabled while TPM existed. After guided removal/re-addition of vTPM on the not-yet-installed VM, student reported Secure Boot enabled.
4. Windows 11 installation completed using offline setup; a dedicated local account for the SOC VM was created. Do not publish its actual computer name/account name unredacted.
5. Student reported host–guest isolation configured and clean snapshot created. **The snapshot was not independently exported or inspected.**

## Theory: What the logs mean

- Windows **Security** log: audit-driven records such as logon successes/failures and (when enabled) process creation.
- Event **4624**: successful logon under appropriate auditing and activity.
- Event **4625**: failed logon under appropriate auditing and activity.
- Event **4688**: process creation under appropriate auditing. Detailed arguments in 4688 may require an additional policy; Day 2 did not enable or verify that policy.
- **Sysmon Event ID 1**: process creation telemetry with metadata including executable path, command line, parent process, GUID and hashes, depending on config.
- **Parent process**: the executable that launched the observed process. Parent-child chains help explain execution behaviour, not necessarily malicious intent.
- **Service running vs data captured**: a started monitoring service does not prove telemetry is collected; an actual retrieved event is required.
- **Clock/time zones**: `Get-Date`/`TimeCreated` are rendered in local Windows time; Sysmon `UtcTime` is UTC. Reliable investigations require a correct system clock and explicit time-zone notation.

## Executed commands with purpose and actual outcome

All commands below were run in the dedicated `SOC-WIN11` guest in an administrative PowerShell session, based on submitted screenshots, except that `Start-Process` was performed as instructed and corroborated by the resulting Notepad event.

### A. Audit successful and failed logons

```powershell
auditpol /get /subcategory:"Logon"
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /get /subcategory:"Logon"
```

- `/get` reads the audit subcategory setting; `/set` changes that one subcategory.
- `/success:enable` enables success auditing; `/failure:enable` enables failure auditing.
- **Observed:** `Logon    Success and Failure` **already appeared before** the `/set` command. The command completed successfully and the subsequent check remained `Success and Failure`.
- **Important distinction:** this verified the *policy setting*, not a 4624/4625 event produced in today's lab. Real failed-logon testing belongs to Day 3.

**D2-05 — Logon auditing — Success and Failure verified**

![Logon auditing — Success and Failure verified](../evidence/day-02/D2-05_logon_audit_verified.png)

### B. Enable process creation auditing

```powershell
auditpol /get /subcategory:"Process Creation"
auditpol /set /subcategory:"Process Creation" /success:enable
auditpol /get /subcategory:"Process Creation"
```

- **Before:** `No Auditing`.
- **Configuration command:** `The command was successfully executed.`
- **After:** `Success`.
- This enables auditing for Windows Security event 4688 when qualifying process-creation activity occurs. The screenshot verifies the policy setting; a separate 4688 event was **not** supplied today.

**D2-06 — Process Creation auditing — before and after**

![Process Creation auditing — before and after](../evidence/day-02/D2-06_process_creation_audit.png)

### C. Check if Sysmon is present

```powershell
Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
Get-WindowsOptionalFeature -Online -FeatureName Sysmon
```

- `Get-Service` checked for existing service names; the original service check returned no matching service in the supplied output.
- `Get-WindowsOptionalFeature` checked the optional feature on the running local OS (`-Online` does **not** mean internet connectivity).
- **Observed:** `FeatureName : Sysmon`, `State : Disabled`.

### D. Enable and initialise built-in Sysmon

```powershell
Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
Get-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
Get-Service -Name "Sysmon"
```

- **Feature enabling output:** `Online : True`, `RestartNeeded : False`.
- **After:** `State : Enabled`.
- **Installation output:** `Sysmon installed.`, `SysmonDrv started.`, `Sysmon started.`
- **Service check:** `Status : Running`, `Name : Sysmon`.
- No separate downloadable Sysmon binary was required in this Windows build. A dedicated advanced XML filtering configuration has **not** been applied or verified yet; avoid claiming custom detection engineering at this stage.

**D2-08 — Built-in Sysmon optional feature — Enabled**

![Built-in Sysmon optional feature — Enabled](../evidence/day-02/D2-08_sysmon_feature_enabled.png)

**D2-09 — Sysmon installation and Running service**

![Sysmon installation and Running service](../evidence/day-02/D2-09_sysmon_service_running.png)

### E. Generate a harmless test process and query Sysmon

```powershell
Start-Process notepad.exe

Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

- `Start-Process` launches a benign process.
- `Get-WinEvent -FilterHashtable` selects events from the Sysmon Operational log with ID `1`; `-MaxEvents 5` limits the count; `Format-List` expands the message for review.

**Actual event observed (student screenshot):**

| Property | Observed value / interpretation |
|---|---|
| `Id` | `1` — Sysmon Process Create |
| `Image` | Windows packaged `...\Notepad\Notepad.exe` application path |
| `ProcessId` | `5504` |
| `CommandLine` | `"C:\WINDOWS\system32\notepad.exe"` |
| `ParentImage` | `C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe` |
| `ParentProcessId` | `9348` |
| `IntegrityLevel` | `High` — elevated process; not inherently suspicious |
| `Hashes` | `SHA256` present; full hash remains available in original evidence (redact sensitive context before publishing) |
| `UtcTime` | **`2026-10-22 20:24:03.348` as logged while guest clock was incorrect** |
| `TimeCreated` | Guest displayed **2026-10-22 13:24:03** in a Pacific time-zone setting |

**Analysis:** The event recorded a benign Notepad process launched by PowerShell, consistent with the student-initiated test. Event ID 1 confirms that the Sysmon telemetry pipeline is functioning. No malicious process, alert, SIEM ingestion or confirmed incident was demonstrated.

**Timestamp-quality warning:** The guest was originally configured to `Pacific Standard Time`, and its clock was subsequently shown to be wrong even after the zone was corrected. Thus the **original Sysmon event's absolute UTC timestamp is not reliable for external timeline correlation**. Keep it as proof of *process telemetry*, but do not portray it as an accurately timed investigation event. Generate fresh events after the Day 2 clock fix during Day 3.

**D2-10 — Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)**

![Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)](../evidence/day-02/D2-10_sysmon_event_1_notepad_redacted.png)

### F. Diagnose and correct time and timezone

```powershell
Get-TimeZone
Set-TimeZone -Id "GMT Standard Time"
Get-TimeZone
Get-Date
```

- Initially, Windows reported `Id : Pacific Standard Time` (the display label is not evidence the computer physically resided in that zone).
- After updating the zone to UK, the first `Get-Date` screenshot showed **21:29:32** local time while the user's UK-local time was approximately early afternoon. Correct zone alone did not fix the guest system clock.
- Student then manually adjusted the guest's date/time to match the host clock.
- Final screenshot showed `Id : GMT Standard Time` and `Get-Date : Thursday, October 22, 2026 1:33:01 PM`. This is consistent with UK local time for the session. The UK observes daylight saving time on this date; the base UTC offset shown by `Get-TimeZone` is not the operative seasonal offset.
- The final screenshot confirms corrected VM clock display, **not** NTP synchronization or long-term clock-drift validation. VMware guest time sync configuration was not independently checked.

**D2-13 — UK time zone and corrected VM clock display**

![UK time zone and corrected VM clock display](../evidence/day-02/D2-13_timezone_and_clock_corrected.png)

## Case D2-001 — Benign process creation telemetry

**Case type:** Configuration-validation exercise, **not** a security incident.  
**Source:** `SOC-WIN11` Sysmon Operational log, genuine VM-collected Event ID 1.  
**Hypothesis:** Launching Notepad from PowerShell should produce Sysmon process creation telemetry.  
**Procedure:** Run `Start-Process notepad.exe`; query Sysmon Operational for Event ID 1; inspect parent process and image.  
**Result:** Notepad process creation logged with PowerShell as the parent; hash/command line/process metadata visible.  
**Disposition:** Expected benign activity. Sysmon operational data collection validated.  
**Limitations:** Event occurred **before VM clock correction**; not a reliable absolute UTC timestamp. No malicious activity, alert generation, detector rule, Microsoft Sentinel query, or incident response action was observed.

## Day 2 evidence register

Source screenshots were user-provided and remain unaltered in the private evidence archive. The public repository contains a selected subset only; the Sysmon Event 1 screenshot has machine/account identifiers covered. Screenshots not included here remain referenced in the evidence register as private records. Some screenshot files show only intermediate states.

| ID | Evidence (public link or private archive) | What it proves |
|---|---|---|
| D2-01 | Private archive only: `D2-01_vmware_tpm_encryption_wizard.png` | VMware Windows 11 vTPM encryption prompt; **not proof of final TPM configuration** |
| D2-02 | Private archive only: `D2-02_firmware_control_locked_before_fix.png` | UEFI option and disabled Secure Boot control while TPM existed; **initial state only** |
| D2-03 | Private archive only: `D2-03_windows_setup_offline.png` | Installer asked for network, VM indicated disconnected Ethernet |
| D2-04 | Private archive only: `D2-04_logon_audit_initial.png` | Logon audit setting already `Success and Failure` |
| D2-05 | [D2-05_logon_audit_verified.png](../evidence/day-02/D2-05_logon_audit_verified.png) | Command succeeded, final setting `Success and Failure` |
| D2-06 | [D2-06_process_creation_audit.png](../evidence/day-02/D2-06_process_creation_audit.png) | Changed `No Auditing` to `Success` |
| D2-07 | Private archive only: `D2-07_sysmon_feature_disabled.png` | Built-in Sysmon feature present, initially disabled |
| D2-08 | [D2-08_sysmon_feature_enabled.png](../evidence/day-02/D2-08_sysmon_feature_enabled.png) | Built-in Sysmon feature enabled; no restart required |
| D2-09 | [D2-09_sysmon_service_running.png](../evidence/day-02/D2-09_sysmon_service_running.png) | Sysmon installed and service `Running` |
| D2-10 | [D2-10_sysmon_event_1_notepad_redacted.png](../evidence/day-02/D2-10_sysmon_event_1_notepad_redacted.png) | Genuine Sysmon Process Create event; **pre-clock-fix** |
| D2-11 | Private archive only: `D2-11_timezone_original.png` | Initial `Pacific Standard Time` setting |
| D2-12 | Private archive only: `D2-12_timezone_changed_clock_incorrect.png` | Time-zone adjusted to UK, but clock still incorrectly ahead |
| D2-13 | [D2-13_timezone_and_clock_corrected.png](../evidence/day-02/D2-13_timezone_and_clock_corrected.png) | Final UK time-zone and clock display |

**Student-reported, not screenshot-verified:** final Secure Boot enabled, TPM re-added, shared clipboard/drag-drop disabled, shared folders disabled, NIC disconnected at power-on, snapshot `SOC-WIN11-Clean-Install` created. No VM configuration export was supplied.

## Knowledge check with model answers

**Q1. Why is a running Sysmon service not enough to prove monitoring works?**  
**Model answer:** Running only shows the service is active. We need real events in the expected channel to confirm telemetry generation, storage and retrieval; the Notepad Event ID 1 validates that chain.

**Q2. What's the difference between Windows Security Event 4688 and Sysmon Event 1?**  
**Model answer:** Both can describe process creation. Sysmon typically adds richer metadata such as a process GUID, hashes, parent image and command line according to its configuration, whereas Windows event 4688's detail depends on the Windows audit policies.

**Q3. What does `ParentImage` tell a SOC analyst?**  
**Model answer:** It names the executable that started the observed process. Correlating parent/child behaviour helps reconstruct execution chains, but a parent-child relationship does not itself prove malicious intent.

**Q4. Why should timestamps from the first Event ID 1 be treated cautiously?**  
**Model answer:** The guest time zone and clock were not yet correct. The Sysmon event genuinely occurred, but its logged absolute time is not trustworthy for correlation with other machines. Recreate benign test events after the clock adjustment.

**Q5. What does “audit logon Success and Failure” prove?**  
**Model answer:** The audit policy is configured to record both outcomes when events occur. It does not prove failed-logon events were generated, parsed by a SIEM or investigated during this lesson.

**Participation distinction:** Student submitted execution screenshots; model answers above were authored for comparison, not claimed as the student's written responses.

## Day 2 outcome and next action

**Outcome:** Isolated Windows VM setup reported, Windows logging policies verified, Sysmon feature/service verified and genuine Notepad process telemetry observed. UK time-zone/guest clock corrected afterwards. The foundational endpoint-monitoring environment is ready for safe Day 3 testing, subject to student confirmation and optional checks of VMware integration/snapshot settings.

**Completion date:** 2026-10-22. Student explicitly confirmed **“Day 2 complete.”** Day 3 is **not yet started**. When requested, Day 3 will generate **new, correctly timed** benign Windows events, compare Security and Sysmon logs, and preserve real evidence. It must not reinterpret Day 2's pre-correction event as accurately time-synchronised evidence.

## Documentation standards for Days 2–6

Every completed day's section should contain: objectives; theory; each command and its purpose; safe procedural steps; expected versus actually observed results; configuration/version details; redacted evidence paths and times; troubleshooting; detection assumptions; lessons learned; user confirmation; next-day status. Distinguish endpoint-collected data from Microsoft demo data and from unexecuted queries.

## Change log

| Version | Date | Update |
|---|---|---|
| 0.1 | 2026-10-14 | Initial Wazuh-centric Day 1 course notes and lab design, prior to scope change. |
| 0.2 | 2026-10-14 | Revised to six lessons prioritising Windows, Sysmon, KQL and optional Sentinel. Wazuh removed from current build; read-only PowerShell exercise added. |
| 0.3 | 2026-10-14 | Day 1 student-confirmed complete. Recorded genuine Windows event output, case D1-001, answer key and evidence references. |
| 0.4 | 2026-10-22 | Added complete Day 2 technical walkthrough with genuine Sysmon process event, audit policy before/after, clock-quality limitation, evidence register and model answers. Awaiting explicit Day 2 completion confirmation. |
| 0.5 | 2026-10-22 | Student explicitly confirmed Day 2 complete. Updated the course progress tracker and Day 2 completion checklist; technical findings and original screenshots remain unchanged. Day 3 not started. |
