# SOC Detection & Incident Response Lab — Master Notebook

[Project overview](../README.md) · [Investigation reports](../investigations/README.md) · [Evidence register](../evidence/README.md) · [Query library](../queries/README.md)

**Project:** Independent UK-focused SOC learning course and portfolio project  
**Programme:** MSc Computer Science and Cyber Security, University of Hull  
**Status:** Days 1–4 complete. Day 5 partially completed and paused; Day 6 planned.  
**Version:** 0.8  
**Scope:** Independent of the university's team project

> **Evidence integrity:** I keep examples, sample datasets and unexecuted commands separate from my lab results. I document the source and limitations of my observations and keep sensitive identifiers and raw private logs out of the public repository.

---

## Project direction and platform decision

My goal is to build practical SOC skills for junior security analyst roles in the UK. I completed my original Windows telemetry and KQL learning path. I deployed Sentinel but could not verify log ingestion, so I decided to pause cloud detection testing and use Wazuh as the primary SIEM. I will retain my KQL queries and technical cloud evidence separately.

**Selected path:** Windows Security Logs and Sysmon → local event investigations → KQL on Microsoft sample data → partial Sentinel deployment → planned Wazuh agent, manager, indexer and dashboard → tested detection rules → alert investigations and final report.

See the [planned Wazuh architecture](../docs/wazuh-architecture.md). Day 1–4 notes below retain the original learning context.

## Revised ten-lesson roadmap

| Day | Lesson | Status |
|---|---|---|
| 1 | SOC fundamentals and bounded host event review | **Completed** |
| 2 | Windows VM, audit policy and Sysmon validation | **Completed** |
| 3 | Authentication and process investigation | **Completed** |
| 4 | KQL authentication analysis on Microsoft sample data | **Completed** |
| 5 | Sentinel deployment and ingestion troubleshooting | **Partial — paused** |
| 6 | Wazuh deployment and Windows agent integration | Planned |
| 7 | Custom detection engineering and rule validation | Planned |
| 8 | Controlled security event simulations | Planned |
| 9 | Threat hunting and incident response | Planned |
| 10 | Final investigation and portfolio documentation | Planned |

I keep planned work separate from completed work. I will review Azure cleanup before starting Day 6.

---

# Day 1 — SOC Fundamentals and Lab Planning

**Status:** Completed.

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

### My lab hardware

My host is a Lenovo Legion with Windows 11, a 13th-generation Intel Core i9, 32 GB DDR5, an RTX 4090 laptop GPU and approximately 500 GB SSD capacity. I have not recorded available SSD space or a separate virtualisation capacity check.

### Day 1 practical exercise — completed on actual Windows host

**Evidence classification:** My screenshots show a read-only query of my Windows 11 **host's System log**. These are **not** isolated lab-VM events, not simulated attack events, and not SIEM/Sentinel detections.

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
| `TimeCreated` | Time recorded by my Windows host. |
| `Id` | Provider-specific event identifier; ID `0` alone does not mean a threat. |
| `ProviderName` | Provider/component that logged the record. |
| `LevelDisplayName` | Windows severity label (e.g., Information or Warning); severity alone is not a security verdict. |
| `Message` | Provider's human-readable event description; key context for triage. |

**Results from my screenshots (newest records first):**

| Event ID | Provider | Level | Message summary |
|---:|---|---|---|
| 9007 | `nhi` | Information | Driver entered RTD3; connected devices expected to generate disconnect events. |
| 9008 | `nhi` | Information | Driver exited RTD3; connected devices expected to generate connect events. |
| 0 | `hcmon` | Warning | `Detected unrecognized USB driver (\Driver\PnpManager).` |
| 0 | `hcmon` | Warning | `Detected unrecognized USB driver (\Driver\nssvpd).` |
| 9007 | `nhi` | Information | Driver entered RTD3; connected devices expected to generate disconnect events. |

**Observation:** Three informational `nhi` entries and two `hcmon` warnings appeared. The screenshots support these values; they do **not** establish what application, peripheral, or specific driver state caused each record.

### Day 1 mini-investigation — Case D1-001

**Case title:** Windows System log triage: device-power events and USB-monitor warnings  
**Source:** Personal Windows 11 host (outside isolated SOC lab)  
**Trigger:** Educational inspection of five latest System log entries; **no detection engine generated an alert**.  
**Actions taken:** I ran read-only PowerShell queries and inspected provider names, IDs, severity and expanded messages. I did not change any settings.

**Interpretation and reasoning:**

1. `nhi` messages refer to driver transitions into and out of **RTD3 (Runtime D3)**, a device low-power state. These records are *consistent* with routine power-state management; I did not confirm the exact hardware from the event messages alone.
2. `hcmon` is commonly associated with VMware USB-monitoring components. Its messages report unrecognized USB drivers `\Driver\PnpManager` and `\Driver\nssvpd`. The screenshots alone do not identify these drivers as malicious or prove an interoperability fault.
3. Some records share a timestamp, but temporal coincidence does **not** prove causation between power-state transitions and the USB-monitor warnings.
4. **Security decision:** The five records do not provide evidence of an attack or justify declaring a security incident. They also cannot establish the absence of threats elsewhere. Follow-up on the warnings would be operational troubleshooting **if** there are relevant USB/VM problems.

**Disposition:** Educational triage closed: *no security incident established from the inspected evidence*. I did not classify this as a SIEM false positive because no SIEM detection took place. No attacker, source IP, affected account or malicious process was observed or asserted.

### Reference questions and explanations

**Q1. Would eight failed login attempts within three minutes automatically prove an attack?**  
**Explanation:** No. They may indicate password guessing, but also user error or a stale saved password. Context and correlation are needed. This is a **hypothetical scenario**, **not** something observed in my Day 1 System log.

**Q2. What evidence would help investigate repeated authentication failures?**  
**Explanation:** Account identity and privileges, source system/address if logged, timestamps, whether failures occurred for other accounts, subsequent successful logins, known administrative activity and potential legitimate causes.

**Q3. What distinguishes an event, alert and incident?**  
**Explanation:** Event = recorded activity; alert = rule/analytics-driven signal worth triage; incident = situation assessed against security-response criteria and requiring a response. Not all events produce alerts, and alerts are not automatically incidents.

**Q4. Why shouldn't the two `hcmon` warnings be called a cyberattack?**  
**Explanation:** They describe unrecognized drivers but give no evidence of unauthorized access, attacker behaviour or compromise. A Warning severity is not a threat attribution.

These are reference explanations for revision; the lab findings are documented separately.

### Day 1 evidence register

| Evidence ID | Item | Status | Reproducibility / limitation |
|---|---|---|---|
| D1-01 | Course scope, six-lesson plan and platform decision | Documented design decision | Not an implemented system |
| D1-02 | Host specification: 13th-gen i9, 32 GB DDR5, ~500 GB SSD | My hardware specification | Not independently benchmarked; free SSD capacity not confirmed |
| D1-03 | Screenshot of `Get-WinEvent ... | Select-Object ...` output | **My captured output** | [D1-03_system_event_summary.png](../evidence/day-01/D1-03_system_event_summary.png) |
| D1-04 | Screenshot of `Get-WinEvent ... | Format-List ... Message` output | **My captured output** | [D1-04_system_event_details.png](../evidence/day-01/D1-04_system_event_details.png) |
| D1-05 | Case D1-001 analysis and findings | Documented interpretation of D1-03/D1-04 | Limited to five System events |
| D1-06 | Isolated Windows test VM | **Not yet created at Day 1 completion** | Subsequently created on Day 2 (not separately screenshot-verified) |
| D1-07 | Failed-login event simulation | **Not performed** | Day 3 planned |
| D1-08 | Sentinel/KQL telemetry investigation | **Not performed** | Days 4–5 planned, access-dependent |

I keep the original screenshots in my private archive and publish selected copies after checking them for sensitive information.

### Day 1 completion checklist

- [x] Learned the event → alert → triage → investigation → response/reporting workflow.
- [x] Chose the six-day Microsoft-focused curriculum and documented why Wazuh is deferred.
- [x] Reviewed intended isolation boundaries (setup **not** yet implemented).
- [x] Ran read-only commands and inspected five **actual** host System log records.
- [x] Examined detailed messages and recorded a bounded, evidence-based conclusion.
- [x] Reviewed the analyst reasoning questions and reference explanations.

**Next:** Day 2 — Isolated Windows VM, Windows security logging and Sysmon.

---


---

# Day 2 — Isolated Windows VM, Windows Security Auditing and Sysmon

**Status:** Completed. I finished the planned technical objectives and recorded the results below.  
**System:** Dedicated Windows 11 VM named `SOC-WIN11`, managed with VMware Workstation.  
**Evidence:** My screenshots are in `evidence/day-02/`; setup details without a screenshot or configuration export are noted separately. This is a benign endpoint monitoring lab, not evidence of a detected intrusion or a Microsoft Sentinel deployment.

## Day 2 objectives and outcomes

- [x] Create an independent Windows 11 VM for SOC exercises (not separately screenshot-verified).
- [x] Configure UEFI / Secure Boot / virtual TPM, guest isolation, and disconnected network (initial VMware configuration and TPM prompt captured).
- [x] Create a clean pre-telemetry VMware snapshot named `SOC-WIN11-Clean-Install` (not separately screenshot-verified).
- [x] Verify logon auditing for success and failure (screenshots).
- [x] Enable process creation auditing and verify `Success` (screenshot).
- [x] Enable the Windows built-in Sysmon optional feature and start the Sysmon service/driver (screenshots).
- [x] Generate one harmless Notepad process and retrieve a real Sysmon Event ID 1 (screenshot).
- [x] Diagnose and correct the Windows VM time-zone and system clock (screenshots).

## Architecture and safety configuration

```text
Personal Lenovo Legion / Windows 11 host
    |
    +-- VMware Workstation
           +-- SOC-WIN11 (Windows 11 guest)
                  - 6 GB RAM planned; 2 vCPUs planned; 80 GB virtual disk planned
                  - UEFI + Secure Boot + virtual TPM (configured; no export)
                  - VMware guest drag/drop + clipboard disabled (configured; no export)
                  - Shared folders disabled (configured; no export)
                  - VM NIC 'Connect at power on' disabled (configured; no export)
                  - Clean baseline VMware snapshot (configured; no export)
                  - Windows Security log + built-in Sysmon running
```

The memory, CPU and disk values are my planned allocations. I have not included a configuration export confirming them. The VM was installed from a Windows 11 x64 ISO. A disconnected virtual network adapter is appropriate for these local, harmless events. **Do not mistake a disconnected adapter for an absolute containment guarantee**; do not run malware as part of this six-day course.

### VM setup observations

1. I obtained and attached the Windows 11 installer ISO.
2. VMware's setup wizard required encryption for a virtual TPM. I selected **encrypt only files needed to support vTPM**; a password was provided locally and is **not stored here**.
3. Initial firmware screenshot showed UEFI chosen but Secure Boot control disabled while TPM existed. I removed and re-added the vTPM before installation and enabled Secure Boot.
4. I installed Windows 11 offline and created a dedicated local account for the SOC VM. I keep identifying machine and account details out of public evidence.
5. I configured host–guest isolation and created a clean snapshot. I have not included a snapshot export.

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

I ran the commands below in an administrative PowerShell session in `SOC-WIN11`. The resulting Notepad event corroborates my `Start-Process` test.

### A. Audit successful and failed logons

```powershell
auditpol /get /subcategory:"Logon"
auditpol /set /subcategory:"Logon" /success:enable /failure:enable
auditpol /get /subcategory:"Logon"
```

- `/get` reads the audit subcategory setting; `/set` changes that one subcategory.
- `/success:enable` enables success auditing; `/failure:enable` enables failure auditing.
- **Observed:** `Logon    Success and Failure` **already appeared before** the `/set` command. The command completed successfully and the subsequent check remained `Success and Failure`.
- **Important distinction:** this verified the *policy setting*, not a generated 4624/4625 event in this exercise. Real failed-logon testing belongs to Day 3.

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
- This enables auditing for Windows Security event 4688 when qualifying process-creation activity occurs. The screenshot verifies the policy setting; I did not capture a separate 4688 event here.

**D2-06 — Process Creation auditing — before and after**

![Process Creation auditing — before and after](../evidence/day-02/D2-06_process_creation_audit.png)

### C. Check if Sysmon is present

```powershell
Get-Service -Name "Sysmon*" -ErrorAction SilentlyContinue
Get-WindowsOptionalFeature -Online -FeatureName Sysmon
```

- `Get-Service` checked for existing service names; the original service check returned no matching service in my output.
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
- No separate downloadable Sysmon binary was required in this Windows build. A dedicated advanced XML filtering configuration has **not** been applied or verified yet; I have not implemented custom detection engineering at this stage.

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

**Event I captured:**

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

**Analysis:** The event recorded a benign Notepad process launched by PowerShell, consistent with my test. Event ID 1 confirms that the Sysmon telemetry pipeline is functioning. No malicious process, alert, SIEM ingestion or confirmed incident was demonstrated.

**Timestamp-quality warning:** The guest was originally configured to `Pacific Standard Time`, and its clock was subsequently shown to be wrong even after the zone was corrected. Thus the **original Sysmon event's absolute UTC timestamp is not reliable for external timeline correlation**. I use it as proof of process telemetry, not as a reliable absolute timestamp. I generated fresh events after correcting the clock in Day 3.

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
- After changing the time zone to the UK setting, I found that the guest clock still did not match my host.
- I manually adjusted the guest clock to match the host.
- My final screenshot shows `GMT Standard Time` and the corrected clock display. The displayed base UTC offset does not necessarily equal the seasonal offset during daylight saving.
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

I keep the unmodified originals in my private evidence archive. The public repository contains a selected subset only; the Sysmon Event 1 screenshot has machine/account identifiers covered. Screenshots not included here remain referenced in the evidence register as private records. Some screenshot files show only intermediate states.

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

**Settings I configured without a final configuration export:** final Secure Boot enabled, TPM re-added, shared clipboard/drag-drop disabled, shared folders disabled, NIC disconnected at power-on, snapshot `SOC-WIN11-Clean-Install` created. I have not included a VM configuration export.

## Reference questions and explanations

**Q1. Why is a running Sysmon service not enough to prove monitoring works?**  
**Explanation:** Running only shows the service is active. We need real events in the expected channel to confirm telemetry generation, storage and retrieval; the Notepad Event ID 1 validates that chain.

**Q2. What's the difference between Windows Security Event 4688 and Sysmon Event 1?**  
**Explanation:** Both can describe process creation. Sysmon typically adds richer metadata such as a process GUID, hashes, parent image and command line according to its configuration, whereas Windows event 4688's detail depends on the Windows audit policies.

**Q3. What does `ParentImage` tell a SOC analyst?**  
**Explanation:** It names the executable that started the observed process. Correlating parent/child behaviour helps reconstruct execution chains, but a parent-child relationship does not itself prove malicious intent.

**Q4. Why should timestamps from the first Event ID 1 be treated cautiously?**  
**Explanation:** The guest time zone and clock were not yet correct. The Sysmon event genuinely occurred, but its logged absolute time is not trustworthy for correlation with other machines. Recreate benign test events after the clock adjustment.

**Q5. What does “audit logon Success and Failure” prove?**  
**Explanation:** The audit policy is configured to record both outcomes when events occur. It does not prove failed-logon events were generated, parsed by a SIEM or investigated during this lesson.

These explanations are revision notes, separate from my recorded results.

## Day 2 outcome and next action

**Outcome:** I set up the Windows VM, verified the auditing policies and Sysmon service, captured Notepad process telemetry and corrected the guest clock. The endpoint is ready for controlled local tests.

Day 3 is documented below. The original Day 2 event is still subject to the clock-quality limitation.

# Day 3 — Security Event Generation & Investigation

**Status:** Completed.  
**Case:** D3-001 — local authentication and endpoint activity, authorised simulation.  
**Scope:** Dedicated SOC-WIN11 Windows 11 VMware guest; no real attacker, no automated SIEM alert, no confirmed compromise. All event records below were actually collected in the lab. Original screenshots remain separate; public copies selectively obscure local identifiers or crop the Event Viewer dialog.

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

**Limitations:** The cmd.exe test is unverified; Windows 4688 appears in the Event Viewer list but no specific test-process 4688 was correlated. No alert rule, Sentinel ingestion, KQL query or real compromise was tested. I did not revalidate VM isolation settings during this investigation. The recorded activities are distinct sessions, not a continuous attack. No host-wide all-clear is inferred.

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

**Outcome:** I completed all seven steps. The following lesson covers my KQL practice.

---

# Day 4 — KQL for SOC Analysts

**Status:** Completed.  
**Environment:** Azure Data Explorer public help cluster, SecurityLogs database. I executed queries on Microsoft's historical practice data, not my Windows VM telemetry or live Sentinel alerts.

## Step 1 — Environment

```kusto
StormEvents
| take 5
```

I returned five weather sample records to verify the environment. The pipe passes results to the next operator; take caps rows without guaranteeing order. Ordinary queries do not modify the underlying records.

**Five StormEvents rows**

![Five StormEvents rows](../evidence/day-04/D4-01_environment.png)

## Step 2 — Schema and filtering

```kusto
.show tables
```

I found eight tables: AuthenticationEvents, Email, Employees, FileCreationEvents, OutboundBrowsing, PassiveDns, ProcessEvents and InboundBrowsing.

**Eight SecurityLogs tables**

![Eight SecurityLogs tables](../evidence/day-04/D4-02_tables.png)

```kusto
AuthenticationEvents
| take 5
```

I observed Successful Login and Failed Login values.

**Five sample authentication records**

![Five sample authentication records](../evidence/day-04/D4-03_authentication_sample_redacted.png)

```kusto
AuthenticationEvents
| getschema
```

All seven fields are strings: timestamp, hostname, src_ip, user_agent, username, result and password_hash. I inspected the schema rather than assuming Windows EventID or Logon ID fields exist.

**Seven string columns**

![Seven string columns](../evidence/day-04/D4-04_schema.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| take 10
```

Where filters rows and == is case-sensitive equality. Ten failed-login records returned.

**Ten failed logins**

![Ten failed logins](../evidence/day-04/D4-05_failed_logins_redacted.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
    and hostname == "MAIL-SERVER01"
| take 10
```

And requires both conditions. The same ten visible records appeared; this does not establish that every failure targets MAIL-SERVER01.

**Ten failures on MAIL-SERVER01**

![Ten failures on MAIL-SERVER01](../evidence/day-04/D4-06_host_filter_redacted.png)

## Step 3 — Projection, conversion and sorting

```kusto
AuthenticationEvents
| where result == "Failed Login"
| project timestamp, username, src_ip, hostname, result
| take 10
```

Project selects and orders fields. I removed user_agent and password_hash from the output.

**Five projected fields**

![Five projected fields](../evidence/day-04/D4-07_project.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| project EventTime, username, src_ip, hostname, result
| take 10
```

Extend creates a calculated column; todatetime converts strings to datetime. The displayed conversions succeeded.

**Timestamp conversion**

![Timestamp conversion](../evidence/day-04/D4-08_convert_timestamp.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| project EventTime, username, src_ip, hostname, result
| sort by EventTime desc
| take 10
```

isnotnull excludes unsuccessful conversions, and desc orders newest first. Sorting before take selects the latest qualifying records, not an arbitrary ten. I observed 88.150.11.111 in failures for two accounts; this is a lead, not proof of attack.

**Ten latest failures**

![Ten latest failures](../evidence/day-04/D4-09_sort.png)

## Step 4 — Aggregation

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count()
```

Summarize aggregates rows; count counts them. I found 2,177 failed rows.

**2,177 failed records**

![2,177 failed records](../evidence/day-04/D4-10_total_failures.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count() by username
| sort by FailedAttempts desc
| take 10
```

Grouping by account yielded jadenman (22), rocampbell (21), docannon (20), mihanson (18), kebrashear (16), kecasas, mesmith and taturpin (15 each), mastephens (14) and kefountain (13).

**Counts by user**

![Counts by user](../evidence/day-04/D4-11_group_by_user.png)

```kusto
AuthenticationEvents
| where result == "Failed Login"
| summarize FailedAttempts = count() by src_ip
| sort by FailedAttempts desc
| take 10
```

The highest count by IP was 10 (88.150.11.111). Three other IPs had six failures each. These are dataset-wide totals, not evidence of compromise.

**Counts by IP**

![Counts by IP](../evidence/day-04/D4-12_group_by_source.png)

## Step 5 — Threshold-based hunting

### Password guessing analogue — T1110.001

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| summarize FailedAttempts = count()
    by username, src_ip, hostname, bin(EventTime, 1h)
| where FailedAttempts >= 3
| sort by FailedAttempts desc
```

I grouped by username, source IP, hostname and fixed hourly window. Bin rounds down to the bucket start. Three failures is an educational threshold, not a production recommendation. Seven groups matched, all targeting MAIL-SERVER01.

| Account | Source IP | Failures |
|---|---|---:|
| magonzales | 143.168.74.70 | 4 |
| stfleming | 199.193.110.78 | 3 |
| anservoss | 192.168.2.132 | 3 |
| baelliott | 192.168.1.154 | 3 |
| eddavis | 192.168.2.209 | 3 |
| damickolick | 192.168.0.172 | 3 |
| labrown | 192.168.2.5 | 3 |

**Seven repeated-failure groups**

![Seven repeated-failure groups](../evidence/day-04/D4-13_password_guessing.png)

### Password spraying analogue — T1110.003

```kusto
AuthenticationEvents
| where result == "Failed Login"
| extend EventTime = todatetime(timestamp)
| where isnotnull(EventTime)
| summarize FailedAttempts = count(),
    TargetedUsers = dcount(username)
    by src_ip, hostname, bin(EventTime, 1h)
| where TargetedUsers >= 3
| sort by TargetedUsers desc
```

dcount estimates distinct usernames, unlike count which counts every row. No source/host/hour group met the three-user threshold. I preserved the empty result. This condition does not establish use of the same password or prove spraying was absent. Fixed bins can miss boundary-spanning events; distributed sources can evade grouping. Neither query has ground-truth validation or measured false-positive rates.

**Zero multi-account groups**

![Zero multi-account groups](../evidence/day-04/D4-14_password_spraying_empty.png)

## Step 6 — Correlation

```kusto
let FailedLogins = AuthenticationEvents
| where result == "Failed Login"
| extend FailureTime = todatetime(timestamp)
| project username, src_ip, hostname, FailureTime;
let SuccessfulLogins = AuthenticationEvents
| where result == "Successful Login"
| extend SuccessTime = todatetime(timestamp)
| project username, src_ip, hostname, SuccessTime;
FailedLogins
| join kind=inner (SuccessfulLogins) on username, src_ip, hostname
| where SuccessTime > FailureTime
    and SuccessTime <= FailureTime + 10m
| summarize FailedAttempts = count(),
    FirstFailure = min(FailureTime),
    LastFailure = max(FailureTime)
    by username, src_ip, hostname, SuccessTime
| sort by FailedAttempts desc
| take 10
```

Let defines named expressions. Inner join matches records on username, src_ip and hostname. The predicate requires a successful login strictly after a failure and within ten minutes; min and max capture the earliest and latest matched failures. I returned ten displayed groups, each with two matching failure records and a later success, all on MAIL-SERVER01.

| Account | Source IP | Matched failures |
|---|---|---:|
| pespain | 168.208.129.148 | 2 |
| chcaron | 192.168.3.209 | 2 |
| rosmallwood | 192.168.2.104 | 2 |
| nemenges | 147.151.124.112 | 2 |
| mamiller | 192.168.1.166 | 2 |
| liholbert | 142.223.144.43 | 2 |
| kymoore | 192.168.1.96 | 2 |
| jakindle | 192.168.2.188 | 2 |
| gaklingensmith | 192.168.1.235 | 2 |
| ramcmillian | 192.168.1.44 | 2 |

**Ten displayed correlation groups**

![Ten displayed correlation groups](../evidence/day-04/D4-15_failure_to_success_join.png)

This is a triage lead, not proof of compromise. A failure may join to multiple successes; duplicate records can inflate matched-pair counts. The query is capped at ten groups, not a total count; tied ordering may vary. No unique session identifier is available, unlike my Day 3 correlation.

## Step 7 — Findings

| Metric | Observed |
|---|---:|
| Failed authentication rows | 2,177 |
| Maximum failures per username | 22 |
| Maximum failures per IP | 10 |
| Repeated-failure groups | 7 |
| Multi-account groups | 0 |
| Failure-to-success groups displayed | 10 |

I tested KQL queries, not attacks or deployed SIEM rules. Sample usernames and IPs are not identified as actual attackers. No live detection, production accuracy or compromise has been verified. Public screenshots are resized and colour-quantised, with account headers and password hash values obscured where applicable. Original screenshots remain separate.

## Reference questions and answers

| Question | Reference answer |
|---|---|
| Where vs take? | Filter by condition vs cap rows. |
| .show tables vs getschema? | List tables vs inspect columns/types. |
| And vs or? | Both conditions vs at least one. |
| Project vs extend? | Select columns vs add calculated columns. |
| Why convert timestamps? | Temporal comparisons, sorting and time windows. |
| Why sort before take? | Select latest qualifying rows rather than arbitrary rows. |
| Summarize vs project? | Aggregate records vs choose individual columns. |
| Count vs dcount? | Count rows vs estimate distinct values. |
| Why use time bins? | Separate concentrated activity from long-term totals. |
| Does zero matches prove no attacks? | No; thresholds and data coverage limit results. |
| Why join on multiple keys? | Reduce unrelated correlations. |
| Why require success after failure? | Preserve event chronology. |
| Does correlation prove compromise? | No; benign mistakes can produce the same pattern. |

These are study references, not a record of answers I submitted.

**Outcome:** Day 4 complete. Day 5 began with Sentinel deployment; the outcome is recorded below.


---

# Day 5 — Microsoft Sentinel deployment and ingestion troubleshooting

**Status:** Partially completed; cloud detection testing paused.  
**Scope:** My dedicated Azure lab workspace. I did not connect my Windows VM to Azure.

## 1. Deployment

I created a resource group called `rg-soc-lab` and a Log Analytics workspace called `law-soc-lab`. My first attempt to deploy the workspace in UK South was rejected by an Azure regional policy (`RequestDisallowedByAzure`). I checked the allowed regions and deployed the workspace in Italy North instead. I kept the existing resource group and did not change the region restriction.

**D5-01 — Log Analytics workspace created**

![Log Analytics workspace created](../evidence/day-05/D5-01_workspace_created.png)

I added Microsoft Sentinel to the workspace and installed the Windows Security Events and Azure Activity solutions from Content Hub. Installing a solution makes its connectors and templates available; it does not establish that telemetry is being collected or that analytics rules are running.

**D5-02 — Sentinel selected workspace**

![Sentinel selected workspace](../evidence/day-05/D5-02_sentinel_workspace.png)

I configured a small daily ingestion cap as a safeguard. A cap is not an exact spending limit and does not guarantee that every charge is prevented.

## 2. Telemetry collection approach

My original plan was to forward Windows Security and Sysmon events from the isolated Windows guest. I did not install an Azure agent on that guest. The proposed Logs Ingestion API alternative was also blocked at the Entra portal access check (401), so I did not register an application or transfer endpoint logs.

I tried a cloud-only source instead: Azure Activity Logs. I configured `diag-soc-activity` on my student subscription to forward the Administrative category to `law-soc-lab`. I verified the saved destination and category. This was subscription-level logging, not an endpoint collector.

## 3. Source and destination checks

I changed a tag on my lab resource group to generate a harmless management operation. The source Activity Log recorded a successful Write tags operation.

**D5-03 — Successful Write tags operation**

![Successful Write tags operation](../evidence/day-05/D5-03_source_event.png)

I then checked the `AzureActivity` table using KQL. My filtered resource-group query returned no rows. To rule out a restrictive resource-group filter, I counted all records in the workspace within a broader query window.

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| count
```

The result was zero. I extended the window to include the original test:

```kusto
AzureActivity
| where TimeGenerated > ago(7d)
| count
```

**D5-04 — Seven-day AzureActivity count of zero**

![Seven-day AzureActivity count of zero](../evidence/day-05/D5-04_ingestion_zero.png)

This also returned zero. I checked and recreated the diagnostic setting, then tested again. The connector itself showed Not connected, with no last log received.

**D5-05 — Azure Activity connector not connected**

![Azure Activity connector not connected](../evidence/day-05/D5-05_connector_status.png)

The [query file](../queries/07-azure-activity-ingestion-checks.kql) contains the executed diagnostic queries. An empty result is not evidence that there were no security events.

## 4. Policy troubleshooting

I tried the Azure Activity connector's built-in Azure Policy workflow using my lab subscription and workspace. The `SOC-Lab-Azure-Activity` assignment and managed identity role assignments succeeded. Remediation task creation failed with a missing `Microsoft.PolicyInsights` registration error. I subsequently observed that the provider was Registered.

The assignment's compliance state was Not started, with zero evaluated resources and no remediation task. The displayed compliance percentage therefore did not demonstrate successful policy evaluation or log delivery. I did not verify any successful remediation.

I could not establish the root cause of the original ingestion failure. The remediation error is a separate confirmed blocker, not proof of the original cause.

## 5. Outcome and limitations

| Check | Result |
|---|---|
| Workspace deployment | Verified |
| Sentinel enabled | Verified |
| Azure Activity diagnostic configuration saved | Verified |
| Source administrative event | Verified |
| AzureActivity query | Executed; zero rows in the tested windows |
| Connector status | Not connected |
| Policy assignment and roles | Created |
| Policy remediation | Failed; no successful remediation verified |
| Windows/Sysmon cloud ingestion | Not implemented |
| Custom Sentinel detection, alert or incident | Not tested |

I decided to pause the cloud investigation and make Wazuh the main SIEM for the next phase. I want to practise continuous Windows monitoring, detection engineering and incident investigation in a local environment I control. My KQL work remains separate, and this case records the Azure deployment and troubleshooting rather than claiming a successful Sentinel detection.

The Azure resources, diagnostic setting and policy assignment still need a scoped cleanup review. No cleanup has been verified. See the [planned architecture](../docs/wazuh-architecture.md).

The embedded images are cropped monochrome copies of my screenshots, with account and subscription identifiers omitted. The original screenshots are kept separately.

---

## Documentation standards

I record the commands I use, what they do, the results I actually observe, troubleshooting, evidence references and limitations. I keep sample data and planned work separate from verified lab results.
