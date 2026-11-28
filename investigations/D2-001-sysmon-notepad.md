# D2-001 — Sysmon process telemetry validation

**Status:** Validated benign process-event collection, **not** threat detection.  
**Environment:** `SOC-WIN11` isolated Windows 11 guest in VMware Workstation.  
**Observed on:** 22 October 2026.

## Verified steps

```powershell
auditpol /get /subcategory:"Logon"
auditpol /set /subcategory:"Logon" /success:enable /failure:enable

auditpol /get /subcategory:"Process Creation"
auditpol /set /subcategory:"Process Creation" /success:enable

Enable-WindowsOptionalFeature -Online -FeatureName Sysmon
sysmon -i
Get-Service -Name "Sysmon"

Start-Process notepad.exe
Get-WinEvent -FilterHashtable @{
    LogName = "Microsoft-Windows-Sysmon/Operational"
    Id = 1
} -MaxEvents 5 | Format-List TimeCreated, Id, Message
```

The screenshots show process creation auditing moved from **No Auditing** to **Success**, the Sysmon optional feature became **Enabled**, and the Sysmon service was **Running**. A genuine Sysmon Event ID 1 captured `notepad.exe`, started by `powershell.exe`, with process and parent fields, a command line and SHA-256 hash field.

## Evidence

- [Logon audit verification](../evidence/day-02/D2-05_logon_audit_verified.png)
- [Process Creation audit before/after](../evidence/day-02/D2-06_process_creation_audit.png)
- [Built-in Sysmon feature enabled](../evidence/day-02/D2-08_sysmon_feature_enabled.png)
- [Sysmon service running](../evidence/day-02/D2-09_sysmon_service_running.png)
- [Event ID 1 with local account/machine strings redacted](../evidence/day-02/D2-10_sysmon_event_1_notepad_redacted.png)
- [Final UK time zone and clock display](../evidence/day-02/D2-13_timezone_and_clock_corrected.png)

## Limitations

- Notepad was deliberately launched by the learner and should be classified as **expected benign activity**.
- The initial Sysmon record predates a VM clock correction. Its printed event time must not be used for accurate cross-host correlation.
- This evidence does not prove a detection rule was deployed or that Microsoft Sentinel or Defender was used.
- Isolation settings and Secure Boot state were reported by the learner but not independently validated by an exported VM configuration.
