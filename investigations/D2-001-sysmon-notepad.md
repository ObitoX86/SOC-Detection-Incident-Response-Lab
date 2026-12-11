# D2-001 — Sysmon process telemetry validation

[All investigations](README.md) · [Project overview](../README.md) · [Evidence register](../evidence/README.md)

**Status:** Validated benign process-event collection, **not** threat detection.  
**Environment:** `SOC-WIN11` isolated Windows 11 guest in VMware Workstation.  

## Configuration and testing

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

I changed process creation auditing from **No Auditing** to **Success**, enabled the built-in Sysmon feature and verified that its service was **Running**. I retrieved a Sysmon Event ID 1 that captured `notepad.exe`, started by `powershell.exe`, with process and parent fields, a command line and SHA-256 hash field.

## Evidence

**D2-05 — Logon auditing — Success and Failure verified**

![Logon auditing — Success and Failure verified](../evidence/day-02/D2-05_logon_audit_verified.png)

**D2-06 — Process Creation auditing — before and after**

![Process Creation auditing — before and after](../evidence/day-02/D2-06_process_creation_audit.png)

**D2-08 — Built-in Sysmon optional feature — Enabled**

![Built-in Sysmon optional feature — Enabled](../evidence/day-02/D2-08_sysmon_feature_enabled.png)

**D2-09 — Sysmon installation and Running service**

![Sysmon installation and Running service](../evidence/day-02/D2-09_sysmon_service_running.png)

**D2-10 — Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)**

![Sysmon Event ID 1 — benign Notepad launch (identity redacted; pre-clock correction)](../evidence/day-02/D2-10_sysmon_event_1_notepad_redacted.png)

**D2-13 — UK time zone and corrected VM clock display**

![UK time zone and corrected VM clock display](../evidence/day-02/D2-13_timezone_and_clock_corrected.png)

## Limitations

- I deliberately launched Notepad, so I classified this as **expected benign activity**.
- The initial Sysmon record predates a VM clock correction. Its printed event time must not be used for accurate cross-host correlation.
- This evidence does not prove a detection rule was deployed or that Microsoft Sentinel or Defender was used.
- I configured guest isolation and Secure Boot, but I have not included an exported VM configuration to validate those settings.
