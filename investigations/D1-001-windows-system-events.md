# D1-001 — Baseline Windows System log triage

[All investigations](README.md) · [Project overview](../README.md) · [Evidence register](../evidence/README.md)

**Status:** Educational triage closed; **no incident established**.  
**Environment:** My personal Windows host (not the SOC VM).  
**Method:** Read-only `Get-WinEvent` query, five recent System channel records.

## Commands I used

```powershell
Get-WinEvent -LogName System -MaxEvents 5 |
    Select-Object TimeCreated, Id, ProviderName, LevelDisplayName

Get-WinEvent -LogName System -MaxEvents 5 |
    Format-List TimeCreated, Id, ProviderName, LevelDisplayName, Message
```

## What I found

- Event 9007 (`nhi`, Information), twice: driver entered RTD3.
- Event 9008 (`nhi`, Information), once: driver exited RTD3.
- Event 0 (`hcmon`, Warning), twice: USB monitoring component reported unrecognised drivers `\Driver\PnpManager` and `\Driver\nssvpd`.

I found no evidence in these records of an attacker, a security alert, an infection or an unauthorised logon. A Windows Warning severity is not a threat verdict.

## Evidence

**D1-03 — Windows System log — five recent events**

![Windows System log — five recent events](../evidence/day-01/D1-03_system_event_summary.png)

**D1-04 — Windows System log — expanded driver messages**

![Windows System log — expanded driver messages](../evidence/day-01/D1-04_system_event_details.png)

## Limitation
I only examined five System log records from the host. This limited review cannot establish an all-clear for the rest of the machine or the network.
