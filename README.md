# SOC Detection & Incident Response Lab

Independent cybersecurity portfolio project focused on Windows telemetry, security investigations, KQL and SIEM detection engineering.

![Project status](https://img.shields.io/badge/Status-In%20progress-blue) ![Platform](https://img.shields.io/badge/Endpoint-Windows%2011-0078D4) ![SIEM](https://img.shields.io/badge/Wazuh-Planned-lightgrey)

[Investigations](investigations/README.md) · [KQL queries](queries/README.md) · [Evidence](evidence/README.md) · [Architecture](docs/wazuh-architecture.md) · [Roadmap](docs/roadmap.md)

## Project overview

I'm building this lab to develop practical SOC skills: collecting endpoint logs, identifying suspicious patterns, correlating events and documenting investigation findings. I use a dedicated Windows VM for controlled tests and keep Microsoft practice data separate from my own telemetry.

My Windows and KQL exercises are complete. I deployed Microsoft Sentinel and investigated a log-ingestion problem, but could not verify successful ingestion. Wazuh is the next phase of the project, not a deployed capability.

## Lab architecture

```mermaid
flowchart LR
    subgraph Local["Local lab — VMware Workstation"]
        W["Windows 11 VM"] --> E["Windows Security logs"]
        W --> S["Sysmon"]
        E --> P["PowerShell / Event Viewer"]
        S --> P
        E -.-> A["Wazuh agent — planned"]
        S -.-> A
        A -.-> M["Wazuh Linux VM — planned"]
        M -.-> D["Dashboard / alerts — planned"]
    end
    subgraph Cloud["Separate cloud exercises"]
        K["Microsoft sample data"] --> Q["KQL analysis — tested"]
        L["Azure Activity source"] -.-> C["Sentinel workspace — ingestion unverified"]
    end
```

Solid lines represent the documented workflows; dotted lines represent planned or unverified connections. See the [Wazuh design and deployment plan](docs/wazuh-architecture.md).

## Investigation portfolio

| Case | What I investigated | Result |
|---|---|---|
| [D1-001 — Windows event triage](investigations/D1-001-windows-system-events.md) | Host System log review | Five records reviewed; no incident established |
| [D2-001 — Sysmon telemetry](investigations/D2-001-sysmon-notepad.md) | Audit policy and benign process creation | Sysmon Event ID 1 captured |
| [D3-001 — Authentication and process correlation](investigations/D3-001-authentication-and-process-correlation.md) | Failed and successful logons; session correlation | Three failures, subsequent success; two process events correlated with a separate logon |
| [D4-001 — KQL authentication analysis](investigations/D4-001-kql-authentication-analysis.md) | Filtering, aggregation and correlation on sample data | 2,177 failed rows; seven repeated-failure groups; zero multi-account groups; ten displayed failure-to-success groups |
| [D5-001 — Sentinel ingestion troubleshooting](investigations/D5-001-sentinel-deployment-and-ingestion.md) | Cloud workspace, connector and policy troubleshooting | Workspace deployed; ingestion unverified; paused |

## Selected evidence

### Windows authentication and process correlation

I matched a successful logon (4624) to Sysmon process creation records for `hostname.exe` and `whoami.exe` using the same Logon ID. An initial empty query required troubleshooting before I found the records. This was a controlled local test, not a confirmed compromise.

![Sysmon process events with matching session information](evidence/day-03/D3-14_sysmon_process_events_redacted.png)

[Full investigation and supporting screenshots](investigations/D3-001-authentication-and-process-correlation.md)

### KQL authentication analysis

I used KQL to identify repeated failed-login patterns on Microsoft's public practice dataset. Seven groups matched the chosen educational threshold; these are not seven confirmed attacks.

![KQL repeated-failure query results](evidence/day-04/D4-13_password_guessing.png)

[Full KQL investigation](investigations/D4-001-kql-authentication-analysis.md) · [Reusable query files](queries/README.md)

## Tools and skills

| Tool | How I used it |
|---|---|
| Windows Event Viewer and PowerShell | Read logs, verify audit settings, filter and investigate security events |
| Sysmon | Capture and correlate process creation telemetry |
| VMware Workstation | Dedicated Windows guest, isolation settings and baseline snapshot |
| Azure Data Explorer / KQL | Query and analyse public authentication practice data |
| Microsoft Sentinel / Log Analytics | Deploy a workspace and troubleshoot Azure Activity ingestion |
| Wazuh | Planned local SIEM for endpoint collection, alerts and custom rules |

## Progress

| Stage | Status |
|---|---|
| Days 1–4: Windows logging, investigations and KQL | Completed |
| Day 5: Microsoft Sentinel deployment | Partial — paused |
| Day 6: Wazuh deployment and Windows agent integration | Planned |
| Days 7–10: Detection rules, simulations, hunting and incident reporting | Planned |

**Next step:** Review and clean up my own Azure lab resources, then deploy Wazuh and verify Windows event ingestion and a genuine alert. [Full roadmap](docs/roadmap.md)

## Repository guide

| Location | Contents |
|---|---|
| [investigations/](investigations/README.md) | Case reports, commands, results, screenshots and limitations |
| [queries/](queries/README.md) | KQL practice queries and separate Azure ingestion diagnostics |
| [evidence/](evidence/README.md) | Screenshot register with evidence IDs and limitations |
| [docs/](docs/roadmap.md) | Roadmap and planned Wazuh architecture |
| [notes/](notes/SOC_Master_Notebook.md) | Detailed cumulative learning notebook |

## Scope and limitations

This is an independent lab, separate from my university team work. I use controlled benign activity, read-only host review and public practice data; I do not claim live attacks, confirmed incidents, production detection accuracy or a working end-to-end SIEM pipeline. Wazuh is not deployed yet. I keep private logs, credentials and unnecessary identifiers out of the repository. Selected public screenshots are cropped or redacted where needed; the originals are kept separately.
