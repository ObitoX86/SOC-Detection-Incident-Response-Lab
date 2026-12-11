# Investigation reports

[Back to project](../README.md) · [Evidence register](../evidence/README.md) · [KQL library](../queries/README.md)

I use these reports to document the question I investigated, the commands I ran, the results I observed and the limits of the evidence.

| Case | Data source | Outcome | Status |
|---|---|---|---|
| [D1-001 — Baseline Windows System log triage](D1-001-windows-system-events.md) | Personal host System log | Reviewed five existing records; no incident established | Complete |
| [D2-001 — Sysmon process telemetry](D2-001-sysmon-notepad.md) | Windows VM | Verified audit configuration and a benign Notepad process event | Complete |
| [D3-001 — Authentication and process correlation](D3-001-authentication-and-process-correlation.md) | Windows Security and Sysmon logs | Three failed logons, subsequent success and separate session/process correlation | Complete |
| [D4-001 — KQL authentication analysis](D4-001-kql-authentication-analysis.md) | Microsoft public practice data | Filtering, aggregation, threshold-based hunting and failure-to-success correlation | Complete |
| [D5-001 — Sentinel deployment and ingestion troubleshooting](D5-001-sentinel-deployment-and-ingestion.md) | Azure Activity source and lab workspace | Workspace deployed; no verified ingestion or alert | Partial — paused |

## How to read the reports

- **Local telemetry:** Events captured in my Windows environment, including controlled benign tests.
- **Practice data:** Microsoft sample records used to learn KQL. Matching a hunting threshold does not confirm an attack.
- **Cloud troubleshooting:** Deployment and source events verified separately from destination ingestion.
- **Planned work:** Not recorded as an investigation until I have actually executed and documented the test.

Screenshots are embedded in each report and indexed by evidence ID in the [evidence register](../evidence/README.md). My [master notebook](../notes/SOC_Master_Notebook.md) contains the longer learning notes and reference questions.
