# My lab roadmap

I completed the Windows telemetry and KQL foundations. I paused the Sentinel phase because I could not verify log ingestion, and I am switching the primary SIEM to Wazuh. I will review and clean up my own Azure lab configuration before deploying Wazuh.

| Day | Work | Status |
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

## Validation milestones

- Day 1: Read-only review of five existing host System events; no attack or alert.
- Day 2: Isolated Windows guest, audit policy and benign Sysmon process evidence.
- Day 3: Local 4625/4624 authentication and Sysmon Event 1 correlation; cmd.exe remains unverified.
- Day 4: Tested KQL on Microsoft practice data, including seven repeated-failure groups, zero multi-account groups and ten displayed failure-to-success groups.
- Day 5: Workspace and Sentinel deployed, source event verified, ingestion query returned zero, policy remediation unverified. See [case](../investigations/D5-001-sentinel-deployment-and-ingestion.md).
- Day 6: Verify cleanup, check local capacity, deploy Wazuh, enrol agent, verify collected Windows events and at least one genuine alert.
- Day 7: Test custom rules against controlled positive and benign comparison events.
- Day 8: Generate authorised, harmless lab activity covering authentication, process execution, account changes, scheduled tasks and file monitoring; only claim tests actually executed.
- Day 9: Triage and hunt using collected data; investigate alerts and document evidence, decisions and limitations.
- Day 10: Produce a final investigation report with supported ATT&CK mapping, detection results, limitations and reproducible configuration.

I mark lessons complete only when I finish the work. Day 5 is partial, not a completed detection investigation. Days 6–10 are planned and may be adjusted as the lab develops.

See my [Wazuh architecture](wazuh-architecture.md).
