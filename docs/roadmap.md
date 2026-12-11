# My lab roadmap

I completed the Windows telemetry and KQL foundations. My next phase is to deploy Wazuh as the primary SIEM for centralised endpoint monitoring and detection engineering.

| Day | Work | Status |
|---|---|---|
| 1 | SOC fundamentals and bounded host event review | **Completed** |
| 2 | Windows VM, audit policy and Sysmon validation | **Completed** |
| 3 | Authentication and process investigation | **Completed** |
| 4 | KQL authentication analysis on Microsoft sample data | **Completed** |
| 5 | Wazuh deployment and Windows agent integration | Planned |
| 6 | Custom detection engineering and rule validation | Planned |
| 7 | Controlled security event simulations | Planned |
| 8 | Threat hunting and incident response | Planned |
| 9 | Final investigation and portfolio documentation | Planned |

## Validation milestones

- Day 1: Read-only review of five existing host System events; no attack or alert.
- Day 2: Isolated Windows guest, audit policy and benign Sysmon process evidence.
- Day 3: Local 4625/4624 authentication and Sysmon Event 1 correlation; cmd.exe remains unverified.
- Day 4: Tested KQL on Microsoft practice data, including seven repeated-failure groups, zero multi-account groups and ten displayed failure-to-success groups.
- Day 5: Prepare the Linux VM, deploy Wazuh, enrol agent, verify collected Windows events and at least one genuine alert.
- Day 6: Test custom rules against controlled positive and benign comparison events.
- Day 7: Generate authorised, harmless lab activity covering authentication, process execution, account changes, scheduled tasks and file monitoring; only claim tests actually executed.
- Day 8: Triage and hunt using collected data; investigate alerts and document evidence, decisions and limitations.
- Day 9: Produce a final investigation report with supported ATT&CK mapping, detection results, limitations and reproducible configuration.

I mark lessons complete only when I finish the work. Days 5–9 are planned and may be adjusted as the lab develops.

See my [Wazuh architecture](wazuh-architecture.md).
