# Planned Wazuh lab architecture

**Status: Design only — not deployed.**

I am keeping my existing Windows 11 guest and adding a dedicated Linux VM for Wazuh. My goal is to collect genuine Windows Security and Sysmon events, generate and validate alerts, and investigate them using a local SIEM.

```mermaid
flowchart TD
    subgraph VM["VMware Workstation — private lab network"]
        subgraph WIN["SOC-WIN11 — existing Windows guest"]
            SEC["Windows Security Event Log"]
            SYS["Sysmon Operational log"]
            AG["Wazuh agent — planned"]
            SEC --> AG
            SYS --> AG
        end
        subgraph WAZ["SOC-WAZUH — planned Linux guest"]
            M["Wazuh manager: decoding and rules"]
            F["Filebeat: alert forwarding"]
            I["Wazuh indexer: storage and search"]
            D["Wazuh dashboard: investigations"]
            M --> F --> I
            I --> D
        end
        AG --> M
    end
    H["Analyst on host"] --> D
```

## Planned resources and boundaries

| Component | Planned configuration |
|---|---|
| SOC-WIN11 | Reuse existing VM; preserve baseline snapshot and audit settings |
| SOC-WAZUH | Ubuntu Linux, all-in-one Wazuh manager, indexer and dashboard |
| Wazuh VM allocation | Initial target: 4 vCPUs, 8 GiB RAM, 50 GB disk |
| Network | Dedicated private virtual network; no bridged access to the physical network |
| Host access | Dashboard access from the host only, if the selected virtual network allows it |
| Internet | Temporary controlled access for installation/updates only; verify isolation before simulations |

The sizing and network design are proposals, not observations. I will check available host memory, storage and supported Linux/Wazuh versions before installing. I will use a host-only lab network for dashboard access or an equivalent isolated configuration, check guest-to-guest reachability, and restrict access to the Wazuh services. I will not expose the dashboard or agent ports publicly.

## Planned validation sequence

1. Verify Azure cleanup and preserve selected evidence.
2. Create the Linux VM, configure the private network and verify network boundaries.
3. Install the all-in-one Wazuh stack and verify manager, indexer and dashboard health.
4. Enrol the Windows agent and verify Security and Sysmon event collection.
5. Generate harmless local authentication and process events; verify the associated telemetry and alerts.
6. Write and test custom rules, include benign comparison cases and document detection limitations.
7. Investigate selected alerts, map supported behaviour to MITRE ATT&CK and write a final evidence-backed report.

## Azure cleanup boundary

Before leaving the cloud phase, I will review only my own lab configuration: the `SOC-Lab-Azure-Activity` policy assignment and its associated managed identity/role assignments; `diag-soc-activity` and any lab-owned diagnostic settings created by the policy; and the contents of `rg-soc-lab`. After preserving needed evidence, I will remove only confirmed lab-owned resources and check for remaining cost exposure. I will not alter university-wide policies, unrelated subscriptions or shared resources. Cleanup is planned, not confirmed.

The Microsoft KQL practice queries remain independent of the Wazuh deployment. I have not implemented a Wazuh-to-Sentinel integration.

## Reference

- [Wazuh quickstart](https://documentation.wazuh.com/current/quickstart.html)
- [Wazuh Windows event log collection](https://documentation.wazuh.com/current/user-manual/capabilities/log-data-collection/configuration.html)
