# D5-001 — Microsoft Sentinel deployment and ingestion troubleshooting

[All investigations](README.md) · [Project overview](../README.md) · [Evidence register](../evidence/README.md)

**Status:** Partially completed; cloud detection testing paused.  
**Scope:** My dedicated Azure lab workspace. I did not connect my Windows VM to Azure.

## Findings at a glance

I deployed the workspace and verified an Azure Activity event at its source, but the destination queries returned zero records and the connector remained disconnected. Policy remediation also failed. The root cause of the ingestion problem is unresolved; no cloud detection or incident was verified.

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
