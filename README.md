# Microsoft Sentinel SOC Detection & Incident Response

**Hands-on Azure security project | Microsoft Sentinel • Log Analytics • KQL • Azure Activity Logs**

> **🎥 YouTube Video Walkthrough:** [https://youtu.be/oVPLKxvCTZ0](PASTE_YOUR_YOUTUBE_VIDEO_URL_HERE)


## Project overview

This project builds an **independent Microsoft Sentinel SOC lab** to detect and investigate changes to Azure Network Security Group (NSG) security rules. A controlled test adds an inbound SSH rule from any source; Azure records the administrative operation, and a scheduled Sentinel analytics rule can turn the matching log event into an alert and incident.

The project demonstrates a practical **collect → ingest → detect → alert → investigate → hunt → visualize → automate** workflow. It is recreated from scratch using **Windows Git Bash and Azure CLI**, with Defender/Sentinel portal steps for analytics and incident management.

## Architecture

```text
Security Engineer (Git Bash / Azure CLI)
             |
             v
Dedicated Azure resource group
  |-- Virtual Network → subnet → NSG
  |                              |
  |                      Simulated security rule change
  |                              |
  +------------------------------v
                  Azure subscription Activity Log
                              |
                  Subscription diagnostic setting
                              |
                    Log Analytics workspace
                      (`AzureActivity` table)
                              |
                       Microsoft Sentinel
                              |
                      Scheduled KQL rule
                              |
                     Security alert / incident
                              |
               Investigation + threat hunting
                              |
                     Workbook + automation
```

## What I built

- A **new resource group and Log Analytics workspace** dedicated to this lab (no dependency on earlier projects).
- Microsoft Sentinel enabled for the new workspace.
- A **subscription-level diagnostic setting** to export Administrative Activity Logs to the new workspace.
- A VNet, subnet, and NSG for the simulated network environment.
- KQL queries to verify ingestion, identify security-rule writes, inspect callers and correlation IDs, and hunt related activity.
- A scheduled Sentinel detection rule with alert enrichment/custom details.
- An incident investigation workflow, workbook visualizations, and a simple incident automation rule.
- Targeted deletion steps that leave other projects untouched.

## Technology stack

| Technology | Role |
|---|---|
| Microsoft Sentinel | SIEM, analytics, incidents and automation |
| Azure Monitor / Log Analytics | Log ingestion and KQL queries |
| Azure Activity Logs | Subscription administrative operations |
| Azure CLI + Git Bash | Repeatable infrastructure setup and testing |
| Azure Virtual Network + NSG | Controlled network-change scenario |
| Microsoft Defender portal | Sentinel rule and incident management |

## Quick start

1. Install/configure **Azure CLI** and open **Git Bash** on Windows.
2. Sign into your Azure subscription and select the intended subscription.
3. Follow [PROJECT_COMMANDS.md](PROJECT_COMMANDS.md) **from the beginning** to create **new, independent** lab resources.
4. Enable Sentinel on the newly created workspace. Configure and verify Activity Log ingestion **before** creating the analytics rule.
5. Create the rule, simulate an NSG security-rule modification, and investigate the resulting event/alert.
6. Remove the permissive test rule and complete the project-specific cleanup.

**Detailed commands and portal steps:** [PROJECT_COMMANDS.md](PROJECT_COMMANDS.md)

## Key detection

The scheduled query looks for successful Azure NSG security-rule writes in **the lab's resource group**:

```kusto
AzureActivity
| where ResourceGroup =~ "REPLACE_WITH_THIS_LAB_RESOURCE_GROUP"
| where CategoryValue =~ "Administrative"
| where ActivityStatusValue =~ "Succeeded"
| where OperationNameValue contains "networkSecurityGroups/securityRules/write"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue,
          ActivityStatusValue, ResourceGroup, ResourceId, SubscriptionId,
          CorrelationId, OperationId
```

The rule uses the analytics-rule scheduling window rather than a hardcoded `ago()` filter. The actual lab resource-group name must replace the placeholder. The first KQL checkpoint is to **verify that `AzureActivity` contains data**, not merely that the table exists.

## Validation checkpoints

- The new Log Analytics workspace ID begins with `/subscriptions/` and belongs to **this project's** resource group.
- Subscription diagnostic setting `workspaceId` points to that workspace and has `Administrative` enabled.
- `az monitor activity-log list` shows generated resource operations.
- `AzureActivity` in the **correct workspace** contains actual records.
- The NSG security-rule write event appears with an operation status such as `Succeeded`.
- The analytics rule is enabled; matching alerts and incidents are investigated in Defender.
- Alert **Custom details** include `CorrelationId` to simplify investigation (if populated in the source record).

## Troubleshooting lessons

| Symptom | Check |
|---|---|
| `AzureActivity` not recognized | Correct Log Analytics workspace and ingestion configuration |
| Table exists but no records | Native Azure Activity Log, diagnostic setting, and initial ingestion delay |
| Diagnostic-setting query returns `null` | CLI lists flattened `workspaceId` and `logs` properties, not `properties.workspaceId` |
| No NSG matches | Discover actual `OperationNameValue`; use `Succeeded`, not `Success` |
| No Sentinel incident | Rule enablement, lookback, alert threshold, and incident settings |
| `CorrelationId` not shown in incident | Query the `AzureActivity` record; set analytics-rule custom details |
| Wrong Defender tenant | Open `https://security.microsoft.com/?tid=YOUR_TENANT_ID` |
| Git Bash alters ARM IDs | Use `export MSYS_NO_PATHCONV=1` |

## Security and cost notes

- This lab intentionally creates a permissive **TCP/22** NSG rule for demonstration. **No VM or public IP is created**; delete the rule immediately after the test.
- Do not attach the test NSG to production workloads.
- Microsoft Sentinel and Log Analytics can incur charges. Exporting subscription Activity Logs can ingest events produced by resources **outside** this lab, so remove the project-specific diagnostic setting during cleanup.
- The scheduled rule detects successful rule changes; it does **not by itself establish malicious intent** or inspect the effective network exposure of a rule.

## Cleanup

Follow the **Cleanup** section in [PROJECT_COMMANDS.md](PROJECT_COMMANDS.md): delete the lab's **subscription-scope diagnostic setting first**, then the lab resource group. Verify the target names before running destructive commands. Do **not** delete settings or resources belonging to other projects.

## Skills demonstrated

**Azure security monitoring · SIEM/SOC fundamentals · Detection engineering · KQL · Activity Log ingestion · Incident triage · Correlation ID investigation · Threat hunting · Workbook reporting · Sentinel automation · Azure CLI · Git Bash troubleshooting**

## Official references

- [Microsoft Sentinel — scheduled analytics rules](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules?tabs=defender-portal)
- [Azure Activity Log](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
- [AzureActivity table schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AzureActivity)
- [Azure CLI — subscription diagnostic settings](https://learn.microsoft.com/en-us/cli/azure/monitor/diagnostic-settings/subscription)

---

**Project outcome:** A self-contained Microsoft Sentinel lab demonstrating how to identify potentially unauthorized Azure network-security changes and work through an evidence-based SOC investigation.
