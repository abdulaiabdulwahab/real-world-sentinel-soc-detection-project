# Project Commands — Microsoft Sentinel SOC Detection & Incident Response

**Complete standalone lab | Windows Git Bash + Azure CLI + KQL + Defender portal**

> Run Bash commands in **Git Bash** and KQL in **your new lab's Log Analytics workspace → Logs**. Portal configuration steps cannot be executed as shell commands.
>
> Commands are intentionally split into small, verifiable stages. **Do not proceed to analytics rules until Activity Log records appear in `AzureActivity`.**

## 0 — Prerequisites and safeguards

- Azure account/subscription with permissions to create resource groups, Log Analytics workspaces and networking resources, configure **subscription-level** diagnostic settings, onboard Microsoft Sentinel, and create analytics/automation rules.
- Azure CLI installed; Git Bash on Windows.
- Microsoft Sentinel / Log Analytics billing may apply. A subscription diagnostic setting is not restricted to this lab's resource group.
- Avoid copying real subscription IDs, credentials, tokens, or sensitive IPs to a public repo.

## 1 — Log in and choose a subscription

```bash
az version
az login
az account list --output table

# Replace this with the intended lab subscription (do not commit private identifiers).
az account set --subscription "<YOUR_SUBSCRIPTION_ID>"

az account show \
  --query "{Name:name,SubscriptionId:id,TenantId:tenantId,User:user.name}" \
  --output table

# Prevent MSYS/Git Bash path conversion of Azure Resource Manager IDs.
export MSYS_NO_PATHCONV=1
```

## 2 — Define new, project-specific variables

```bash
LOCATION="canadacentral"
LAB_ID="$(date +%y%m%d%H%M%S)"  # Unique per NEW lab deployment
RG2="rg-sentinel-soc-$LAB_ID"
LAW2="law-sentinel-soc-$LAB_ID"
VNET2="vnet-sentinel-soc"
SUBNET2="snet-web"
NSG2="nsg-sentinel-web"
DIAG2="diag-sentinel-soc-$LAB_ID"
SUB_ID="$(az account show --query id -o tsv)"
TENANT_ID="$(az account show --query tenantId -o tsv)"

printf 'RG: %s\nLAW: %s\nDIAG: %s\nSUB: %s\n' "$RG2" "$LAW2" "$DIAG2" "$SUB_ID"
```

**Important:** Keep the terminal session open. If you reopen Git Bash midway through an existing deployment, **restore the previously used values** instead of rerunning `LAB_ID=...` and generating different names.

## 3 — Create a resource group and Log Analytics workspace

```bash
az group create \
  --name "$RG2" \
  --location "$LOCATION" \
  --tags Project=SentinelSOC Environment=Lab

az monitor log-analytics workspace create \
  --resource-group "$RG2" \
  --workspace-name "$LAW2" \
  --location "$LOCATION"

az monitor log-analytics workspace show \
  --resource-group "$RG2" \
  --workspace-name "$LAW2" \
  --query "{Name:name,Location:location,State:provisioningState}" \
  --output table

export LAW2_ID="$(MSYS_NO_PATHCONV=1 az monitor log-analytics workspace show \
  --resource-group "$RG2" \
  --workspace-name "$LAW2" \
  --query id -o tsv)"

echo "$LAW2_ID"

# Guard against missing or malformed IDs.
if [[ "$LAW2_ID" != /subscriptions/* || "$LAW2_ID" != *"/workspaces/$LAW2" ]]; then
  echo "ERROR: Wrong or incomplete workspace ID. Stop here."
else
  echo "Workspace ID validated."
fi
```

### Portal: enable Microsoft Sentinel

1. Open [Azure Portal](https://portal.azure.com) → **Microsoft Sentinel** → **Create**.
2. Select **the new `$LAW2` workspace** from this project; choose **Add**.
3. In [Microsoft Defender](https://security.microsoft.com), use `https://security.microsoft.com/?tid=YOUR_TENANT_ID` if tenant selection is an issue.
4. Check **Settings → Microsoft Sentinel → Workspaces**, and connect the new workspace if necessary.

> You do **not** need Content Hub for this lab. The diagnostic setting below delivers the logs, and you'll create a custom rule from scratch.

## 4 — Configure Activity Log export (subscription scope)

```bash
# Inspect existing settings. Don't remove other projects' settings.
az monitor diagnostic-settings subscription list \
  --query "value[].{Name:name,Workspace:workspaceId}" \
  --output table

# Administrative operations are enough for NSG rule-change detection.
MSYS_NO_PATHCONV=1 az monitor diagnostic-settings subscription create \
  --name "$DIAG2" \
  --workspace "$LAW2_ID" \
  --logs '[{"category":"Administrative","enabled":true}]'

# IMPORTANT: CLI outputs are flattened. Use workspaceId/logs, NOT properties.workspaceId.
az monitor diagnostic-settings subscription show \
  --name "$DIAG2" \
  --query "{Name:name,Workspace:workspaceId,Logs:logs[].{Category:category,Enabled:enabled}}" \
  --output jsonc
```

**Checkpoint:** The output must show `Administrative: true` and `workspaceId` ending in `/workspaces/$LAW2`.

## 5 — Generate source events, then verify ingestion

```bash
# Generate harmless management-plane operations in this lab.
az group update --name "$RG2" --set tags.IngestionTest="$(date +%s)"
az group update --name "$RG2" --set tags.SecurityMonitoring=Enabled

# Confirm Azure's native Activity Log is recording operations.
az monitor activity-log list \
  --resource-group "$RG2" \
  --offset 2h \
  --query "[].{Time:eventTimestamp,Operation:operationName.localizedValue,Status:status.localizedValue}" \
  --output table
```

### KQL — run in **Project 2 workspace** → Logs (not unrelated Defender Advanced Hunting)

```kusto
AzureActivity
| take 10
```

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| project TimeGenerated, Caller, CallerIpAddress,
          OperationNameValue, ActivityStatusValue,
          ResourceGroup, CorrelationId, ResourceId
| order by TimeGenerated desc
```

If no records appear, set the query picker to 7 days and run:

```kusto
AzureActivity
| where TimeGenerated > ago(7d)
| order by TimeGenerated desc
| take 50
```

Verify: (a) correct workspace, (b) diagnostic-setting `workspaceId`, (c) `Administrative` enabled, (d) source events in `az monitor activity-log list`. Initial export may take time. **Don't proceed until the table returns records.**

## 6 — Create the network environment

```bash
az network vnet create \
  --resource-group "$RG2" \
  --name "$VNET2" \
  --location "$LOCATION" \
  --address-prefixes 10.50.0.0/16 \
  --subnet-name "$SUBNET2" \
  --subnet-prefixes 10.50.1.0/24

az network nsg create \
  --resource-group "$RG2" \
  --name "$NSG2" \
  --location "$LOCATION"

export NSG2_ID="$(MSYS_NO_PATHCONV=1 az network nsg show \
  --resource-group "$RG2" \
  --name "$NSG2" \
  --query id -o tsv)"

MSYS_NO_PATHCONV=1 az network vnet subnet update \
  --resource-group "$RG2" \
  --vnet-name "$VNET2" \
  --name "$SUBNET2" \
  --network-security-group "$NSG2_ID"

az network vnet subnet show \
  --resource-group "$RG2" \
  --vnet-name "$VNET2" \
  --name "$SUBNET2" \
  --query "{Subnet:name,NSG:networkSecurityGroup.id}" -o jsonc
```

### KQL — discover operations (Logs)

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue contains "networkSecurityGroups"
| summarize Events=count() by OperationNameValue, ActivityStatusValue
| order by Events desc
```

## 7 — Test the detection query **before creating the rule**

Retrieve your actual lab RG name from Git Bash:

```bash
echo "$RG2"
```

Replace `REPLACE_WITH_LAB_RESOURCE_GROUP` in the query below. This query will naturally return no matching rows until a security-rule write occurs.

```kusto
AzureActivity
| where TimeGenerated > ago(2h)
| where ResourceGroup =~ "REPLACE_WITH_LAB_RESOURCE_GROUP"
| where CategoryValue =~ "Administrative"
| where ActivityStatusValue =~ "Succeeded"
| where OperationNameValue contains "networkSecurityGroups/securityRules/write"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue,
          ActivityStatusValue, ResourceGroup, ResourceId,
          SubscriptionId, CorrelationId, OperationId
| order by TimeGenerated desc
```

**Key correction:** AzureActivity's common successful operation status is **`Succeeded`**, not `Success`.

## 8 — Create the scheduled analytics rule (Defender portal)

1. Open [Microsoft Defender](https://security.microsoft.com) in the correct tenant.
2. **Investigation & response → Detection → Analytics → Create → Scheduled query rule**.
3. Name: **Unexpected NSG Security Rule Modification**; severity: **High**; enabled: **Yes**.
4. Use the KQL below (replace the lab RG placeholder with the actual name):

```kusto
AzureActivity
| where ResourceGroup =~ "REPLACE_WITH_LAB_RESOURCE_GROUP"
| where CategoryValue =~ "Administrative"
| where ActivityStatusValue =~ "Succeeded"
| where OperationNameValue contains "networkSecurityGroups/securityRules/write"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue,
          ActivityStatusValue, ResourceGroup, ResourceId,
          SubscriptionId, CorrelationId, OperationId
```

5. In **Set rule logic**: run every **5 minutes**, look back **1 hour**, trigger when **number of results > 0**, group matching events into one alert. Optionally suppress repeated alerts for one hour during the lab.
6. **Entity mapping**, if available: IP → `CallerIpAddress`; Azure resource → `ResourceId`.
7. **Custom details:** `CorrelationId` → `CorrelationId`; `Caller` → `Caller`; `CallerIP` → `CallerIpAddress`; `ResourceID` → `ResourceId`; `Operation` → `OperationNameValue`.
8. Ensure **Create incidents from alerts** is enabled.
9. **Review + create → Create**; verify the rule appears under **Active rules** and is enabled.

**Do not add a hardcoded `ago(10m)` to the scheduled rule:** the rule's configured lookback window controls the time range.

## 9 — Create optional incident automation (Defender portal)

1. **Microsoft Sentinel → Automation → Create → Automation rule** (navigation may vary slightly).
2. Name: **Handle SOC NSG Change**.
3. Trigger: **When incident is created**; condition: this analytics rule, if selectable.
4. Add supported actions such as **tag the incident** (`NetworkSecurity`, `NSGChange`), set severity to High, or create analyst tasks.
5. Save and enable. No Logic App is necessary for the basic exercise.

## 10 — Simulate a suspicious NSG change

```bash
# LAB ONLY: permits inbound TCP/22 from any IPv4 source. No VM or public IP is created.
az network nsg rule create \
  --resource-group "$RG2" \
  --nsg-name "$NSG2" \
  --name AllowInternetSSH \
  --priority 100 \
  --direction Inbound \
  --access Allow \
  --protocol Tcp \
  --source-address-prefixes '*' \
  --source-port-ranges '*' \
  --destination-address-prefixes '*' \
  --destination-port-ranges 22

az network nsg rule show \
  --resource-group "$RG2" \
  --nsg-name "$NSG2" \
  --name AllowInternetSSH \
  --query "{Name:name,Access:access,Direction:direction,Source:sourceAddressPrefix,Port:destinationPortRange}" \
  -o table

# Confirm native Azure Activity Log contains the change.
az monitor activity-log list \
  --resource-group "$RG2" \
  --offset 2h \
  --query "[].{Time:eventTimestamp,Operation:operationName.value,Status:status.value,Caller:caller}" \
  --output table
```

### KQL — verify that the NSG event reached your workspace

```kusto
AzureActivity
| where TimeGenerated > ago(2h)
| where OperationNameValue contains "securityRules"
| project TimeGenerated, Caller, CallerIpAddress, OperationNameValue,
          ActivityStatusValue, ResourceGroup, ResourceId, CorrelationId
| order by TimeGenerated desc
```

To discover actual operation names and statuses if you get no matches:

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| summarize Events=count() by OperationNameValue, ActivityStatusValue
| order by Events desc
```

## 11 — Investigate alerts and incidents

1. Defender → **Investigation & response → Incidents & alerts → Alerts**; look for the analytics rule's alert.
2. Defender → **Incidents & alerts → Incidents**; open the related incident (the alert might be grouped into an existing incident).
3. Examine `Caller`, `CallerIpAddress`, `ResourceId`, `ActivityStatusValue`, and `CorrelationId`.
4. Check the analytics rule's **Custom details** if `CorrelationId` isn't visible in the incident overview.

### KQL — hunt activity by the suspicious caller

```kusto
let SuspiciousCaller = "PASTE_CALLER_VALUE";
AzureActivity
| where TimeGenerated > ago(24h)
| where Caller =~ SuspiciousCaller
| project TimeGenerated, Caller, CallerIpAddress,
          OperationNameValue, ActivityStatusValue, ResourceGroup, ResourceId
| order by TimeGenerated desc
```

### KQL — find a correlation ID and related events

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue contains "securityRules"
| where isnotempty(CorrelationId)
| project TimeGenerated, Caller, OperationNameValue, CorrelationId, ResourceId
| order by TimeGenerated desc
```

```kusto
let InvestigationCorrelationId = "PASTE_CORRELATION_ID";
AzureActivity
| where TimeGenerated > ago(24h)
| where CorrelationId == InvestigationCorrelationId
| project TimeGenerated, Caller, CallerIpAddress,
          OperationNameValue, ActivityStatusValue, ResourceId
| order by TimeGenerated asc
```

## 12 — Build an Azure network-change workbook (Portal)

Open **Microsoft Sentinel → Workbooks** (or Azure Monitor → Workbooks), select **New**, then add **Logs** queries, scoped to your **Project 2 workspace**.

**Network operations over time — Time chart:**

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue contains "Microsoft.Network"
| summarize Changes=count() by bin(TimeGenerated, 1h)
| order by TimeGenerated asc
```

**Most active callers — Bar chart:**

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue contains "Microsoft.Network"
| summarize Changes=count() by Caller
| top 10 by Changes desc
```

**Operations by resource group — Bar chart:**

```kusto
AzureActivity
| where TimeGenerated > ago(24h)
| where OperationNameValue contains "Microsoft.Network"
| summarize Changes=count() by ResourceGroup
| order by Changes desc
```

**NSG security-rule changes — Grid:**

```kusto
AzureActivity
| where TimeGenerated > ago(7d)
| where OperationNameValue contains "networkSecurityGroups/securityRules"
| project TimeGenerated, Caller, OperationNameValue,
          ActivityStatusValue, ResourceGroup, ResourceId
| order by TimeGenerated desc
```

Save the workbook in the lab's resource group.

## 13 — Troubleshooting quick reference

| Issue | Diagnostic action |
|---|---|
| `AzureActivity` unknown (KS204) | Check correct **Log Analytics workspace → Logs**; data ingestion may not yet have created the table |
| `AzureActivity` empty | Confirm native Activity Log events, diagnostic setting target + Administrative enabled, and allow initial ingestion latency |
| Diagnostic settings list has `null` | Use `workspaceId` / `logs`, not `properties.workspaceId` / `properties.logs` in Azure CLI queries |
| No event matching KQL | Run broad `AzureActivity` query; inspect real `OperationNameValue` and `ActivityStatusValue` (often `Succeeded`) |
| No alert/incident | Rule enabled? one-hour lookback? threshold >0? temporary suppression? incident creation enabled? |
| Correlation ID missing | Query `CorrelationId` from AzureActivity; use the rule's **Custom details** |
| Wrong Defender directory | Use `https://security.microsoft.com/?tid=YOUR_TENANT_ID` |
| Git Bash mangles `/subscriptions/...` | `export MSYS_NO_PATHCONV=1` |
| Content Hub hangs | Not required for this custom rule / direct Activity Log export path |

## 14 — Cleanup (destructive; only after verifying target names)

```bash
# Check which lab is selected.
echo "RG2=$RG2"
echo "DIAG2=$DIAG2"
az account show --query "{Subscription:name,Id:id}" -o table

# Remove the deliberately permissive security rule first.
az network nsg rule delete \
  --resource-group "$RG2" \
  --nsg-name "$NSG2" \
  --name AllowInternetSSH

# Review diagnostic setting destination before deletion.
az monitor diagnostic-settings subscription show \
  --name "$DIAG2" \
  --query "{Name:name,Workspace:workspaceId}" -o jsonc

# Delete the *lab-specific subscription-scope* diagnostic setting.
az monitor diagnostic-settings subscription delete \
  --name "$DIAG2" \
  --yes

# Inventory exactly which resources are about to be removed.
az resource list \
  --resource-group "$RG2" \
  --query "[].{Name:name,Type:type}" \
  --output table

# Delete the standalone lab's resource group (includes LAW, VNet and NSG).
az group delete --name "$RG2" --yes

# Validate deletion; should print false.
az group exists --name "$RG2"

# The lab-specific diagnostic setting should no longer be listed.
az monitor diagnostic-settings subscription list \
  --query "value[].{Name:name,Workspace:workspaceId}" -o table
```

In the Defender portal, disable the analytics/automation rule or disconnect the lab workspace before resource deletion if appropriate. Do not delete other projects' diagnostic settings or resource groups. Log Analytics workspace deletion may involve Azure's soft-delete retention.

## Microsoft documentation

- [Azure CLI diagnostic settings at subscription scope](https://learn.microsoft.com/en-us/cli/azure/monitor/diagnostic-settings/subscription)
- [Create scheduled analytics rules in Microsoft Sentinel](https://learn.microsoft.com/en-us/azure/sentinel/create-analytics-rules?tabs=defender-portal)
- [AzureActivity schema](https://learn.microsoft.com/en-us/azure/azure-monitor/reference/tables/AzureActivity)
- [Azure Activity Logs](https://learn.microsoft.com/en-us/azure/azure-monitor/fundamentals/activity-log)
