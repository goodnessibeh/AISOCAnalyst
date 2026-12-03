# Workbook Design and ARM Deployment

> Reference file for the kql-sentinel-specialist skill. Author: Goodness Caleb Ibeh. Loaded on demand from KQL-SKILL.md.

## Workbook Design

> Full dashboard designs with KQL + ARM templates: see `references/workbooks.md`

### Visualization Types

| Type | KQL Render | Best For |
|---|---|---|
| Time chart | `render timechart` | Trends over time |
| Bar chart | `render barchart` | Category comparison |
| Pie / Donut | `render piechart` | Distribution/proportion |
| Area chart | `render areachart` | Cumulative trends |
| Scatter | `render scatterchart` | Correlation |
| Table/Grid | (default) | Detailed records |
| Tiles | Workbook tiles | KPI numbers |
| Map | Workbook map viz | Geographic data |

### Parameter System

```json
{
  "type": 1,
  "content": {
    "json": "## Parameters"
  }
},
{
  "type": 9,
  "content": {
    "version": "KqlParameterItem/1.0",
    "parameters": [
      {
        "name": "TimeRange",
        "type": 4,
        "defaultValue": { "durationMs": 86400000 },
        "typeSettings": { "selectableValues": [
          { "durationMs": 3600000, "displayText": "Last 1 hour" },
          { "durationMs": 86400000, "displayText": "Last 24 hours" },
          { "durationMs": 604800000, "displayText": "Last 7 days" }
        ]}
      },
      {
        "name": "Subscription",
        "type": 6,
        "multiSelect": true,
        "typeSettings": { "additionalResourceOptions": ["value::all"] }
      },
      {
        "name": "Workspace",
        "type": 5,
        "query": "Resources | where type =~ 'microsoft.operationalinsights/workspaces' | project id",
        "crossComponentResources": ["{Subscription}"],
        "typeSettings": { "additionalResourceOptions": ["value::1"] }
      }
    ]
  }
}
```

### Conditional Visibility (Tab Navigation)

```json
{
  "type": 9,
  "content": {
    "parameters": [{
      "name": "selectedTab",
      "type": 2,
      "query": "datatable(value:string, label:string)[\n'overview','Overview',\n'incidents','Incidents',\n'hunting','Hunting'\n]",
      "typeSettings": { "showDefault": true }
    }]
  }
},
{
  "type": 12,
  "content": {
    "version": "NotebookGroup/1.0"
  },
  "conditionalVisibility": {
    "parameterName": "selectedTab",
    "comparison": "isEqualTo",
    "value": "overview"
  },
  "name": "overviewGroup"
}
```

### Key Workbook KQL Patterns

```kql
// KPI Tile — Single value with trend arrow
let current = SigninLogs | where TimeGenerated > ago(24h) | where ResultType != "0" | count;
let previous = SigninLogs | where TimeGenerated between (ago(48h)..ago(24h)) | where ResultType != "0" | count;
print
    Value = toscalar(current),
    Trend = iff(toscalar(current) > toscalar(previous), "↑", "↓"),
    Change = toscalar(current) - toscalar(previous)

// Heatmap grid — Hour of day vs Day of week
SigninLogs
| where TimeGenerated > ago(30d)
| where ResultType != "0"
| extend Hour = datetime_part("Hour", TimeGenerated)
| extend DayOfWeek = dayofweek(TimeGenerated) / 1d
| summarize Count = count() by DayOfWeek, Hour
| order by DayOfWeek asc, Hour asc

// Sparkline in grid
SecurityIncident
| summarize
    Count = count(),
    Trend = make_list(bin(TimeGenerated, 1d))
  by Severity
| extend Sparkline = Trend  // Workbook renders as sparkline column

// Map visualization
SigninLogs
| where TimeGenerated > ago(7d)
| where ResultType != "0"
| extend Latitude = todouble(LocationDetails.geoCoordinates.latitude)
| extend Longitude = todouble(LocationDetails.geoCoordinates.longitude)
| summarize FailureCount = count() by Latitude, Longitude, tostring(LocationDetails.countryOrRegion)
```

---

## ARM Template Deployment

> Full ARM templates for all 9 dashboards: see `references/workbooks.md`

### Workbook ARM Template Structure

```json
{
  "$schema": "https://schema.management.azure.com/schemas/2019-04-01/deploymentTemplate.json#",
  "contentVersion": "1.0.0.0",
  "parameters": {
    "workbookDisplayName": {
      "type": "string",
      "defaultValue": "Security Dashboard"
    },
    "workbookId": {
      "type": "string",
      "defaultValue": "[newGuid()]"
    },
    "workspaceResourceId": {
      "type": "string",
      "metadata": {
        "description": "Full resource ID of the Log Analytics workspace"
      }
    }
  },
  "resources": [
    {
      "type": "Microsoft.Insights/workbooks",
      "apiVersion": "2022-04-01",
      "name": "[parameters('workbookId')]",
      "location": "[resourceGroup().location]",
      "kind": "shared",
      "properties": {
        "displayName": "[parameters('workbookDisplayName')]",
        "serializedData": "<ESCAPED_WORKBOOK_JSON>",
        "version": "1.0",
        "sourceId": "[parameters('workspaceResourceId')]",
        "category": "sentinel"
      }
    }
  ],
  "outputs": {
    "workbookId": {
      "type": "string",
      "value": "[resourceId('Microsoft.Insights/workbooks', parameters('workbookId'))]"
    }
  }
}
```

### Deploy Commands

```bash
# Validate template
az deployment group validate \
  --resource-group <rg-name> \
  --template-file workbook-template.json \
  --parameters workspaceResourceId="/subscriptions/<sub>/resourceGroups/<rg>/providers/Microsoft.OperationalInsights/workspaces/<ws>"

# Deploy
az deployment group create \
  --resource-group <rg-name> \
  --template-file workbook-template.json \
  --parameters workspaceResourceId="<workspace-resource-id>"
```

### GitHub Actions CI/CD

```yaml
name: Deploy Sentinel Workbooks
on:
  push:
    branches: [main]
    paths: ['workbooks/**']

jobs:
  deploy:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
      - uses: azure/login@v2
        with:
          creds: ${{ secrets.AZURE_CREDENTIALS }}
      - name: Deploy workbooks
        uses: azure/arm-deploy@v2
        with:
          resourceGroupName: ${{ vars.RESOURCE_GROUP }}
          template: ./workbooks/arm-template.json
          parameters: >
            workspaceResourceId=${{ vars.WORKSPACE_RESOURCE_ID }}
```
