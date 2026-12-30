# CL-02 — Azure Network Security Configuration Change

## Scenario
Identify successful changes to Azure Network Security Groups, security rules, or Azure Firewall resources. Unapproved changes may weaken network boundaries or expose services.

## Data source and prerequisites
- Microsoft Sentinel table: `AzureActivity`.
- Azure subscription activity logs must be exported to the Sentinel workspace.
- Operation names and available caller/IP fields can vary by resource provider and schema version; inspect raw records before deployment.

## KQL
See [CL-02-azure-network-security-configuration-change.kql](../detections/cloud/CL-02-azure-network-security-configuration-change.kql).

## Expected alert
Timestamp, caller, caller IP where available, resource group, operation, resource ID, status, and correlation ID.

## Triage
1. Identify the caller, source IP, subscription, resource group, and affected network resource.
2. Compare the change with approved change tickets and deployment activity.
3. Review the before/after rule configuration, especially exposed ports, source ranges, and priority/order.
4. Check whether the caller recently had unusual sign-ins or role changes.
5. Determine whether the change created public exposure or weakened an existing restriction.

## Mitigation
If unauthorised, restore the last approved configuration through change-controlled procedures, revoke or reduce the actor's access where warranted, and review access logs for any exposure window. Preserve Azure Activity records and configuration history.

## ATT&CK
- T1562.007 — Impair Defenses: Disable or Modify Cloud Firewall.

## Tuning / limitations
Approved infrastructure-as-code deployments and administrators routinely modify network controls. The query covers selected write operations only; it does not assess the resulting rule's risk or prove malicious intent. Validate operation names and field availability in the tenant.

## Validation status
Authored for Sentinel; not validated against a live tenant in this repository.
