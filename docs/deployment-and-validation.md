# Deployment and Validation Guide

## 1. Confirm the query environment

| Table | Query environment | Required telemetry |
|---|---|---|
| `SigninLogs` | Microsoft Sentinel Logs | Entra ID sign-in logs connected to the workspace |
| `AuditLogs` | Microsoft Sentinel Logs | Entra ID audit logs connected to the workspace |
| `OfficeActivity` | Microsoft Sentinel Logs | Microsoft 365 audit events ingested |
| `DeviceProcessEvents` | Defender XDR Advanced Hunting | Microsoft Defender for Endpoint |
| `DeviceFileEvents`, `DeviceNetworkEvents` | Defender XDR Advanced Hunting | Microsoft Defender for Endpoint |
| `CloudAppEvents` | Defender XDR Advanced Hunting | Supported Defender for Cloud Apps telemetry/integration |
| `SecurityEvent` | Microsoft Sentinel Logs | Windows Security Events collected by AMA/agent |
| `AzureActivity` | Microsoft Sentinel Logs | Azure subscription activity logs exported to workspace |
| `EmailAttachmentInfo`, `EmailEvents` | Defender XDR Advanced Hunting | Microsoft Defender for Office 365 |

A table being documented by Microsoft does not mean it is enabled in a particular tenant. Check the available tables and columns in your own portal.

## 2. Validate before scheduling

For each query:
1. Start with a limited time range.
2. Confirm that the referenced table and columns resolve.
3. Inspect representative events and actual value formats.
4. Confirm that joins do not multiply rows unexpectedly.
5. Evaluate threshold behaviour against known benign activity.
6. Add organisation-specific allowlists only when supported by evidence.
7. Record query version, validation date, test data, and known gaps.

## 3. Convert to an analytics rule

For Sentinel workspace queries, create a Scheduled analytics rule after validation. Define:
- Rule name, description, severity, and MITRE ATT&CK mapping.
- Query and lookback period that agree with the query's time filter.
- Run frequency and event grouping.
- Entity mappings (account, IP, host, mailbox) based on columns actually returned.
- Incident creation, suppression, and automation rules.
- Owner, escalation path, and response instructions.

For Defender XDR Advanced Hunting queries, use the detection workflow supported by your Defender licensing and portal configuration. Do not assume a Defender Advanced Hunting query can be pasted unchanged into a Sentinel workspace rule.

## 4. Safe testing

Use a dedicated authorised lab tenant and benign simulations. Do not spray passwords, send malware, or test against accounts or systems without explicit authorisation. Prefer Microsoft-provided simulation tools and synthetic data.

## 5. Record validation honestly

Use one of these labels in your notes:
- **Authored:** query written, not yet executed.
- **Schema checked:** table/column availability checked, output not fully validated.
- **Lab tested:** executed with controlled lab telemetry; include date and outcome.
- **Production tuned:** owner-approved tuning and monitored performance; do not use this label for a personal lab unless genuinely achieved.
