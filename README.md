# Sentinel KQL Detection Lab

A practical detection-engineering portfolio project built around Microsoft Sentinel, Microsoft Entra ID, and Microsoft Defender XDR. It demonstrates how to translate attack behaviour into KQL, investigate results, map detections to MITRE ATT&CK, and recommend defensive actions.

> **Validation note:** These are detection starting points, not production-ready rules. Validate schemas, field values, thresholds, and performance in an authorised lab before deployment. Queries are authored but not claimed as tested in a live customer tenant.

## Quick navigation

- [Identity detections](detections/identity/)
- [Endpoint detections](detections/endpoint/)
- [Email detections](detections/email/)
- [Privilege detections](detections/privilege/)
- [Cloud detections](detections/cloud/)
- [Investigation playbooks](playbooks/)
- [Deployment and validation](docs/deployment-and-validation.md)
- [SOC triage playbook](docs/triage-playbook.md)
- [Tuning guide](docs/tuning-guide.md)

## Architecture overview

![Sentinel KQL Detection Lab architecture](screenshots/sentinel-kql-architecture.svg)

The diagram shows the intended flow from security telemetry sources into Sentinel, through KQL detection logic, and into the matching SOC investigation playbooks. Defender XDR tables may be queried in Advanced Hunting or through the relevant Sentinel integration, depending on the environment.

## Detection catalogue

| ID | Detection | KQL query | Investigation guide | Data source | ATT&CK |
|---|---|---|---|---|---|
| ID-01 | Password spray | [KQL](detections/identity/ID-01-password-spray.kql) | [Playbook](playbooks/ID-01-password-spray.md) | Sentinel SigninLogs | T1110.003 |
| ID-02 | Brute force followed by success | [KQL](detections/identity/ID-02-brute-force-success.kql) | [Playbook](playbooks/ID-02-brute-force-success.md) | Sentinel SigninLogs | T1110.001 |
| ID-03 | Multiple-country sign-in indicator | [KQL](detections/identity/ID-03-multi-country-signin.kql) | [Playbook](playbooks/ID-03-multi-country-signin.md) | Sentinel SigninLogs | T1078 |
| ID-04 | High-risk sign-in | [KQL](detections/identity/ID-04-high-risk-signin.kql) | [Playbook](playbooks/ID-04-high-risk-signin.md) | Sentinel SigninLogs | T1078 |
| ID-05 | Authentication method change | [KQL](detections/identity/ID-05-authentication-method-change.kql) | [Playbook](playbooks/ID-05-authentication-method-change.md) | Sentinel AuditLogs | T1098 |
| EP-01 | Suspicious PowerShell | [KQL](detections/endpoint/EP-01-suspicious-powershell.kql) | [Playbook](playbooks/EP-01-suspicious-powershell.md) | Defender DeviceProcessEvents | T1059.001 |
| EP-02 | Repeated remote logon failures | [KQL](detections/endpoint/EP-02-remote-logon-failures.kql) | [Playbook](playbooks/EP-02-remote-logon-failures.md) | Defender DeviceLogonEvents | T1110.001 |
| EP-03 | Suspicious LOLBin execution | [KQL](detections/endpoint/EP-03-lolbin-execution.kql) | [Playbook](playbooks/EP-03-lolbin-execution.md) | Defender DeviceProcessEvents | T1218 |
| EP-04 | Possible lateral movement | [KQL](detections/endpoint/EP-04-lateral-movement-multi-device.kql) | [Playbook](playbooks/EP-04-lateral-movement-multi-device.md) | Defender DeviceLogonEvents | T1021 |
| EP-05 | Potential scheduled task creation | [KQL](detections/endpoint/EP-05-scheduled-task-creation.kql) | [Playbook](playbooks/EP-05-scheduled-task-creation.md) | Defender DeviceProcessEvents | T1053.005 |
| EP-06 | Potential Windows service creation | [KQL](detections/endpoint/EP-06-windows-service-creation.kql) | [Playbook](playbooks/EP-06-windows-service-creation.md) | Defender DeviceProcessEvents | T1543.003 |
| EP-07 | Ransomware-like file activity | [KQL](detections/endpoint/EP-07-ransomware-like-file-activity.kql) | [Playbook](playbooks/EP-07-ransomware-like-file-activity.md) | Defender DeviceFileEvents | T1486 |
| EP-08 | Repeated outbound connections over non-standard ports | [KQL](detections/endpoint/EP-08-unusual-outbound-network-connections.kql) | [Playbook](playbooks/EP-08-unusual-outbound-network-connections.md) | Defender DeviceNetworkEvents | T1571 |
| EM-01 | Threat-labelled email attachment | [KQL](detections/email/EM-01-threat-labelled-attachment.kql) | [Playbook](playbooks/EM-01-threat-labelled-attachment.md) | Defender EmailAttachmentInfo + EmailEvents | T1566.001 |
| EM-02 | Suspicious inbox rule activity | [KQL](detections/email/EM-02-inbox-rule-activity.kql) | [Playbook](playbooks/EM-02-inbox-rule-activity.md) | Sentinel OfficeActivity | T1114.003 |
| PR-01 | Privileged role assignment | [KQL](detections/privilege/PR-01-privileged-role-assignment.kql) | [Playbook](playbooks/PR-01-privileged-role-assignment.md) | Sentinel AuditLogs | T1098 |
| PR-02 | Windows account creation and security-group changes | [KQL](detections/privilege/PR-02-windows-account-and-group-changes.kql) | [Playbook](playbooks/PR-02-windows-account-and-group-changes.md) | Sentinel SecurityEvent | T1136.001 / T1098 |
| CL-01 | OAuth consent / permission grant | [KQL](detections/cloud/CL-01-oauth-consent-grant.kql) | [Playbook](playbooks/CL-01-oauth-consent-grant.md) | Sentinel AuditLogs | T1098.003 |
| CL-02 | Azure network security configuration change | [KQL](detections/cloud/CL-02-azure-network-security-configuration-change.kql) | [Playbook](playbooks/CL-02-azure-network-security-configuration-change.md) | Sentinel AzureActivity | T1562.007 |
| CL-03 | High-volume cloud file download activity | [KQL](detections/cloud/CL-03-unusual-cloud-file-download-volume.kql) | [Playbook](playbooks/CL-03-unusual-cloud-file-download-volume.md) | Defender CloudAppEvents | T1530 |

## Data source requirements

- **Sentinel:** `SigninLogs` and `AuditLogs` require Entra ID sign-in/audit log ingestion. `OfficeActivity` requires the relevant Microsoft 365 audit connector and events. `SecurityEvent` requires Windows Security Event collection; `AzureActivity` requires Azure subscription activity-log export.
- **Defender XDR:** `DeviceProcessEvents`, `DeviceLogonEvents`, `DeviceFileEvents`, `DeviceNetworkEvents`, `CloudAppEvents`, `EmailAttachmentInfo`, and `EmailEvents` require the corresponding Defender telemetry and supported integrations. Run these in Defender XDR Advanced Hunting, or confirm that the relevant data is available through your Sentinel/Defender integration.
- **Schema differences:** Operation names, risk fields, and event values can vary. Inspect real records and current Microsoft schema documentation before scheduling rules.

## Workflow

1. Open the KQL query and its matching investigation playbook.
2. Confirm the data-source prerequisites and run it over a controlled time range in an authorised lab.
3. Inspect representative events, validate field values, and tune thresholds.
4. Correlate identity, endpoint, email, and audit evidence.
5. Convert validated logic into the appropriate Sentinel analytics rule or Defender detection workflow.
6. Configure entity mapping, severity, incident grouping, suppression, and response instructions.
7. Record test date, outcome, false positives, and query version.

## Important limitations

- Multiple-country sign-ins are an indicator, not proof of impossible travel. VPNs, proxies, mobile networks, and geolocation errors can cause false positives.
- A process name or command-line pattern is not proof of malicious execution.
- A mailbox rule or OAuth consent event requires context and approval checks.
- Risk fields and audit operation names depend on licensing, ingestion, and tenant configuration.
- Thresholds are illustrative and should be baselined per organisation.

## Author

**Uday Kumar** — Cybersecurity / SOC Analyst portfolio

- GitHub: [@uday0103](https://github.com/uday0103)
- LinkedIn: [Uday Kumar](https://www.linkedin.com/in/uday-kumar-botlagunta-0b5564348)
- Portfolio: [Personal portfolio](https://uday-kumar-portfolio-three.vercel.app/)

## References

- [Microsoft Sentinel data connectors](https://learn.microsoft.com/azure/sentinel/connect-data-sources)
- [Kusto Query Language documentation](https://learn.microsoft.com/azure/data-explorer/kusto/query/)
- [Microsoft Defender XDR advanced hunting schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables)
- [MITRE ATT&CK](https://attack.mitre.org/)

## License

Released under the MIT License. See [LICENSE](LICENSE).
