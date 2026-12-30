# Sentinel KQL Detection Lab

A practical detection-engineering portfolio project built around Microsoft Sentinel, Microsoft Entra ID, and Microsoft Defender XDR. This lab demonstrates how to translate attack behaviour into KQL, investigate results, map detections to MITRE ATT&CK, and recommend defensive actions.

> **Validation note:** These are detection starting points, not production-ready rules. Validate schemas, field values, thresholds, and performance in an authorised lab before deployment. Queries are authored but not claimed as tested in a live customer tenant.

## Detection catalogue

| ID | Detection | Data source | ATT&CK |
|---|---|---|---|
| ID-01 | Password spray | Sentinel `SigninLogs` | T1110.003 |
| ID-02 | Brute force followed by success | Sentinel `SigninLogs` | T1110.001 |
| ID-03 | Multiple-country sign-in indicator | Sentinel `SigninLogs` | T1078 |
| ID-04 | High-risk sign-in | Sentinel `SigninLogs` risk fields | T1078 |
| ID-05 | Authentication method change activity | Sentinel `AuditLogs` | T1098 |
| EP-01 | Suspicious PowerShell command line | Defender XDR `DeviceProcessEvents` | T1059.001 |
| EP-02 | Repeated remote logon failures | Defender XDR `DeviceLogonEvents` | T1110.001 |
| EP-03 | Suspicious LOLBin execution | Defender XDR `DeviceProcessEvents` | T1218 |
| EM-01 | Threat-labelled email attachment | Defender XDR `EmailAttachmentInfo` + `EmailEvents` | T1566.001 |
| EM-02 | Suspicious inbox rule activity | Sentinel `OfficeActivity` | T1114.003 |
| PR-01 | Privileged role assignment activity | Sentinel `AuditLogs` | T1098 |
| CL-01 | OAuth consent / permission grant activity | Sentinel `AuditLogs` | T1098.003 |

Every detection folder contains a `.kql` file and a README describing the scenario, prerequisites, expected alert, SOC triage, mitigation, ATT&CK mapping, and tuning considerations.

## Repository structure

```text
detections/
  identity/
    password-spray/
    brute-force-success/
    multi-country-signin/
    high-risk-signin/
    authentication-method-change/
  endpoint/
    suspicious-powershell/
    remote-logon-failures/
    lolbin-execution/
  email/
    threat-labelled-attachment/
    inbox-rule-activity/
  privilege/
    privileged-role-assignment/
  cloud/
    oauth-consent-grant/
docs/
  deployment-and-validation.md
  triage-playbook.md
  tuning-guide.md
```

## Data source requirements

- **Sentinel:** `SigninLogs` and `AuditLogs` require Entra ID sign-in/audit log ingestion. `OfficeActivity` requires the relevant Microsoft 365 audit connector and events.
- **Defender XDR:** `DeviceProcessEvents`, `DeviceLogonEvents`, `EmailAttachmentInfo`, and `EmailEvents` require the corresponding Defender telemetry. Run these in Defender XDR Advanced Hunting, or confirm that the relevant data is available through your Sentinel/Defender integration.
- **Schema differences:** Operation names, risk fields, and event values can vary. Inspect real records and current Microsoft schema documentation before scheduling rules.

## Workflow

1. Read the detection README and confirm its data-source prerequisites.
2. Run the query over a controlled time range in an authorised lab.
3. Inspect representative events, validate field values, and tune thresholds.
4. Correlate identity, endpoint, email, and audit evidence.
5. Convert validated logic into the appropriate Sentinel analytics rule or Defender detection workflow.
6. Configure entity mapping, severity, incident grouping, suppression, and response instructions.
7. Record test date, outcome, false positives, and query version.

Guides: [Deployment and validation](docs/deployment-and-validation.md) · [SOC triage playbook](docs/triage-playbook.md) · [Tuning guide](docs/tuning-guide.md)

## Important limitations

- Multiple-country sign-ins are only an impossible-travel **indicator**, not proof. VPNs, proxies, mobile networks, and geolocation errors can cause false positives.
- A process name or command-line pattern is not proof of malicious execution.
- A mailbox rule or OAuth consent event requires context and approval checks.
- Risk fields and audit operation names depend on licensing, ingestion, and tenant configuration.
- Thresholds are illustrative and should be baselined per organisation.

## Author

**Uday Kumar** — Cybersecurity / SOC Analyst portfolio

- GitHub: [@uday0103](https://github.com/uday0103)
- LinkedIn: [Uday Kumar](https://www.linkedin.com/in/uday-kumar-0b5564348/)
- Portfolio: [Personal portfolio](https://uday-kumar-portfolio-three.vercel.app/)

## References

- [Microsoft Sentinel data connectors](https://learn.microsoft.com/azure/sentinel/connect-data-sources)
- [Kusto Query Language documentation](https://learn.microsoft.com/azure/data-explorer/kusto/query/)
- [Microsoft Defender XDR advanced hunting schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables)
- [MITRE ATT&CK](https://attack.mitre.org/)

## License

Released under the MIT License. See [LICENSE](LICENSE).
