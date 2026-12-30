# Sentinel KQL Detection Lab

A practical detection-engineering portfolio project built around Microsoft Sentinel, Microsoft Entra ID, and Microsoft Defender XDR. The lab focuses on writing, explaining, tuning, and operationalising KQL detections from a SOC analyst's perspective.

> **Scope note:** These are starting-point detection examples, not production-ready rules. Validate table availability, column names, event semantics, thresholds, and query performance in your own tenant before enabling analytics rules. No query in this repository is claimed to have been executed in a live customer tenant.

## What this lab demonstrates

- Translating attack behaviour into observable detection logic.
- Writing KQL with aggregation, joins, parsing, and time windows.
- Identifying required telemetry and documenting schema assumptions.
- Producing actionable alert fields and SOC triage steps.
- Mapping detections to MITRE ATT&CK and recommending mitigations.
- Tuning thresholds and documenting likely false positives.

## Detection catalogue

| ID | Detection | Data source | ATT&CK mapping |
|---|---|---|---|
| ID-01 | Password spray | Sentinel `SigninLogs` | T1110.003 |
| ID-02 | Brute force followed by success | Sentinel `SigninLogs` | T1110.001 |
| ID-03 | Multiple-country sign-in heuristic | Sentinel `SigninLogs` | T1078 |
| ID-04 | High-risk sign-in | Sentinel `SigninLogs` risk fields | T1078 |
| EP-01 | Suspicious PowerShell command line | Defender XDR `DeviceProcessEvents` | T1059.001 |
| EM-01 | Threat-labelled email attachment | Defender XDR `EmailAttachmentInfo` + `EmailEvents` | T1566.001 |
| EM-02 | Suspicious inbox rule activity | Sentinel `OfficeActivity` (audit ingestion required) | T1114.003 |
| PR-01 | Privileged role assignment activity | Sentinel `AuditLogs` | T1098 |

Each detection folder contains a query file and an analyst-facing README covering the scenario, data requirements, expected output, triage, mitigation, and tuning.

## Repository layout

```text
detections/
  identity/
    password-spray/
    brute-force-success/
    multi-country-signin/
    high-risk-signin/
  endpoint/
    suspicious-powershell/
  email/
    threat-labelled-attachment/
    inbox-rule-activity/
  privilege/
    privileged-role-assignment/
docs/
  deployment-and-validation.md
  triage-playbook.md
  tuning-guide.md
```

## Data source requirements

- **Microsoft Sentinel workspace:** Entra ID connector / diagnostic settings must send sign-in and audit data to the workspace for `SigninLogs` and `AuditLogs`.
- **Office activity:** `OfficeActivity` requires the relevant Microsoft 365/Office 365 data connector and audit events.
- **Defender XDR hunting tables:** `DeviceProcessEvents`, `EmailAttachmentInfo`, and `EmailEvents` are populated by the corresponding Defender services. Run those queries in Defender XDR Advanced Hunting, or use the supported Sentinel/Defender portal integration and confirm the tables are available in the query experience you use.

## How to use

1. Open the relevant detection folder and read its README.
2. Confirm the required connector, table, and columns exist in your environment.
3. Run the query as a hunting query over a controlled time range.
4. Review returned events and tune exclusions, grouping keys, and thresholds.
5. Convert the validated logic into a Sentinel scheduled analytics rule or the appropriate Defender detection workflow.
6. Set entity mappings, severity, MITRE mapping, suppression, and incident grouping deliberately.
7. Test detection and response with benign simulations in an authorised lab.

See [deployment and validation](docs/deployment-and-validation.md), [triage playbook](docs/triage-playbook.md), and [tuning guide](docs/tuning-guide.md).

## Important limitations

- A geographic country change in a short interval is only an **impossible-travel indicator**, not proof of compromise. VPNs, proxies, mobile networks, and geolocation errors can produce false positives.
- Sign-in risk columns may be empty or unavailable depending on licensing, ingestion, and connector configuration.
- Defender XDR tables are not automatically present in every Sentinel workspace.
- Attachment detections here use provider verdict fields; file extension alone is not a reliable malware signal.
- An inbox-rule operation is suspicious context, not sufficient proof of malicious activity.
- Thresholds are illustrative and should be baselined per organisation.

## Author

**Uday Kumar** — Cybersecurity / SOC Analyst portfolio

- GitHub: [@uday0103](https://github.com/uday0103)
- LinkedIn: [Uday Kumar](https://www.linkedin.com/in/uday-kumar-0b5564348/)
- Portfolio: [Personal portfolio](https://uday-kumar-portfolio-three.vercel.app/)

## References

- [Microsoft Sentinel data connectors](https://learn.microsoft.com/azure/sentinel/connect-data-sources)
- [Kusto Query Language (KQL) documentation](https://learn.microsoft.com/azure/data-explorer/kusto/query/)
- [Microsoft Defender XDR advanced hunting schema](https://learn.microsoft.com/defender-xdr/advanced-hunting-schema-tables)
- [MITRE ATT&CK](https://attack.mitre.org/)

## License

Released under the MIT License. See [LICENSE](LICENSE).
