# CL-03 — High-Volume Cloud File Download Activity

## Scenario
Identify a high volume of cloud file-download events associated with one account in a short period. This may indicate bulk collection or data staging, but can also result from legitimate synchronisation, migration, or business activity.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `CloudAppEvents`.
- Requires supported cloud-app activity telemetry and the relevant Defender for Cloud Apps integration/licensing.
- ActionType values and object fields depend on the connected application and ingestion configuration.

## KQL
See [CL-03-unusual-cloud-file-download-volume.kql](../detections/cloud/CL-03-unusual-cloud-file-download-volume.kql).

## Expected alert
Account ID, time window, download-event count, sample object names, applications, and source IPs.

## Triage
1. Confirm the account owner, role, business function, and whether the activity was expected.
2. Review source IP, location, device, application, and session context where available.
3. Inspect the downloaded objects' sensitivity, volume, sharing status, and access permissions.
4. Compare the activity with normal user behaviour, scheduled sync clients, and approved migration jobs.
5. Correlate with unusual sign-ins, mailbox activity, OAuth grants, and endpoint events.

## Mitigation
If unauthorised collection is supported by evidence, revoke active sessions or tokens as appropriate, restrict the affected account, preserve audit evidence, and review whether downloaded data was subsequently shared or transferred. Follow the organisation's data-breach response process.

## ATT&CK
- T1530 — Data from Cloud Storage.

## Tuning / limitations
High download volume is not proof of exfiltration. Sync tools, migrations, and legitimate bulk work can trigger the threshold. Tune per application and user baseline; validate ActionType values and table availability before scheduling.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
