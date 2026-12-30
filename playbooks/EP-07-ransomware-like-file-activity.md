# EP-07 — Ransomware-Like High-Volume File Activity

## Scenario
Identify a burst of file creation, modification, or rename events from one process on a device. This behaviour can occur during ransomware activity, but also during backups, synchronisation, software updates, and bulk file operations.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceFileEvents`.
- Requires Microsoft Defender for Endpoint file-event telemetry.
- The query uses a one-hour lookback and groups events into ten-minute windows. Tune the event types and thresholds for the environment.

## KQL
See [EP-07-ransomware-like-file-activity.kql](../detections/endpoint/EP-07-ransomware-like-file-activity.kql).

## Expected alert
Device, account, initiating process, time window, event count, distinct file count, sample file paths, and hashes where available.

## Triage
1. Identify the initiating process, signer, hash, parent process, and user context.
2. Review file extensions, directory locations, rename patterns, and whether files were modified across multiple directories or shares.
3. Check for ransom notes, shadow-copy deletion, suspicious script execution, or security-tool tampering in nearby telemetry.
4. Compare the activity with approved backup, sync, deployment, and encryption software.
5. Correlate with network connections and other alerts from the same device and account.

## Mitigation
If malicious activity is supported by evidence, isolate the endpoint using approved response procedures, preserve volatile and file evidence where required, stop the malicious process, and follow the organisation's ransomware response and recovery plan. Do not delete evidence before collection.

## ATT&CK
- T1486 — Data Encrypted for Impact (investigation hypothesis; file activity alone does not prove encryption).

## Tuning / limitations
High-volume file operations are common in legitimate workloads. This query is a behavioural indicator, not a ransomware verdict. Thresholds, ActionType values, and telemetry coverage vary; validate them before enabling alerting.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
