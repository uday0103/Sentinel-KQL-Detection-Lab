# EP-01 — Suspicious PowerShell Execution

## Scenario
Detect process command lines that contain common high-risk PowerShell execution patterns such as encoded commands, hidden windows, or remote-content download indicators.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting table: `DeviceProcessEvents`.
- Requires Microsoft Defender for Endpoint telemetry.
- This is a Defender XDR hunting query. It is not a native Sentinel workspace query unless the relevant data is available through the supported Defender/Sentinel integration or ingestion design.

## KQL
See [suspicious-powershell.kql](../detections/endpoint/EP-01-suspicious-powershell.kql).

## Expected alert
Timestamp, device, account, process command line, initiating process, and process SHA-1 where available.

## Triage
Inspect the full process tree, parent process, user context, script content, network connections, file writes, signer/hash reputation, and related alerts. Determine whether the command is an approved admin script or unauthorised execution.

## Mitigation
Isolate the device when evidence justifies it, stop malicious processes, quarantine related files, disable compromised credentials, and perform endpoint investigation. Preserve evidence and follow incident response procedures.

## ATT&CK
- T1059.001 — PowerShell.
- T1027 — Obfuscated Files or Information (encoded commands may be an indicator, not proof).

## Tuning / limitations
Administrative automation and software deployment may legitimately use encoded or hidden PowerShell. Pattern matching is a triage signal; it does not establish malicious intent.

## Validation status
Authored for Defender XDR Advanced Hunting; **not validated against a live tenant in this repository**.
