# EP-03 — Suspicious Living-off-the-Land Binary Execution

## Scenario
Identify execution of commonly abused Windows utilities when their command lines contain download, script execution, proxy execution, or remote-content indicators.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceProcessEvents`.
- Requires Defender for Endpoint process telemetry.
- The rule uses process names and command-line patterns as leads; it does not establish malicious intent.

## KQL
See [lolbin-execution.kql](../detections/endpoint/EP-03-lolbin-execution.kql).

## Expected alert
Device, account, process name, command line, initiating process, hash, and event timestamp.

## Triage
Review process ancestry, signer, command-line arguments, file and network events, destination reputation, and whether the activity is part of approved software deployment or administration.

## Mitigation
If malicious, isolate the endpoint under incident response procedures, contain related files and accounts, block validated indicators, and investigate persistence and lateral movement.

## ATT&CK
- T1218 — System Binary Proxy Execution.
- T1105 — Ingress Tool Transfer.

## Tuning
Utilities such as `rundll32.exe`, `regsvr32.exe`, and `mshta.exe` have legitimate uses. Tune using parent process, signer, command-line context, and device role.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
