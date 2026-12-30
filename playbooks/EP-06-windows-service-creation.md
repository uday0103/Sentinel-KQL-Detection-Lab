# EP-06 — Potential Windows Service Creation

## Scenario
Identify command-line activity that creates a Windows service. Services are commonly installed by legitimate software, but an unexpected service with a suspicious binary path or account can indicate persistence or execution.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceProcessEvents`.
- Requires Microsoft Defender for Endpoint process telemetry.
- The query looks for `sc.exe create` and PowerShell `New-Service` command patterns. Other service-creation mechanisms may not be covered.

## KQL
See [EP-06-windows-service-creation.kql](../detections/endpoint/EP-06-windows-service-creation.kql).

## Expected alert
Timestamp, device, account, process, command line, initiating process, and process hash where available.

## Triage
1. Identify the service name, binary path, startup type, and service account from the command line and endpoint evidence.
2. Check the binary's location, signature, hash reputation, and creation time.
3. Confirm whether the service was installed by an approved software deployment or administrator.
4. Review the parent process and correlate with downloads, scheduled tasks, suspicious logons, and other endpoint events.
5. Determine whether the service started and what process activity followed.

## Mitigation
If unauthorised, contain the endpoint as appropriate, disable or remove the malicious service through approved response procedures, quarantine the payload, and investigate the account and related persistence. Preserve evidence before remediation where required.

## ATT&CK
- T1543.003 — Windows Service.

## Tuning / limitations
Installers, update agents, endpoint security products, and IT administrators create services routinely. The query detects selected process command lines, not every service installation, and does not prove malicious activity. Tune using known deployment tools, parent processes, and approved service paths.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
