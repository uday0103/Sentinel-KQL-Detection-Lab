# EP-04 — Possible Lateral Movement Across Multiple Devices

## Scenario
A single account records successful remote logons to several devices from the same remote IP within a short time window. This can be consistent with an operator moving between systems using Remote Desktop or other remote services.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting table: `DeviceLogonEvents`.
- Requires Microsoft Defender for Endpoint device logon telemetry from the relevant devices.
- The query uses successful events (`ActionType == "LogonSuccess"`) and remote-oriented logon types (`RemoteInteractive` and `Network`). Confirm the values and coverage in your tenant.
- `DeviceName` represents the device on which the logon event was recorded. `RemoteIP` is used as the source indicator where available.

## KQL
See [lateral-movement-multi-device.kql](../detections/endpoint/EP-04-lateral-movement-multi-device.kql).

## Expected alert
A row containing the account, remote IP, 15-minute window, number of target devices, target device list, logon types, and first/last observed timestamps. The initial threshold is three or more target devices in one window.

## Triage
1. Confirm whether the account is a privileged or service account and whether the activity is expected.
2. Validate the source IP against jump servers, VPN gateways, management hosts, and approved admin workstations.
3. Review the target device list, device criticality, and whether the same account normally accesses these systems.
4. Pivot into process, network, and authentication telemetry around the logon events.
5. Look for suspicious remote service use, unusual parent processes, new services, scheduled tasks, and subsequent privilege changes.

## Mitigation
If the activity is unauthorised, follow the incident response process: contain affected endpoints where justified, revoke sessions or disable/reset compromised credentials, restrict remote administration paths, and review privileged access. Preserve evidence before remediation when required.

## ATT&CK
- T1021 — Remote Services.
- T1021.001 — Remote Desktop Protocol (when the observed logon type and supporting evidence indicate RDP).

## Tuning / false positives
IT administrators, helpdesk teams, deployment tools, vulnerability scanners, and jump servers can legitimately access many devices. Baseline approved admin accounts and source systems. Do not treat a shared VPN or NAT IP as an attacker identity without corroborating evidence.

## Validation status
Authored for Defender XDR Advanced Hunting; **not validated against a live tenant in this repository**.
