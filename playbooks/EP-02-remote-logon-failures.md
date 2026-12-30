# EP-02 — Repeated Remote Logon Failures

## Scenario
A device records repeated failed remote logon attempts against one or more accounts. This can indicate password guessing or probing of an exposed endpoint.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceLogonEvents`.
- Requires Defender for Endpoint telemetry.
- The query filters `ActionType == "LogonFailed"` and remote logon types. Confirm the actual ActionType and LogonType values in your tenant.

## KQL
See [remote-logon-failures.kql](../detections/endpoint/EP-02-remote-logon-failures.kql).

## Expected alert
Device, remote IP, targeted account, failure count, distinct accounts, logon types, and failure reasons.

## Triage
Check whether the device is a server or workstation, whether the source IP is internal or external, the account sensitivity, logon type, and nearby successful logons. Correlate with firewall/VPN and identity logs.

## Mitigation
Restrict remote access to approved networks, enforce MFA where supported, disable legacy remote access, apply account lockout and rate-limiting controls, and investigate confirmed compromised accounts.

## ATT&CK
- T1110.001 — Password Guessing.
- T1021 — Remote Services.

## Tuning
Management systems, vulnerability scanners, and misconfigured services may generate repeated failures. Baseline known scanners and admin jump hosts; do not blindly suppress unknown IPs.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
