# ID-05 — Authentication Method Registration or Change

## Scenario
Monitor Entra audit events related to authentication method registration or changes. Unexpected changes may indicate an attacker attempting to establish or alter an authentication path after gaining access.

## Data source and prerequisites
- Microsoft Sentinel table: `AuditLogs`.
- Entra audit logs must be connected to the workspace.
- Activity names vary by tenant and service release. This query uses a text match and should be tuned after reviewing actual audit events.

## KQL
See [authentication-method-change.kql](../detections/identity/ID-05-authentication-method-change.kql).

## Expected alert
Timestamp, activity name, actor, result, target resources, and correlation ID.

## Triage
Confirm the user or administrator who initiated the change, the target account, whether the user expected the change, and whether there are related risky sign-ins, password resets, or unfamiliar devices.

## Mitigation
If unauthorised, remove the unexpected method using approved identity procedures, reset credentials as appropriate, revoke sessions, and review account activity. Require strong authentication and protect registration with Conditional Access where supported.

## ATT&CK
- T1098 — Account Manipulation.
- T1078 — Valid Accounts.

## Tuning
Helpdesk and self-service registration events can be legitimate. Validate operation names and actor/target fields before setting severity or automated response.

## Validation status
Authored for lab use; not validated against a live tenant in this repository.
