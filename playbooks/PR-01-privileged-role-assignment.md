# PR-01 — Privileged Role Assignment Activity

## Scenario
Track Entra directory role assignment operations so analysts can review unexpected additions of privileged access.

## Data source and prerequisites
- Microsoft Sentinel table: `AuditLogs`.
- Entra audit logs must be connected to Sentinel.
- Activity display names vary by event source and tenant. The query uses a broad case-insensitive match for role and role-assignment activity; inspect actual values before relying on it.

## KQL
See [privileged-role-assignment.kql](../detections/privilege/PR-01-privileged-role-assignment.kql).

## Expected alert
Time, activity, initiating user/app, result, and target-resource JSON for investigation.

## Triage
Identify who initiated the change, what role/principal was affected, whether the change was approved, the request/change ticket, activation duration, and any related sign-in anomalies.

## Mitigation
Remove unauthorised role grants, apply least privilege and PIM approval/activation controls, revoke sessions or credentials if the actor is compromised, and review other changes made by the same principal.

## ATT&CK
- T1098 — Account Manipulation.

## Tuning / limitations
Role assignment event names vary. The query intentionally returns `TargetResources` as dynamic data for analyst review rather than assuming a fixed target-resource array structure.

## Validation status
Authored for lab use; **not validated against a live tenant in this repository**.
