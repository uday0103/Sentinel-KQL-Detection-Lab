# CL-01 — OAuth Application Consent and Permission Grant Activity

## Scenario
Monitor application consent and permission-grant audit events. Unreviewed consent can allow an application to access organisational data or act with delegated/application permissions.

## Data source and prerequisites
- Microsoft Sentinel table: `AuditLogs`.
- Entra audit logs must be connected to Sentinel.
- Operation names differ across event types and service updates. The query uses broad matching and returns target resources for analyst inspection rather than assuming a fixed JSON layout.

## KQL
See [oauth-consent-grant.kql](../detections/endpoint/EP-01-suspicious-powershell.kql).

## Expected alert
Timestamp, operation, initiating actor, result, target resources, and correlation ID.

## Triage
Identify the app/service principal, publisher, verified publisher status, requested permissions, actor, consent type, affected users, and whether the grant was approved. Review app sign-ins and service principal activity.

## Mitigation
Revoke unauthorised consent or permission grants using approved Entra procedures, disable or remove malicious service principals, review affected data access, and restrict user consent according to organisational policy.

## ATT&CK
- T1098.003 — Additional Cloud Roles (where role/permission manipulation applies).
- T1528 — Steal Application Access Token (investigation context; not directly proven by this audit event).

## Tuning
Approved enterprise app onboarding can generate these events. Maintain an approved application process and validate exact operation names and target resources before deployment.

## Validation status
Authored for lab use; not validated against a live tenant in this repository.
