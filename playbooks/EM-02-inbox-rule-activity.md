# EM-02 — Suspicious Inbox Rule Activity

## Scenario
Identify mailbox rule creation or modification events. Attackers with mailbox access may create rules to hide, delete, or redirect messages.

## Data source and prerequisites
- Microsoft Sentinel table: `OfficeActivity`.
- Requires Microsoft 365 audit ingestion and mailbox audit events.
- The query looks for operation names containing inbox-rule activity and searches the `Parameters` dynamic payload for redirect, forward, delete, or move-related values. Confirm the exact operation and parameter representation in your tenant.

## KQL
See [inbox-rule-activity.kql](../detections/email/EM-02-inbox-rule-activity.kql).

## Expected alert
User, operation, client IP, mailbox, parameters, and audit timestamp.

## Triage
Check whether the mailbox owner or authorised admin made the change, inspect forwarding destinations and rule actions, correlate with sign-in anomalies, MFA changes, and suspicious email activity.

## Mitigation
Remove unauthorised rules, revoke sessions, reset credentials if compromise is supported, review forwarding settings and delegated access, and investigate impacted mailboxes.

## ATT&CK
- T1114.003 — Email Forwarding Rule.

## Tuning / limitations
Operation names and parameter schemas can differ across audit sources. This query is a hunting starting point; verify real records before deploying as an alert.

## Validation status
Authored for lab use; **not validated against a live tenant in this repository**.
