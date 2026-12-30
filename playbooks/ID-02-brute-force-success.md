# ID-02 — Repeated Failures Followed by Successful Sign-in

## Scenario
A user account experiences repeated failed sign-ins from one IP, followed by a successful sign-in from the same IP within the same 30-minute bucket. This pattern can indicate password guessing followed by account access.

## Data source and prerequisites
- Microsoft Sentinel `SigninLogs`.
- Entra ID sign-in logs connected to Sentinel.
- The query groups on user, IP, and 30-minute time bucket. It is a correlation heuristic; events crossing a bucket boundary may not correlate.

## KQL
See [brute-force-success.kql](../detections/identity/ID-02-brute-force-success.kql).

## Expected alert
User, source IP, 30-minute window, failed-attempt count, and successful sign-in timestamp.

## Triage
Check the user, application, device, location, authentication details, MFA result, Conditional Access, and subsequent activity. Validate whether the success was expected and whether the IP is trusted.

## Mitigation
For confirmed compromise, reset credentials, revoke sessions, require strong MFA, investigate persistence and mailbox activity, and block the source where appropriate.

## ATT&CK
- T1110.001 — Password Guessing.
- T1078 — Valid Accounts.

## Tuning
Exclude known test accounts and expected authentication retry patterns only after review. A success after failures is not automatically malicious.

## Validation status
Authored for lab use; **not validated against a live tenant in this repository**.
