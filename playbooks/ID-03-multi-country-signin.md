# ID-03 — Multiple-Country Sign-in Indicator

## Scenario
A user has successful sign-ins recorded from more than one country in a short interval. This can be a useful travel anomaly indicator for investigation.

## Data source and prerequisites
- Microsoft Sentinel `SigninLogs`.
- `LocationDetails` is expected to contain country metadata as a dynamic object. Confirm the actual schema in your tenant.
- The query uses a 2-hour window and only compares distinct country strings. It does **not** calculate physical travel speed or distance.

## KQL
See [multi-country-signin.kql](../detections/identity/ID-03-multi-country-signin.kql).

## Expected alert
User, IP addresses, country values, application names, and first/last event timestamps for a two-hour window.

## Triage
Validate VPN/proxy use, mobile carrier routing, device IDs, session details, user travel, and Entra risk detections. Compare with known sign-in history.

## Mitigation
Treat as an investigation lead. If compromise is supported by other evidence, revoke sessions, reset credentials, enforce strong MFA, and investigate further activity.

## ATT&CK
- T1078 — Valid Accounts.

## Tuning / limitations
Geolocation can be inaccurate, and VPNs commonly cause country changes. This is **not a definitive impossible-travel detector**. Prefer Entra Identity Protection risk detections when available.

## Validation status
Authored for lab use; confirm the `LocationDetails` schema and output in your workspace before scheduling.
