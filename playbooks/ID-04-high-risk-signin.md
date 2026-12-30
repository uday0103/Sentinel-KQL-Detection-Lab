# ID-04 — High-Risk Sign-in Events

## Scenario
Identify sign-ins that carry a high risk level in the Entra sign-in telemetry available to the Sentinel workspace.

## Data source and prerequisites
- Microsoft Sentinel `SigninLogs`.
- Risk properties depend on Entra ID licensing, log type, and connector schema. Confirm that `RiskLevelDuringSignIn` is available and populated in your workspace before use.
- The query checks both failed and successful events; the result includes the result code for context.

## KQL
See [high-risk-signin.kql](../detections/identity/ID-04-high-risk-signin.kql).

## Expected alert
User, IP, application, risk level, risk state, sign-in result, and event timestamp.

## Triage
Review Entra Identity Protection detections, user risk, sign-in risk, authentication details, device compliance, location, and Conditional Access outcome. Correlate with endpoint and email alerts.

## Mitigation
Follow the identity team's risk remediation process. Depending on evidence, require secure password reset, revoke sessions, enforce MFA, or block sign-in pending investigation.

## ATT&CK
- T1078 — Valid Accounts.

## Tuning
Confirm the exact risk field values in the tenant. Do not assume missing or null risk fields mean a low-risk sign-in.

## Validation status
Authored for lab use; **not validated against a live tenant in this repository**.
