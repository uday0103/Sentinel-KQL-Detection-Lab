# ID-01 — Password Spray Detection

## Scenario
A source IP attempts to authenticate to many distinct user accounts in a short period. Password spraying commonly uses a small number of passwords across many identities to reduce account lockout risk.

## Data source and prerequisites
- Microsoft Sentinel table: `SigninLogs`.
- Entra ID sign-in logs must be connected to the workspace.
- This query counts failed sign-ins (`ResultType != "0"`) and distinct UPNs per source IP and 10-minute window.

## KQL
See [password-spray.kql](../detections/identity/ID-01-password-spray.kql).

## Expected alert
One row per IP and 10-minute period containing the attempt count, affected-account count, observed UPNs, applications, and result descriptions. The default threshold is at least 10 distinct accounts and 20 failed events; tune it to tenant baseline.

## Triage
1. Check whether the source IP belongs to a known corporate VPN, secure web gateway, or identity provider.
2. Review affected users, applications, sign-in result codes, and whether any attempts succeeded.
3. Pivot on the IP and affected UPNs across a wider time range.
4. Check Entra ID risk detections, MFA outcomes, device details, and Conditional Access results.

## Mitigation
Block or restrict the source when malicious, reset credentials for confirmed impacted accounts, revoke sessions where appropriate, enforce phishing-resistant MFA, and review Conditional Access policies. Avoid broad IP blocks without validating shared egress infrastructure.

## ATT&CK
- T1110.003 — Password Spraying.

## Tuning / false positives
Authentication gateways and NAT egress can aggregate many legitimate users behind one IP. Raise thresholds, add known trusted egress exclusions, and compare with normal application sign-in patterns.

## Validation status
Authored for lab use; **not validated against a live tenant in this repository**.
