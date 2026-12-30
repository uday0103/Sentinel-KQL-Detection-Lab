# Detection Tuning Guide

Detection thresholds in this project are illustrative. Tune against a representative baseline before creating incidents automatically.

## General approach
- Measure normal event volume by hour, business unit, application, and network egress.
- Validate source fields and event semantics before filtering.
- Prefer stable entity identifiers over display names where available.
- Exclude trusted infrastructure only after ownership and usage are confirmed.
- Keep exclusions narrow, documented, reviewed, and time-bounded.
- Monitor alert volume and analyst disposition after deployment.

## Detection-specific considerations

| Detection | Potential benign cause | Tuning idea |
|---|---|---|
| Password spray | Shared NAT, VPN, identity gateway | Baseline distinct-account count per source IP |
| Brute force then success | User mistypes password, password manager retries | Tune failures and correlation window; review auth detail |
| Multiple-country sign-in | VPN, proxy, mobile routing, geolocation error | Treat as low-confidence lead; enrich with device/session context |
| High-risk sign-in | Risk-field availability and value changes | Confirm schema and use risk events from Identity Protection |
| Suspicious PowerShell | IT automation, software deployment, admin scripts | Add signer, parent process, device group, and script context |
| Threat-labelled attachment | Provider verdict updates or repeated telemetry | Review threat verdict values and email delivery state |
| Inbox rule activity | Legitimate user or admin rule management | Baseline actors and review destination/action parameters |
| Privileged role activity | Approved PIM activation or admin change | Correlate requester, approver, ticket, role, and activation type |

Do not suppress a detection solely because an event is frequent. Validate whether the underlying behaviour is safe.
