# EM-01 — Threat-Labelled Email Attachment

## Scenario
Find email attachments that have a provider threat verdict indicating malware or phishing, then enrich them with the associated email event.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `EmailAttachmentInfo` and `EmailEvents`.
- Requires Microsoft Defender for Office 365 telemetry.
- Confirm current column names and table availability in the Defender portal schema reference.

## KQL
See [threat-labelled-attachment.kql](../detections/email/EM-01-threat-labelled-attachment.kql).

## Expected alert
Attachment timestamp, filename, extension, file hash (when populated), verdict, detection method, sender, recipient, subject, and delivery action.

## Triage
Review sender authenticity, recipients, message subject, URL and attachment telemetry, post-delivery events, detonation results, and whether the file was opened. Hash values may be absent; do not treat a missing SHA-256 as benign.

## Mitigation
Use the tenant's email security workflow to investigate, quarantine or purge confirmed malicious messages, block validated indicators, and assess impacted endpoints and users. Communicate with affected users where needed.

## ATT&CK
- T1566.001 — Spearphishing Attachment.

## Tuning / limitations
This query looks for provider verdict text containing malware or phish. Verify actual verdict values in your tenant. File extensions alone are not a malware verdict.

## Validation status
Authored for Defender XDR Advanced Hunting; **not validated against a live tenant in this repository**.
