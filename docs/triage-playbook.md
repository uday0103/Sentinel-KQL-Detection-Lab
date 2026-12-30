# SOC Triage Playbook

Use this workflow when a detection returns one or more results.

## 1. Validate the signal
Confirm that the query matched the intended behaviour and that the time range, grouping key, and threshold make sense. Check for duplicated or delayed telemetry.

## 2. Establish context
Identify the user, device, IP, application, mailbox, or privileged role involved. Determine whether the activity is expected, approved, and associated with known infrastructure.

## 3. Correlate
Pivot across identity, endpoint, email, and audit telemetry. Look for supporting evidence such as a successful sign-in after failures, suspicious process ancestry, malicious email verdicts, new forwarding destinations, or unapproved role changes.

## 4. Determine impact
Establish whether an account was accessed, a payload executed, messages were delivered or opened, data was forwarded, or privileges were used.

## 5. Contain and remediate
Follow the organisation's incident response authority and playbooks. Possible actions include session revocation, credential reset, endpoint isolation, email quarantine, rule removal, or role removal. Choose actions based on evidence and business impact.

## 6. Document
Record timestamps (UTC), entities, evidence, query version, investigation actions, decision rationale, false-positive explanation, and follow-up controls.
