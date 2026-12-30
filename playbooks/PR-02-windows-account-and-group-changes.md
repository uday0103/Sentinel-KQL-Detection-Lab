# PR-02 — Windows Account Creation and Security-Group Changes

## Scenario
Monitor Windows Security events for account creation and additions to security-enabled groups. Unexpected accounts or group membership changes may provide persistence or elevated access.

## Data source and prerequisites
- Microsoft Sentinel table: `SecurityEvent`.
- Windows Security Events must be collected and forwarded to the workspace, including the relevant event IDs.
- Event IDs used: 4720 (user account created), 4728 (member added to a global security group), 4732 (member added to a local security group), and 4756 (member added to a universal security group).

## KQL
See [PR-02-windows-account-and-group-changes.kql](../detections/privilege/PR-02-windows-account-and-group-changes.kql).

## Expected alert
Timestamp, computer, event ID, activity, actor account, target account, and member information where populated.

## Triage
1. Identify the actor and target account/member, including the group name from the raw event details.
2. Confirm whether the change was requested and approved through the organisation's identity or change-management process.
3. Determine whether the target group grants administrative or other sensitive permissions.
4. Review nearby logons, process creation, remote administration, and other account changes.
5. Check whether the account is newly created, enabled, used interactively, or associated with unusual activity.

## Mitigation
If unauthorised, disable or remove the affected account or group membership through approved identity administration, rotate exposed credentials where appropriate, and review activity performed with the account. Preserve the original event records.

## ATT&CK
- T1136.001 — Create Account: Local Account.
- T1098 — Account Manipulation.

## Tuning / limitations
Legitimate IT administration and software deployment can create accounts or change group membership. Event 4720 does not by itself prove privilege escalation; group names and effective permissions must be reviewed. Confirm that the required event fields are populated in the workspace.

## Validation status
Authored for Sentinel; not validated against a live tenant in this repository.
