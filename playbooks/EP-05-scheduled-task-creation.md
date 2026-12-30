# EP-05 — Potential Scheduled Task Creation

## Scenario
Detect command-line activity that creates or registers a Windows scheduled task. Scheduled tasks are a legitimate administration feature but can also be used to establish persistence or run commands at a chosen time.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceProcessEvents`.
- Requires Microsoft Defender for Endpoint process telemetry.
- The query looks for `schtasks.exe /create` and PowerShell ScheduledTasks cmdlets. It may not identify every task-creation method.

## KQL
See [EP-05-scheduled-task-creation.kql](../detections/endpoint/EP-05-scheduled-task-creation.kql).

## Expected alert
Timestamp, device, account, process, full command line, initiating process, and process hash where available.

## Triage
1. Extract the task name, action/command, trigger, and run-as account from the command line.
2. Check whether the creator is an approved administrator, deployment tool, or management agent.
3. Review the executable or script referenced by the task, its path, signature, and hash.
4. Correlate task creation with nearby downloads, suspicious PowerShell, new services, and sign-in activity.
5. Check whether the task ran and whether it created additional processes or network connections.

## Mitigation
For unauthorised persistence, follow incident response procedures to disable or remove the task, isolate the endpoint if warranted, investigate the task payload, and contain compromised accounts. Preserve relevant evidence before cleanup.

## ATT&CK
- T1053.005 — Scheduled Task.

## Tuning / limitations
Software installers, endpoint management platforms, backup agents, and administrators create scheduled tasks routinely. This query detects selected command-line patterns, not all task creation, and does not prove malicious intent. Tune using approved parent processes, accounts, and task names.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
