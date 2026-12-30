# EP-08 — Repeated Outbound Connections Over Non-Standard Ports

## Scenario
Identify repeated successful outbound connections from an endpoint to a remote IP over ports outside a basic list of common services. Such activity may be associated with command-and-control, tunnelling, or unauthorised remote tools, but non-standard ports are also used by legitimate applications.

## Data source and prerequisites
- Microsoft Defender XDR Advanced Hunting: `DeviceNetworkEvents`.
- Requires Microsoft Defender for Endpoint network telemetry.
- The query uses a one-hour lookback and a connection-count threshold. The excluded port list is illustrative and must be adapted to the organisation.

## KQL
See [EP-08-unusual-outbound-network-connections.kql](../detections/endpoint/EP-08-unusual-outbound-network-connections.kql).

## Expected alert
Device, account, initiating process, process hash, remote IP, observed ports, first/last seen times, and connection count.

## Triage
1. Validate the remote IP, port, protocol, and destination ownership/reputation using approved threat-intelligence sources.
2. Inspect the initiating process path, signer, hash, parent process, and prevalence across the estate.
3. Review DNS lookups and nearby process/network events for the same device.
4. Determine whether the destination and port are expected for the application or business workflow.
5. Correlate with proxy, firewall, DNS, and endpoint alerts where available.

## Mitigation
If unauthorised communication is supported by evidence, block the destination through approved network controls, isolate the affected endpoint when warranted, and investigate persistence and possible data access. Preserve relevant logs and process evidence.

## ATT&CK
- T1571 — Non-Standard Port (possible technique; a port number alone is not proof of command-and-control).

## Tuning / limitations
Legitimate applications may use non-standard ports. The query does not establish maliciousness or identify encrypted payload content. Validate ActionType values, port exclusions, and thresholds in the target tenant.

## Validation status
Authored for Defender XDR Advanced Hunting; not validated against a live tenant in this repository.
