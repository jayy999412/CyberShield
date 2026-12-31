# Operator guide
After setup and verification, open the loopback console. Select First run setup and enter the one-time terminal code with a dedicated administrator email and password. Sign in. User Management creates additional accounts. Inspect a row and choose Edit to change access. Sessions lists session IDs. Revoke session invalidates a selected personal session.

## Training
Select SIMULATION in the dataset selector and open Overview. Administrators can also use the same Simulation Control Panel under System Monitoring. Live Security Events and Settings link back to the panel. Other roles can view the current training status.

Choose Mixed for rotation or select one scenario. The number in parentheses is the batch size. Set a whole interval from 3 to 300 seconds (default 5). Start Simulation generates a batch immediately. Pause Simulation retains the position. Resume Simulation schedules the next batch after the interval. Generate Sample Events creates one batch while stopped or paused. Stop Simulation resets rotation and keeps stored history. Switching pages or datasets does not stop the server timer. Restarting the backend always leaves it stopped.

The count covers all retained Simulator records regardless of dashboard date range. Normal activity may produce no alert. Enabled rules, thresholds, suppression and cooldowns govern alerts. Collector interruptions with new alerts open a synthetic incident. For other alerts, use Create incident in Security Alerts. Rules are shared. Indicator imports and matches are isolated by dataset. Switch back before reviewing live records. Do not authorize live host sampling without owner permission.

## Collection
Use Live Security Events and Submit or import events. Paste an authorized JSON array, CSV with headers, or text lines. Windows mode accepts an array of metadata objects containing only Id, TimeCreated (ISO timestamp), MachineName and RecordId. There is no direct Windows log subscription. Administrators can configure named application push sources in Settings.

## Optional collectors
Only enable after authorization. In Live records, open System Monitoring. Each scheduled input has independent start, pause and stop controls. Sampling occurs every 30 seconds. Pause preserves the baseline. Stop clears it. Restarting the API leaves all jobs off.

- Events and Windows jobs accept pre-sanitized JSON arrays in data/inbox/events.json and data/inbox/windows.json respectively. Supply complete exports of at most 50 entries and 100,000 bytes using the above formats. Use stable timestamps and replace the export atomically. No arbitrary path is accepted.
- Integrity hashes the web and API package.json files, apps/api/prisma/schema.prisma and apps/web/index.html. The first sample establishes a baseline. Later changes create events without storing file contents.
- Network reads only aggregate Windows IPv4 TCP counters. Existing connections are a gauge. Failed connections and retransmitted segments are cumulative. No network requests are sent.

## Investigations
Inspect detection details for related event IDs, rule conditions and factors. Search Live Security Events by ID. Triage an alert to assign, acknowledge, investigate, suppress or resolve it. Use available assignee IDs. Create an incident from one or more comma-separated alert IDs. Advance one lifecycle stage at a time with notes, evidence references and a remediation recommendation. All interventions require human review.

## Intelligence and reporting
Import CSV or JSON with type (IP, Domain, URL or Hash), value, category, source, confidence 0–100, severity 0–4 and first, last, expires ISO dates. Indicators are compared locally. Choose a report, range and format. PDF downloads a local file. Print opens the browser print dialog. Exports contain operational data and must remain protected. Audit Logs offers a local chain check. Set retention before manually pruning eligible records.
