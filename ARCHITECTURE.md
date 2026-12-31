# Architecture
The web workspace renders a React Router console. TanStack Query caches REST reads by data scope, filter and page. A Socket.IO change event carries only the scope and alert count. Clients fetch details through the authorization guard. Socket authorization is rechecked every ten seconds.

The API is a single NestJS process. Auth handles credentials and sessions. Operations handles ingestion, dashboard queries, rules and cases. Monitor handles optional sampling, simulation and indicator imports. Admin handles audits, retention and reports. Shared package reserved for future extracted contracts.

## Processing
1. Restrict origin, request type, JSON size, token, role and DTO.
2. Admit at most 16 serialized jobs, each batch up to 50 records.
3. Parse approved fields, normalize dates and severity, redact and fingerprint.
4. Within each event transaction, resolve the asset, persist the event, match indicators, correlate rule windows, score, deduplicate alerts and create notifications.
5. Publish a scope invalidation after processing. Explicit refresh or periodic refetch recovers missed updates.

Partial batches can commit if a later event fails. Retry with the same event timestamps. There is no durable job broker. The serialized writer assumes a single API instance.

## Optional inputs and export
The administrator separately authorizes each read-only job. jobs.ts schedules 30-second samples, avoids overlapping runs, and sends accepted events through the existing serialized pipeline. passive.ts restricts file access to a fixed manifest and reads aggregate Windows TCP counters only for an approved job. The UI converts the server's filtered report to a paginated PDF locally.

## Detection
Fixed predicates only. No submitted code or remote lookup. Risk adds severity × 8, rounded confidence × 0.15, frequency × 2 capped at 12, criticality × 2, up to 8 related points, up to 8 history points and 20 for an indicator. Total capped at 100. Bands start at 0, 20, 40, 60 and 80. These are triage heuristics, never compromise probabilities.
