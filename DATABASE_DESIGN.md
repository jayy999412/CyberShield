# SQLite design
Runtime file data/cybershield.db. API tests use randomized data/test-*.db files. Smoke checks use memory only. The initial migration creates 23 tables. Inspect apps/api/prisma/schema.prisma and prisma/migrations/001_initial/migration.sql under apps/api for the field definitions.

| Area | Tables and relations |
|---|---|
| Identity | User owns RefreshToken sessions. LoginAttempt includes unknown accounts. Unique email and token digest. |
| Events | Asset and LogSource are unique by name or host plus simulation flag. SecurityEvent references both and has a unique fingerprint. CollectorStatus references the source. |
| Detection | DetectionRule owns numbered DetectionRuleVersion snapshots. DetectionMatch joins rules to events and stores scoring details. |
| Response | Alert references a match. AlertHistory and Notification reference alerts. IncidentAlert uniquely joins Incident and Alert. IncidentNote and IncidentHistory retain analyst context. |
| Intelligence | ThreatIndicator has a unique canonical value per scope. Migration 002 preserves legacy imports without matching until reviewed. IndicatorMatch uniquely joins indicator and event. |
| Administration | SystemMetric, AuditLog, Report and SystemSetting retain samples, integrity chain, export metadata and policy. |

Integrity baselines and inbox snapshot digests are held in process memory. A stop discards them. Event fingerprints remain in SQLite until retention removes the event. TCP counter samples are network events. The Report row records the requested export, not confirmation of a successful browser download. No schema change is required for these additions.

Indexes cover timestamps, scope, foreign keys and common filters. Opaque JSON snapshots are stored as text. Cross-scope checks run at the application layer. Retention is manual and limited to old metrics and events without direct detection or indicator references. Referenced evidence, audit and histories are retained. Back up the dedicated offline database before future migrations. Do not reset a populated database.
