# HTTP API
Base http://127.0.0.1:3010/api/v1. Swagger route /api/docs. All writes use JSON with X-CyberShield set to 1. Send Authorization Bearer access token on protected routes. Browser requests use the exact loopback web origin. 128 KiB JSON limit. Errors include a correlation ID.

| Routes | Operations |
|---|---|
| GET health | Public database check |
| POST auth/setup, auth/login, auth/refresh | Email and password, setup also needs code. Refresh uses HttpOnly cookie. |
| GET auth/me, auth/sessions and POST auth/logout | Own identity, sessions and revocation by optional session id |
| GET/POST users, POST users/update | Administrator account lifecycle |
| GET dashboard, events, detections | Summary, normalized logs and detection matches |
| POST events | Submit rows or format and content, optional configured source |
| GET/POST rules, POST rules/test | Configurations, versioned saves and predicate tests |
| GET/POST alerts | Listing, status, suppression and assignment |
| GET/POST incidents, POST incidents/update | Create from alert IDs and append case history |
| GET/POST monitoring, GET monitoring/network | Read samples, control jobs, inspect submitted network metadata |
| GET/POST assets, GET assets/assignees | Criticality and eligible assignee IDs |
| GET/POST collectors | Administrator push-source controls |
| GET/POST intelligence, POST intelligence/update | Indicator inventory, batch import, activation and expiration |
| GET/POST reports | Own export history and generation |
| GET audit, audit/verify | Administrator read and chain check |
| GET/POST settings, POST settings/prune | Retention days and confirmed pruning |

Paged endpoints use page starting at 1, 25 rows, order asc or desc. Supported filters vary by route. Use sim=true for training history, from/to ISO dates, q search and severity 0–4. Default window 24 hours.

POST monitoring accepts mode host, simulation, events, windows, integrity or network and action start, pause or stop. All modes require administrator access. Non-simulation starts require approved set to true after explicit operator authorization. No path or command is configurable by the request. GET monitoring includes jobs for the live scope.

For mode simulation, POST monitoring accepts action start, pause, resume, stop or sample. Optional seconds is an integer from 3 to 300. Optional scenario is mixed, login_success, login_failed, abnormal_auth, unauthorized, resource_high, file_changed, collector_down or network_suspicious. GET dashboard?sim=true and GET monitoring?sim=true expose training with state, generated, scenario, choices, seconds, step and error. Sample writes one batch without starting a timer. Only an administrator may send commands.

POST reports accepts format PDF and returns structured summary, rows and incidents. The web client generates the PDF file. API-only callers receive JSON.

Example POST events payload
```json
{"rows":[{"type":"application","host":"authorized-app","message":"Service ready","severity":0}]}
```
Supply occurred in ISO format for idempotent retries. A manually submitted record without time is treated as a new observation. Socket.IO handshake uses auth.token and browser origin. Listen for change.

## Indicator scope
Send sim as a boolean alongside format and content, outside the indicator array. Omission defaults to live. Supply the same scope for updates. Administrators can review unclassified imports with GET /api/v1/intelligence/legacy and assign each with POST /api/v1/intelligence/classify using id and sim. Legacy review is local only.
