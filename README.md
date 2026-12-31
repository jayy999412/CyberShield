# CyberShield

A TypeScript security operations console for investigating synthetic alerts and authorized local application events. Follow a record from ingestion to a scored detection, review its evidence, and track the investigation through closure.

**Stack** React 19, Vite, Tailwind CSS, TanStack Query, Recharts, NestJS 11, Socket.IO, Prisma 7 and SQLite. Node.js 24 and npm 11.

## Quick start
Use a fresh checkout with Node 24 x64. From the repository root, run sequentially:

```sh
npm ci
npm run generate -w apps/api
node -e "require('node:fs').mkdirSync('data',{recursive:true});new (require('node:sqlite').DatabaseSync)('data/cybershield.db').close()"
npm run migrate -w apps/api
npm run build
npm start -w apps/api
```

In another terminal run `npm start -w apps/web`. Open http://127.0.0.1:5178. Select **First run setup** with the one-time code printed by the local API and choose a unique password of 12–128 characters. Keep terminal output private. Restarting an uninitialized local API rotates the code. No default account is bundled.

For an existing database, make an offline backup before applying migrations. Migration 002 retains previous indicators without guessing which dataset they belong to. Administrators must classify them before they match again. See [API documentation](API_DOCUMENTATION.md).

## Try an investigation
1. Select **SIMULATION** on Overview. Choose repeated failed login records and generate a sample batch.
2. Review the rule and risk factors under Threat Detection. Open Security Alerts and create an incident.
3. Choose an eligible assignee, add a note and summary, then advance through the available stages. Recommendations require human review.
4. Export an incident report. Stop the simulator when finished. No live collectors are required.

## Capabilities
| Area | Modules |
|---|---|
| Access | Authentication and session rotation, role-based administration and audit integrity |
| Operations | Dashboard, event collection, real-time alerts, incident management |
| Analysis | Configurable rule detection, explainable risk scoring, scoped threat intelligence, reporting |
| Visibility | System health and passive network views with explicit local consent |

Risk scores are heuristics. No autonomous blocking or offensive actions are implemented.

## Verification
Run `npm test` for sequential API and web suites. Run `node tests/smoke.mjs` and `node tests/extensions.mjs` for lightweight checks. Use `npm run lint` with root tooling installed. Browser tests are optional and require a local browser installation.

[Architecture](ARCHITECTURE.md) · [Database](DATABASE_DESIGN.md) · [Operator guide](USER_GUIDE.md) · [Security](SECURITY.md) · [Deployment](DEPLOYMENT.md) · [Limitations](LIMITATIONS.md)

### Low-memory frontend verification
Run `npm run typecheck -w apps/web` to check the React application and then Vite and tests in separate processes. The normal web build runs both checks before bundling. The API test suite also verifies cloud restrictions, security headers, session cookies and a full synthetic incident lifecycle in a disposable SQLite database.

## Guest demo

Choose **Explore Live Demo** to browse a ten-minute synthetic investigation snapshot. Guest tickets use a separate process-local signing key and expire on restart. The browser discards the ticket after fetching the snapshot. Exit or reload to return to sign-in. Guests do not open a live socket or read or write any database records.
