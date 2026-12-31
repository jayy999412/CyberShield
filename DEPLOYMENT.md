# Free demonstration deployment

Use a new dedicated project for synthetic training only. Never upload local data, caches, log files, credentials or .env files. Only deploy from the reviewed Git commit. Do not select paid plans, disks or add-ons.

1. Reserve a Vercel project on Hobby for an eligible personal portfolio. Import the repository with the root directory set to the repository root. Note the stable production domain. Choose Node 24.x and the Other framework preset. The first build will refuse to proceed until VITE_API_URL is configured.
2. On Render, create a Blueprint from render.yaml. Check that the Node web service is Free. Set WEB_ORIGIN to the exact stable Vercel HTTPS origin without a path or trailing slash. Supply JWT_SECRET privately using 32 cryptographically random bytes encoded as 64 hexadecimal characters. Render generates ADMIN_SETUP_CODE for the Blueprint. When configuring a service manually, generate an independent second 64-character hexadecimal value for ADMIN_SETUP_CODE. Do not reuse the signing secret. Do not place them in Vercel or client code.
3. Render installs workspace dependencies, generates Prisma Client, builds NestJS, creates the SQLite file if absent, deploys migrations, and binds to the provided PORT. Check /api/v1/health. Set VITE_API_URL on Vercel to the exact Render HTTPS origin without a path or trailing slash. Redeploy Vercel. vercel.json builds apps/web/dist and rewrites SPA routes.
4. Use the private setup value from Render's secret environment controls for first-run setup. Use synthetic identities and demo-only passwords. Verify the signed-out route, login, simulation selector, WebSocket connectivity, report export and logout. Do not share privileged access. Preview domains are intentionally excluded.
5. The frontend connects directly to the HTTPS API and upgrades Socket.IO to WSS. Cross-site cookie blocking may require another login after refresh. For reliable persistent sessions use same-site domains. Never relax the origin allowlist.

Render Free spins down after 15 minutes of inactivity. Allow about a minute for a cold start. The SQLite file is ephemeral and can disappear on spin-down, redeploy or restart. Treat all accounts, audit rows and demo history as disposable. Reinitialize only with the private setup secret. Rotate secrets if exposed. Cloud mode disables collectors and manual event ingestion. It does not provide a durable production security service.

References: [Render Free](https://render.com/docs/free), [Blueprint reference](https://render.com/docs/blueprint-spec), [Vercel rewrites](https://vercel.com/docs/rewrites).

## Manual dashboard settings

Use repository jayy999412/CyberShield, branch main, root directory unchanged. Never configure a paid instance or disk.

### Render
- Runtime Node, Free, health check /api/v1/health. Leave PORT platform-managed.
- Build: `npm ci --include=dev -w apps/api --include-workspace-root && npm run generate -w apps/api && npm run build -w apps/api`
- Start: `node scripts/cloud-db.cjs && npm run migrate -w apps/api && node apps/api/dist/main.js`
- Private environment: NODE_VERSION=24, NODE_ENV=production, CYBERSHIELD_CLOUD=true, WEB_ORIGIN, JWT_SECRET, ADMIN_SETUP_CODE. WEB_ORIGIN must equal the Vercel production origin with no path, wildcard or trailing slash.

### Vercel
- Install: `npm ci --include=dev -w apps/web --include-workspace-root`
- Build: `node scripts/check-origin.cjs && npm run build -w apps/web`
- Output apps/web/dist. Set VITE_API_URL to the public HTTPS origin of the API without a trailing slash or path. Do not put secrets in VITE variables.
- After a domain change, update both origins and redeploy. Socket.IO uses the API origin directly.

## Cloud security and data scope
The backend validates both secrets at startup without logging their contents. Use a password manager to generate independent random values. The signing key must be at least 48 characters, and the setup code 32?128 characters. Setup allows five requests per minute per throttler tracker. Never reuse the setup code as a password. A database reset makes first-run setup available again. Keep the setup code private for the lifetime of the service and rotate it if disclosed.

Cloud queries and reports always use simulation data. Live writes, collector inventory, configuration and non-simulator jobs are prohibited, including for administrators. Pruning only touches eligible synthetic events in cloud mode. Synthetic Health reports summarize simulated resource and interruption events, never operating system telemetry. Security controls, accounts, configuration and audit entries are still real service state. Use a dedicated, empty demonstration database. Do not copy personal data to Render.

## Release risk review

The release audit reported four high production findings from two advisories. Prisma 7.10.1 pulls in effect 3.20.0 through its configuration package (GHSA-7589-6fvf-x4pw) and mysql2 3.24.4 (GHSA-f763-mv98-7rv9). No exposed template-literal decoding or MySQL query path was identified in this SQLite demo. Keep configuration trusted. The full audit also reported 18 moderate findings in glob and minimatch tooling chains. Run builds only from reviewed sources. Recheck upstream versions and retest migrations before changing Prisma. This assessment covers a disposable synthetic demo only.
