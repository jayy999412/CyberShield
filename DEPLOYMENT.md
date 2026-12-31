# Free demonstration deployment

Use a new dedicated project for synthetic training only. Never upload local data, caches, log files, credentials or .env files. Only deploy from the reviewed Git commit. Do not select paid plans, disks or add-ons.

1. Reserve a Vercel project on Hobby for an eligible personal portfolio. Import the repository with the root directory set to the repository root. Note the stable production domain. The first build will refuse to proceed until VITE_API_URL is configured.
2. On Render, create a Blueprint from render.yaml. Check that the Node web service is Free. Set WEB_ORIGIN to the exact stable Vercel HTTPS origin without a path or trailing slash. The Blueprint generates independent private JWT_SECRET and ADMIN_SETUP_CODE values. Do not place them in Vercel or client code.
3. Render installs workspace dependencies, generates Prisma Client, builds NestJS, creates the SQLite file if absent, deploys migrations, and binds to the provided PORT. Check /api/v1/health. Set VITE_API_URL on Vercel to the exact Render HTTPS origin without a path or trailing slash. Redeploy Vercel. vercel.json builds apps/web/dist and rewrites SPA routes.
4. Use the private setup value from Render's secret environment controls for first-run setup. Use synthetic identities and demo-only passwords. Verify the signed-out route, login, simulation selector, WebSocket connectivity, report export and logout. Do not share privileged access. Preview domains are intentionally excluded.
5. The frontend connects directly to the HTTPS API and upgrades Socket.IO to WSS. Cross-site cookie blocking may require another login after refresh. For reliable persistent sessions use same-site domains. Never relax the origin allowlist.

Render Free spins down after 15 minutes of inactivity. Allow about a minute for a cold start. The SQLite file is ephemeral and can disappear on spin-down, redeploy or restart. Treat all accounts, audit rows and demo history as disposable. Reinitialize only with the private setup secret. Rotate secrets if exposed. Cloud mode disables collectors and manual event ingestion. It does not provide a durable production security service.

References: [Render Free](https://render.com/docs/free), [Blueprint reference](https://render.com/docs/blueprint-spec), [Vercel rewrites](https://vercel.com/docs/rewrites).
