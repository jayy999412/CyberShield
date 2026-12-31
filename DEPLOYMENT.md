# CyberShield cloud cutover

Local development and automated tests retain SQLite. The cloud service requires a dedicated Neon Free database. Never use a shared PostgreSQL project or a local PostgreSQL server.

## Before changing Render

Keep auto-deploy paused. Preserve the running SQLite records using an authorized private snapshot and verify a data transfer before switching. The included baseline migration creates tables only. It does not copy users, sessions or history. If no snapshot is possible, stop before any redeploy, restart or secret change that could discard records. Never commit backups.

## Render Free

Use the existing service, repository root, Node 24 and production mode. Keep CYBERSHIELD_CLOUD=true, WEB_ORIGIN=https://cybershield-seven-blue.vercel.app and platform PORT. In an isolated Neon project create a database named cybershield. Store its direct PostgreSQL URL privately as CYBERSHIELD_DATABASE_URL on Render only. Use a dedicated database owner, TLS and no pooled endpoint. Retain a strong JWT_SECRET and rotate ADMIN_SETUP_CODE to a fresh independent random 64-character hex secret in the private environment. Do not log either.

Build: npm ci --include=dev -w apps/api --include-workspace-root && npm run generate:neon -w apps/api && npm run build -w apps/api

Start: npm run migrate:neon -w apps/api && node apps/api/dist/main.js

Health: /api/v1/health. The existing dashboard commands must match render.yaml before cutover. Never run the SQLite startup script on Render.

## Vercel Hobby

Keep VITE_API_URL=https://cybershield-api-vj7b.onrender.com with repository root and vercel.json. Auth routes use a same-origin rewrite to that exact backend for host-only cookies. Socket.IO and other API requests go directly to Render. Keep both origins aligned. Use the existing administrator after migration. Only a genuinely empty database needs first-run setup.

Verify desktop and mobile login, reload, refresh after eight minutes, logout, viewer restrictions and simulation isolation. After a controlled Render restart verify the same administrator and synthetic record still exist. Free services may cold-start. Keep collectors disabled.

## Release risk review

The release audit reported four high production findings from two advisories. Prisma 7.10.1 pulls in effect 3.20.0 through its configuration package (GHSA-7589-6fvf-x4pw) and mysql2 3.24.4 (GHSA-f763-mv98-7rv9). No exposed template-literal decoding or MySQL query path was identified in this SQLite demo. Keep configuration trusted. The full audit also reported 18 moderate findings in glob and minimatch tooling chains. Run builds only from reviewed sources. Recheck upstream versions and retest migrations before changing Prisma. This assessment covers a disposable synthetic demo only.
