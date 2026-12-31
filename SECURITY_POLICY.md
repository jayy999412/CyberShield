# Security policy
Keep this development system on loopback. Use dedicated local identities and unique passwords of 12–128 characters. Argon2id hashes passwords. Access JWTs expire in ten minutes. Rotated session cookies are HttpOnly, SameSite Strict and scoped to /api/v1/auth. The cookie is for local HTTP only. External deployment requires TLS and revised cookie and origin controls.

Administrator manages configuration, users and monitoring. SOC Analyst investigates and imports. Security Viewer reads shared operational records and can export permitted reports. Audit is administrator-only. This is a single SOC trust domain. No tenant boundaries are claimed.

Never paste secrets, full raw Windows messages, private documents or private communications. Redaction is a secondary heuristic. Treat database files, exports, logs and data/jwt.key as confidential. Report a suspected exposure to the project owner and revoke affected sessions. Do not upload evidence externally.

Only administrators may enable scheduled input jobs. Do not allow untrusted users to write the inbox or swap files while collection is active. The fixed manifest checks canonical paths, file type, link count, size and file identity. It cannot guarantee protection against a malicious local filesystem administrator. No job subscribes directly to the Windows Security channel.

Audit rows use an unkeyed hash chain with no update or delete endpoint. A privileged database writer can rewrite history. Protect database access independently. No automatic containment, external indicator fetches or firewall actions.
