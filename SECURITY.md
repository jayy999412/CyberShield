# Security policy
Use GitHub private vulnerability reporting if enabled, or contact the maintainer privately. Never post tokens, setup codes, real logs or data files in public issues. Include affected commit, expected behavior and minimal synthetic reproduction steps.

Cloud deployments must use HTTPS, an exact trusted origin and separate high-entropy secrets. A compromised signing key requires rotation and session revocation. Review [security controls](SECURITY_POLICY.md) and [known limitations](LIMITATIONS.md) before use.
