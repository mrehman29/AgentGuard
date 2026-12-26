# Security Policy

## Reporting a Vulnerability

Please report security vulnerabilities privately rather than opening a public issue.

- **Contact:** Open a private [GitHub Security Advisory](https://github.com/mrehman29/AgentGuard/security/advisories/new) on `mrehman29/AgentGuard`.
- **What to include:** Affected version or commit SHA, configuration/preset, minimal reproduction steps, expected vs actual behavior, and estimated impact.
- **Response target:** We aim to acknowledge reports within 3 business days and provide a remediation plan or status update within 7 business days.
- **Disclosure:** Please keep details private until a fix is released and verified, or we agree on a disclosure date.

## Supported Versions and Platforms

| Version | Supported |
|---|---|
| `main` (unreleased / latest) | Yes |
| Older commits | No |

- **Supported platforms:** Linux and macOS (POSIX `fcntl.flock` is required for ledger and sandbox slot locking).
- **Unsupported platforms:** Windows is not supported. Starting AgentGuard without POSIX `fcntl` fails closed with an explicit error.

## Security Boundary & Scope

- **In scope:** Authentication and session handling, budget/spend accounting, MCP transport security, sandbox isolation and output screening, secret loading/redaction, backup/restore integrity, and console XSS/CSRF protections.
- **Out of scope / known limits:**
  - The regex gate is a cheap pre-filter, not the security boundary; the sandbox is the execution boundary.
  - Cloud Run sandbox deployment is not yet verified in production.
  - `guard_check_action` is advisory unless callers route execution through `execute_guarded`.
  - See [docs/threat_model.md](docs/threat_model.md) for trust boundaries, accepted risks, and what data leaves the host.
