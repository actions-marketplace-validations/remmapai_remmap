# Security Policy

## Supported Versions

Security fixes are released for the latest minor version of `remmap`:

| Version | Supported |
| :--- | :--- |
| 0.17.x | Yes |
| < 0.17.0 | No (please upgrade to the latest release) |

## Reporting a Vulnerability

If you discover a security vulnerability in `remmap` or any official RemMap integration, please report it privately rather than opening a public GitHub issue.

- **Email:** contact@remmap.com
- **GitHub Security Advisories:** https://github.com/remmapai/remmap/security/advisories/new

Please include:
1. A clear description of the issue and potential impact.
2. Minimal reproduction steps or a sample input file.
3. The `remmap --version` and Python version affected.

We aim to acknowledge reports within 48 hours and provide a remediation timeline within 5 business days.

## Security Model

- `remmap` runs 100% locally and offline by default with zero runtime dependencies outside the Python standard library.
- Network access only occurs when explicitly requested (for example `remmap site <url>`, `--live` DNS/DNSSEC/TLS/RPKI checks, or threat-feed refresh).
- Live URL checks enforce strict SSRF protection and block private, loopback, link-local, and metadata IP ranges.
