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

## Verifying releases

Release artifacts for `remmap` are built by GitHub Actions and carry signed provenance.

**PyPI distributions (sdist and wheel).** Each file published through Trusted Publishing has a PyPI digital attestation (PEP 740). PyPI shows it on the file's page. You can also check GitHub build provenance for a downloaded file:

```bash
pip download --no-deps remmap==<version>
gh attestation verify remmap-<version>-py3-none-any.whl --repo remmapai/remmap
gh attestation verify remmap-<version>.tar.gz --repo remmapai/remmap
```

**Container image.** The `ghcr.io/remmapai/remmap` image is signed with keyless Cosign, and its build provenance is attached in the registry:

```bash
cosign verify ghcr.io/remmapai/remmap:<version> \
  --certificate-identity-regexp '^https://github.com/remmapai/remmap/.github/workflows/docker.yml@' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com

gh attestation verify oci://ghcr.io/remmapai/remmap:<version> --repo remmapai/remmap
```

**SBOM.** Each GitHub release includes a CycloneDX SBOM named `remmap-<version>.cdx.json`, which lists the contents of the published distributions.

Verification needs the GitHub CLI (`gh`) 2.49 or newer, or Cosign 2.x, and checks that the artifact was built by this repository's release workflows.
