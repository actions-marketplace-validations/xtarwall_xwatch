# Security Policy

## Reporting a vulnerability in XWatch
Found a security issue in XWatch itself? Please report it privately:
- Open a GitHub security advisory on this repository (Security, then "Report a vulnerability").

Please do not open a public issue for an unpatched vulnerability. We aim to acknowledge a report within a few
days and to agree a fix and disclosure timeline with you.

## Responsible disclosure for findings you make with XWatch
XWatch is a tool for authorized work. When you discover a vulnerability in a system:
1. Confirm it is within the scope you are authorized to test.
2. Report it to the system owner (or through their disclosure or bug-bounty programme) with clear reproduction steps.
3. Give them reasonable time to fix it before any public disclosure.
4. Do only what is needed to prove the finding; do not take or keep real user data.

## Release artifacts
- The container image's base is pinned by digest; its two Debian packages (git, ca-certificates) are not pinned to a
  version, because Debian removes superseded versions. A release is fixed by its image digest, which carries a GitHub
  build provenance attestation (`gh attestation verify oci://ghcr.io/xtarwall/xwatch:<version>@sha256:<digest> --repo xtarwall/xwatch`).
- The single executable files, `SHA256SUMS`, `LICENSE` and `NOTICE` on a GitHub Release each carry an attestation.
  Published files and image versions are never replaced; a fix ships as a new version.
