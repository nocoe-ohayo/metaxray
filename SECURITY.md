# Security Policy

MetaXray is a privacy tool: a parser bypass or an exfiltration bug is a
security vulnerability, not a cosmetic bug.

## Reporting a vulnerability

Please report privately via GitHub Security Advisories
(**Security → Report a vulnerability** on the repository) instead of
opening a public issue. If that is unavailable, open a minimal public
issue saying only that you have a security report and how to reach you —
do not include exploit details or sample files.

**Never attach real photos or real metadata** to a report. Reproduce with
the built-in synthetic sample or a hand-built container with fake values.

Especially in scope:

- Metadata that survives Mode A/B scrubbing without being reported as a
  retained finding (silent leakage).
- Any outbound network request, telemetry, or CSP bypass.
- Parser crashes, hangs, unbounded allocation, or throws on malformed
  input (the parsers must return structured errors).
- XSS through metadata previews, filenames, or exported HTML reports.
- Scrubbing that corrupts the image container while claiming integrity.

Out of scope (documented non-goals, see `SPEC.md`): pixel-domain
steganography, sensor PRNU, quantization-table fingerprints in lossless
mode, visual content, OS/filesystem metadata.

## Supported versions

| Version | Supported |
|---|---|
| 0.2.x | ✅ |
| < 0.2 | ❌ |

## Disclosure

We aim to acknowledge reports within 7 days and to ship a fix or a
documented mitigation before public disclosure. Credit is given in the
changelog unless you prefer otherwise.
