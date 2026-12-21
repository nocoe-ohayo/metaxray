# Contributing to MetaXray

Thanks for helping make "the metadata is gone" a verifiable claim.

## Ground rules (non-negotiable)

MetaXray's guarantees are the product. A change that breaks one of these
will not be merged, however useful it looks:

1. **Zero exfiltration** — no network requests, telemetry, analytics, CDN
   assets, or runtime dependencies. The CSP stays
   `connect-src 'none'` and the Playwright e2e must keep passing.
2. **Bounded parsing** — every parser enforces size/depth/count caps,
   bounds-checks offsets, returns `Result<T, AuditError>`, and never
   throws or swallows errors on hostile input.
3. **Report what you scrub, scrub what you report** — a new metadata
   carrier needs both a finding (rule + severity) and a Mode A removal
   path, or an explicit documented reason it is retained.
4. **No overclaiming** — pixel steganography, PRNU, quantization
   fingerprints, and visual content are out of scope (see `SPEC.md`).
   Docs and UI copy must not imply otherwise.
5. **Synthetic fixtures only** — never commit real photos, real GPS
   coordinates, serial numbers, or other PII, in tests or issues.

## Development

```sh
npm install
npm run dev          # workbench at http://127.0.0.1:5173
npm run typecheck    # TypeScript strict
npm test             # unit tests (vitest)
npm run bench        # synthetic-corpus benchmark
npx playwright install --only-shell chromium   # one-time
npm run test:e2e     # zero-exfiltration e2e vs production build
npm run check        # typecheck + unit + build
```

Node 20+ (see `.nvmrc`). TypeScript is strict with
`noUncheckedIndexedAccess` and `exactOptionalPropertyTypes`; keep it that
way — no `any`, no empty `catch {}`.

## Adding a format / carrier / rule

1. Parser in `src/audit/formats/` (offset-aware segments + tags), wired
   into the magic-byte dispatcher in `src/audit/index.ts`.
2. Classification in `src/audit/classifier.ts`; new rules get the next
   `META-XXX-NNN` id and a row in `SPEC.md`.
3. Mode A removal in `src/sanitize/lossless.ts` that cannot corrupt the
   container (when in doubt, zero in place like HEIC does).
4. Synthetic fixture in `src/fixtures/synthetic.ts` (fake values only)
   plus unit tests: detection, scrub, closed-loop re-audit clean,
   truncated/hostile input.
5. README/SPEC/CHANGELOG updates in the same PR.

## Pull requests

- Keep PRs focused; explain the privacy/security impact in the template.
- CI (Node 20/22, unit, build, e2e) and CodeQL must pass.
- By contributing you agree your work is licensed under the MIT license.
