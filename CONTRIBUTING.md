# contributing

prs welcome. a few ground rules, these are kind of the whole point of
the tool so i'm strict about them:

1. **no network, ever** — no requests, telemetry, analytics, cdn
   assets, or runtime dependencies. csp stays `connect-src 'none'` and
   the playwright e2e has to keep passing.
2. **bounded parsing** — size/depth/count caps, bounds-checked
   offsets, structured errors instead of throwing on hostile input.
3. **report what you scrub, scrub what you report** — a new metadata
   carrier needs a finding (rule + severity) and a mode a removal
   path, or a documented reason it's kept.
4. **no overclaiming** — pixel stego, prnu, quantization fingerprints
   and visual content are out of scope (SPEC.md). docs/ui copy
   shouldn't imply otherwise.
5. **synthetic fixtures only** — never commit real photos, real gps
   coords or serial numbers, in tests or issues.

## dev setup

```sh
npm install
npm run dev          # http://127.0.0.1:5173
npm run typecheck
npm test             # unit tests
npm run check        # typecheck + tests + build
npx playwright install --only-shell chromium   # one-time
npm run test:e2e     # no-network e2e vs production build
```

node 20+. typescript is strict (noUncheckedIndexedAccess,
exactOptionalPropertyTypes) — keep it that way, no `any`, no empty
`catch {}`.

## adding a format / carrier / rule

1. parser in `src/audit/formats/`, wired into the magic-byte
   dispatcher in `src/audit/index.ts`
2. classification in `src/audit/classifier.ts`, next `META-XXX-NNN`
   id, row in SPEC.md
3. mode a removal in `src/sanitize/lossless.ts` that can't corrupt the
   container (when in doubt, zero in place like heic does)
4. synthetic fixture in `src/fixtures/synthetic.ts` + tests:
   detection, scrub, re-audit clean, truncated/hostile input
5. update readme/spec/changelog in the same pr if behavior changed

keep prs focused and say what the privacy/security impact is. ci and
codeql need to pass. by contributing you agree your work is MIT
licensed like the rest.
