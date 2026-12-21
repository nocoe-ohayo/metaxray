## What & why

<!-- One or two sentences. Link the issue if there is one. -->

## Privacy / security impact

<!-- MetaXray's guarantees are the product. Confirm, or explain deviations:
     - [ ] No new network requests, telemetry, or runtime dependencies
     - [ ] Parser changes stay bounded (size/depth/count caps, no throws)
     - [ ] New metadata carriers are both reported AND scrubbed (or documented as retained)
     - [ ] No real photos / real PII in fixtures or tests (synthetic only)
-->

## Verification

- [ ] `npm run typecheck`
- [ ] `npm test`
- [ ] `npm run test:e2e` (if UI/CSP/export paths changed)
- [ ] README / SPEC / CHANGELOG updated if behavior changed
