# security

this is a privacy tool, so a parser bypass or anything phoning home
is a security bug, not a cosmetic one. if you find one, please report
it privately via github security advisories (security tab → report a
vulnerability) instead of a public issue. if that doesn't work for
you, open a minimal public issue saying you have a security report and
how to reach you — no details, no sample files.

never attach a real photo or real metadata. reproduce with the
built-in synthetic sample or a hand-built file with fake values.

especially in scope:

- metadata that survives scrubbing without being reported (silent leak)
- any outbound network request, telemetry, or csp bypass
- parser crashes/hangs/huge allocations on malformed input — parsers
  should return structured errors, not throw
- xss through metadata previews, filenames, or exported html reports
- scrubbing that corrupts the image while claiming it's fine

out of scope (see SPEC.md): pixel steganography, sensor prnu,
quantization-table fingerprints in lossless mode, what's visibly in
the photo, os/filesystem metadata.

only the latest version gets fixes, it's a small project. i'll try to
reply within a week and credit you in the changelog unless you'd
rather not.
