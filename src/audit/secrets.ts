import type { Finding, ParsedMedia, Severity } from '../types.js';
import { LATIN1, previewText } from '../types.js';

// Secrets hiding in metadata.
//
// GPS is the famous leak. The embarrassing one is a credential: a
// GitHub token pasted into a PNG comment, an API key inside an AI
// prompt that got saved into the parameters chunk, an email in XMP,
// a password inside a URL in a video description box. Anyone who
// downloads the file can read metadata, so a token in there is a
// token published.
//
// Two rules shape this scanner:
//  1. The report must not re-leak the thing it found. Findings show a
//     masked form only (ghp_...(40 chars), n***@gmail.com), and the
//     raw value is redacted out of tag values / segment previews /
//     other findings' previews before the report leaves parseMedia.
//     Screenshot the report, paste the JSON in an issue: still safe.
//  2. Bounded everything. Hostile input cannot make a regex crawl:
//     every quantifier has a cap, every pattern has a cheap trigger
//     substring checked first, and raw-byte scanning stops at a byte
//     budget. (A 2 MiB run of "a" against an unbounded email regex is
//     a hang, and hangs in this parser have happened before.)
//
// High-precision patterns only. A vague "looks random" detector would
// flag serial numbers and ICC bytes all day; every pattern here has a
// known prefix/shape, and the two fuzzy ones (password= assignments,
// card numbers) carry placeholder / Luhn + issuer checks.

export interface SecretHit {
  /** Finding key, e.g. "GitHubToken". */
  key: string;
  label: string;
  severity: Severity;
  /** Masked form safe to print anywhere. */
  masked: string;
  /** The raw matched text. Internal: dedupe + redaction only,
   *  never copied into a finding. */
  raw: string;
  start: number;
  end: number;
}

interface Pattern {
  key: string;
  label: string;
  severity: Severity;
  /** Lowercase substrings; pattern runs only if one is present. */
  triggers: string[];
  re: RegExp;
  mask: (m: RegExpExecArray) => string;
  accept?: (m: RegExpExecArray) => boolean;
}

const tok = (s: string): string => `${s.slice(0, 4)}...(${s.length} chars)`;

const PLACEHOLDER = /^(x{3,}|\*{3,}|\.{3,}|changeme|change-me|example|your[-_]|<|null|undefined|true|false|password|letmein|123456|abcdef|redacted|none|todo)/i;

function luhn(digits: string): boolean {
  let sum = 0;
  let dbl = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = digits.charCodeAt(i) - 48;
    if (dbl) { d *= 2; if (d > 9) d -= 9; }
    sum += d;
    dbl = !dbl;
  }
  return sum % 10 === 0;
}

// Issuer prefixes + lengths, so a 16-digit camera serial that happens
// to pass Luhn is not called a card unless it also looks like one.
function looksLikeCard(raw: string): boolean {
  const digits = raw.replace(/[ -]/g, '');
  if (digits.length < 13 || digits.length > 19) return false;
  if (/^(\d)\1+$/.test(digits)) return false;
  const issuer =
    (digits.startsWith('4') && (digits.length === 13 || digits.length === 16 || digits.length === 19))
    || (/^(5[1-5]|2[2-7])/.test(digits) && digits.length === 16)
    || (/^3[47]/.test(digits) && digits.length === 15)
    || (/^(6011|65)/.test(digits) && digits.length === 16);
  return issuer && luhn(digits);
}

// Order is priority: when matches overlap (a github token inside
// password=..., sk-ant- also matching sk-), the earlier pattern wins.
const PATTERNS: Pattern[] = [
  { key: 'PrivateKey', label: 'private key block', severity: 'HIGH',
    triggers: ['private key'],
    re: /-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY-----/g,
    mask: () => '-----BEGIN ... PRIVATE KEY-----' },
  { key: 'GitHubToken', label: 'GitHub fine-grained token', severity: 'HIGH',
    triggers: ['github_pat_'],
    re: /github_pat_[A-Za-z0-9_]{22,255}/g, mask: (m) => tok(m[0]) },
  { key: 'GitHubToken', label: 'GitHub token', severity: 'HIGH',
    triggers: ['ghp_', 'gho_', 'ghu_', 'ghs_', 'ghr_'],
    re: /\bgh[pousr]_[A-Za-z0-9]{36,255}/g, mask: (m) => tok(m[0]) },
  { key: 'AwsAccessKey', label: 'AWS access key id', severity: 'HIGH',
    triggers: ['akia', 'asia'],
    re: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g, mask: (m) => tok(m[0]) },
  { key: 'AnthropicKey', label: 'Anthropic API key', severity: 'HIGH',
    triggers: ['sk-ant-'],
    re: /\bsk-ant-[A-Za-z0-9_-]{20,255}/g, mask: (m) => tok(m[0]) },
  { key: 'OpenAiKey', label: 'OpenAI API key', severity: 'HIGH',
    triggers: ['sk-'],
    re: /\bsk-proj-[A-Za-z0-9_-]{20,255}|\bsk-[A-Za-z0-9]{32,255}/g,
    mask: (m) => tok(m[0]) },
  { key: 'GoogleApiKey', label: 'Google API key', severity: 'HIGH',
    triggers: ['aiza'],
    re: /\bAIza[0-9A-Za-z_-]{35,64}/g, mask: (m) => tok(m[0]) },
  { key: 'SlackToken', label: 'Slack token', severity: 'HIGH',
    triggers: ['xox'],
    re: /\bxox[baprs]-[0-9A-Za-z-]{10,128}/g, mask: (m) => tok(m[0]) },
  { key: 'StripeKey', label: 'Stripe secret key', severity: 'HIGH',
    triggers: ['k_live_', 'k_test_'],
    re: /\b[srp]k_(?:live|test)_[0-9A-Za-z]{16,128}/g, mask: (m) => tok(m[0]) },
  { key: 'Jwt', label: 'JSON Web Token (JWT)', severity: 'HIGH',
    triggers: ['eyj'],
    re: /\beyJ[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{10,512}\.[A-Za-z0-9_-]{5,512}/g,
    mask: (m) => tok(m[0]) },
  { key: 'BearerToken', label: 'Authorization bearer token', severity: 'HIGH',
    triggers: ['bearer'],
    re: /authorization\s*:\s*bearer\s+([A-Za-z0-9._~+/-]{16,512})/gi,
    mask: (m) => `Authorization: Bearer ...(${m[1]!.length} chars)` },
  { key: 'UrlPassword', label: 'URL with password inside', severity: 'HIGH',
    triggers: ['://'],
    re: /[a-z][a-z0-9+.-]{1,15}:\/\/[^\s/@:]{1,64}:([^\s/@]{1,128})@([^\s/:]{1,128})/gi,
    mask: (m) => `url with password inside (host ${m[2]})`,
    accept: (m) => !PLACEHOLDER.test(m[1]!) },
  { key: 'GenericSecret', label: 'password / API key assignment', severity: 'HIGH',
    triggers: ['password', 'passwd', 'api_key', 'api-key', 'apikey',
      'access_token', 'access-token', 'auth_token', 'client_secret'],
    re: /\b(password|passwd|api[_-]?key|access[_-]?token|auth[_-]?token|client[_-]?secret)\b\s*[:=]\s*["']?([^\s"',;]{8,128})/gi,
    mask: (m) => `${m[1]!.toLowerCase()}=*** (${m[2]!.length} chars)`,
    accept: (m) => !PLACEHOLDER.test(m[2]!) },
  { key: 'PaymentCard', label: 'payment card number', severity: 'HIGH',
    triggers: ['4', '5', '3', '6'],
    re: /\b(?:\d[ -]?){12,18}\d\b/g,
    mask: (m) => {
      const d = m[0].replace(/[ -]/g, '');
      return `card ****${d.slice(-4)} (${d.length} digits)`;
    },
    accept: (m) => looksLikeCard(m[0]) },
  { key: 'EmailAddress', label: 'email address', severity: 'MEDIUM',
    triggers: ['@'],
    re: /\b[A-Za-z0-9._%+-]{1,64}@(?:[A-Za-z0-9-]{1,63}\.){1,4}[A-Za-z]{2,24}\b/g,
    mask: (m) => {
      const at = m[0].indexOf('@');
      return `${m[0][0]}***@${m[0].slice(at + 1)}`;
    },
    // Reserved domains are documentation, not somebody's inbox.
    accept: (m) => !/@(?:[a-z0-9-]+\.)*(?:example\.(?:com|org|net)|invalid|localhost)$/i.test(m[0]) },
];

/** Scan one text for secrets. Overlaps resolve to the more specific
 *  pattern; hits come back in text order. */
export function scanSecretText(text: string): SecretHit[] {
  if (text.length < 8) return [];
  const lower = text.toLowerCase();
  const found: Array<SecretHit & { prio: number }> = [];
  PATTERNS.forEach((p, prio) => {
    if (!p.triggers.some((t) => lower.includes(t))) return;
    p.re.lastIndex = 0;
    let m: RegExpExecArray | null;
    while ((m = p.re.exec(text)) !== null) {
      if (m[0].length === 0) { p.re.lastIndex++; continue; }
      if (p.accept && !p.accept(m)) continue;
      found.push({
        key: p.key, label: p.label, severity: p.severity,
        masked: p.mask(m), raw: m[0],
        start: m.index, end: m.index + m[0].length, prio,
      });
      if (found.length > 512) break;
    }
  });
  found.sort((a, b) => a.prio - b.prio || a.start - b.start);
  const kept: typeof found = [];
  for (const h of found) {
    if (kept.some((k) => h.start < k.end && k.start < h.end)) continue;
    kept.push(h);
  }
  return kept.sort((a, b) => a.start - b.start)
    .map(({ prio: _prio, ...h }) => h);
}

// Raw-byte scan budget: markers live near the start of a carrier, and
// a 50 MB file of metadata chunks must not turn audit into a regex
// marathon. Tag values (already decoded, capped at 512 chars) are
// scanned separately, which is what catches zTXt / UTF-16 EXIF text.
const MAX_SEGMENT_SCAN = 2 * 1024 * 1024;
const MAX_TOTAL_SCAN = 16 * 1024 * 1024;
const MAX_SECRET_FINDINGS = 16;

interface Located extends SecretHit {
  where: string;
  offset: number;
  length: number;
  provenance: boolean;
}

/**
 * Find secrets in a parsed file's metadata: decoded tag values, the
 * raw bytes of metadata/trailing segments, and unaccounted byte gaps
 * (a stash is a stash, token included). Redacts every raw hit out of
 * the report's own strings, then returns META-SECRET-013 findings.
 * Image/structural bytes are not scanned: pixels are not metadata,
 * and compressed scan data matching "sk-..." by chance is noise.
 */
export function secretFindings(p: ParsedMedia, b: Uint8Array): Finding[] {
  const byRaw = new Map<string, Located>();
  // Every raw variant seen (incl. truncated tag previews), for redaction.
  const redactions: Array<{ raw: string; masked: string }> = [];
  const add = (hits: SecretHit[], where: string, offset: number,
    length: number, provenance: boolean): void => {
    for (const h of hits) {
      redactions.push({ raw: h.raw, masked: h.masked });
      const id = h.key === 'EmailAddress' ? h.raw.toLowerCase() : h.raw;
      const existing = byRaw.get(id)
        // A tag preview can truncate a token mid-way, so the same
        // secret shows up as a substring of itself. One finding.
        ?? [...byRaw.values()].find((e) => e.key === h.key
          && h.key !== 'EmailAddress'
          && Math.min(e.raw.length, h.raw.length) >= 20
          && (e.raw.includes(h.raw) || h.raw.includes(e.raw)));
      if (!existing) {
        byRaw.set(id, { ...h, where, offset, length, provenance });
      } else {
        // Keep the friendlier location name, never lose the
        // provenance flag (it changes the remediation).
        if (where.startsWith('tag ')) existing.where = where;
        existing.provenance = existing.provenance || provenance;
      }
    }
  };

  // Raw carriers first (they know about provenance), decoded tag
  // values second: tags see through compression/UTF-16 that raw
  // bytes hide, and key=value catches a tag named e.g. AccessToken.
  let budget = MAX_TOTAL_SCAN;
  const scanRange = (offset: number, length: number, where: string,
    provenance: boolean): void => {
    if (budget <= 0 || length <= 0) return;
    const n = Math.min(length, MAX_SEGMENT_SCAN, budget);
    budget -= n;
    const text = LATIN1.decode(b.subarray(offset, offset + n));
    add(scanSecretText(text), where, offset, length, provenance);
  };
  for (const s of p.segments) {
    if (s.classification !== 'metadata' && s.classification !== 'trailing') continue;
    scanRange(s.offset, s.length, s.kind, s.provenance === true);
  }
  for (const r of p.coverage.unaccounted_ranges) {
    scanRange(r.offset, r.length, 'unaccounted bytes', false);
  }
  for (const t of p.tags) {
    add(scanSecretText(`${t.key}=${t.value}`), `tag ${t.key}`,
      t.offset, t.length, false);
  }
  if (byRaw.size === 0) return [];

  const hits = [...byRaw.values()]
    .sort((a, b2) => (a.severity === b2.severity
      ? a.offset - b2.offset
      : a.severity === 'HIGH' ? -1 : 1));

  // Redact before returning: tag values, segment previews, existing
  // finding previews and warnings may all quote the carrier the
  // secret sat in. The masked form replaces it everywhere.
  const redact = (s: string): string => {
    let out = s;
    for (const r of redactions) {
      if (out.includes(r.raw)) out = out.split(r.raw).join(r.masked);
      // Previews truncate: a 48-char segment preview may hold only
      // the first half of a token. That half is still most of the
      // secret, so redact long prefixes too (16+ chars; shorter
      // scraps are just a prefix and a few characters).
      for (let len = r.raw.length - 1; len >= 16; len--) {
        const prefix = r.raw.slice(0, len);
        if (out.includes(prefix)) out = out.split(prefix).join(r.masked);
      }
    }
    return out;
  };
  for (const t of p.tags) t.value = redact(t.value);
  for (const s of p.segments) if (s.preview) s.preview = redact(s.preview);
  for (const f of p.findings) f.preview = redact(f.preview);
  for (let i = 0; i < p.warnings.length; i++) p.warnings[i] = redact(p.warnings[i]!);

  const findings: Finding[] = hits.slice(0, MAX_SECRET_FINDINGS).map((h) => ({
    ruleId: 'META-SECRET-013',
    severity: h.severity,
    offset: h.offset,
    length: h.length,
    key: h.key,
    preview: previewText(`${h.label}: ${h.masked} - in ${h.where}`, 120),
    remediation: (h.severity === 'HIGH'
      ? 'Rotate/revoke it now: anyone who got this file has it. Then scrub (either mode) and share the clean copy'
      : 'Scrub metadata (either mode) if this is not meant to be public')
      + (h.provenance
        ? '. It sits in a provenance carrier kept by default, so strip provenance too'
        : ''),
  }));
  if (hits.length > MAX_SECRET_FINDINGS) {
    findings.push({
      ruleId: 'META-SECRET-013', severity: 'HIGH', offset: 0, length: 0,
      key: 'MoreSecrets',
      preview: `+${hits.length - MAX_SECRET_FINDINGS} more possible secrets aggregated`,
      remediation: 'Rotate/revoke them, then scrub (either mode)',
    });
  }
  return findings;
}
