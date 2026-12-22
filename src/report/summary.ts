import type { AuditReport, Finding, Severity } from '../types.js';
import { formatLabel } from '../types.js';

// Plain-language leak summary: the one-sentence answer a non-expert
// actually wants ("can I share this, and what would people learn?"),
// plus a short preview of the actual values. The findings table stays
// for the details; this sits above it in the UI, the HTML report and
// the CLI so nobody has to decode rule IDs to make a decision.

export interface SummaryPreviewItem {
  label: string;
  value: string;
  severity: Severity;
}

export interface PlainSummary {
  /** clean = nothing found; choice = only provenance (keep/strip is
   *  the user's call); caution = medium/low leaks; danger = HIGH. */
  verdict: 'clean' | 'choice' | 'caution' | 'danger';
  /** One sentence, no jargon. */
  headline: string;
  /** What a stranger would learn, one plain line per leak kind. */
  lines: string[];
  /** The actual values worth eyeballing (coordinates, device, prompt). */
  preview: SummaryPreviewItem[];
  /** e.g. "AVIF photo · 4032×3024 · 1.2 MB" */
  fileLine: string;
}

const humanBytes = (n: number): string =>
  n < 1024 ? `${n} B`
  : n < 1024 * 1024 ? `${(n / 1024).toFixed(1)} KiB`
  : `${(n / (1024 * 1024)).toFixed(1)} MiB`;

const byRule = (r: AuditReport, id: Finding['ruleId']): Finding[] =>
  r.findings.filter((f) => f.ruleId === id);
const tagValue = (r: AuditReport, ...keys: string[]): string | undefined =>
  r.tags.find((t) => keys.includes(t.key) && t.value.trim() !== '')?.value;

export function summarizeReport(r: AuditReport): PlainSummary {
  const dims = r.dimensions ? ` · ${r.dimensions.width}×${r.dimensions.height}` : '';
  const noun = r.format === 'mp4' || r.format === 'mov'
    || r.format === 'mkv' || r.format === 'webm' || r.format === 'avi' || r.format === 'wmv' ? 'video'
    : r.format === 'mp3' || r.format === 'flac' || r.format === 'wav' || r.format === 'ogg' || r.format === 'aiff' || r.format === 'au' || r.format === 'wma' ? 'audio file'
    : r.format === 'pdf' || r.format === 'rtf' || r.format === 'docx'
    || r.format === 'xlsx' || r.format === 'pptx' || r.format === 'epub'
    || r.format === 'odt' || r.format === 'ods' || r.format === 'odp' ? 'document'
    : r.format === 'svg' || r.format === 'psd' || r.format === 'midi' || r.format === 'asf' ? 'file' : 'photo';
  const fileLine = `${formatLabel(r.format)} ${noun}${dims} · ${humanBytes(r.byte_size)}`;
  const lines: string[] = [];
  const preview: SummaryPreviewItem[] = [];
  const addPreview = (label: string, value: string | undefined, severity: Severity): void => {
    if (value && preview.length < 8) {
      // Keep unicode (coordinates separators, prompts); strip controls.
      const clean = value.replace(/[\x00-\x1f\x7f\u202a-\u202e\u2066-\u2069\ufeff]/g, ' ').trim();
      preview.push({
        label,
        value: clean.length > 110 ? `${clean.slice(0, 110)}…` : clean,
        severity,
      });
    }
  };

  // A credential in metadata outranks everything else here: sharing
  // the file shares the key. Previews are masked by the scanner, so
  // this summary is safe to screenshot.
  const secrets = byRule(r, 'META-SECRET-013');
  const hardSecrets = secrets.filter((f) => f.severity === 'HIGH');
  if (hardSecrets.length > 0) {
    lines.push('It contains what looks like a live credential (token / key / password) '
      + 'hidden in the metadata — anyone who downloads this file can read it. '
      + 'Rotate it first, then scrub.');
    for (const f of hardSecrets.slice(0, 3)) addPreview('Secret inside', f.preview, 'HIGH');
  }
  const softSecrets = secrets.filter((f) => f.severity !== 'HIGH');
  if (softSecrets.length > 0) {
    lines.push('It contains an email address in the metadata.');
    for (const f of softSecrets.slice(0, 2)) addPreview('Email inside', f.preview, f.severity);
  }

  const gps = byRule(r, 'META-GPS-001')[0];
  if (gps?.severity === 'HIGH') {
    lines.push(`It reveals where the ${noun} was taken — GPS coordinates are inside the file.`);
    addPreview('Location (GPS)', gps.preview, 'HIGH');
  } else if (gps?.severity === 'MEDIUM') {
    lines.push('It carries GPS leftovers (altitude/time/direction), but no coordinates.');
    addPreview('GPS leftovers', gps.preview, 'MEDIUM');
  } else if (gps) {
    lines.push('It has an empty GPS block — no position is actually stored.');
  }

  const ids = byRule(r, 'META-ID-002');
  if (ids.length > 0) {
    lines.push('It names the owner/author or the exact device (serial numbers / unique IDs).');
    for (const f of ids.slice(0, 3)) addPreview(f.key, f.preview, f.severity);
  }

  const trail = byRule(r, 'META-TRAIL-008')[0];
  if (trail) {
    lines.push('Extra bytes are hidden after the end of the image — anything could be stashed there.');
    addPreview('Hidden trailing bytes', `${trail.length} bytes: ${trail.preview}`, 'HIGH');
  }
  const unaccounted = byRule(r, 'META-UNACCOUNTED-010')[0];
  if (unaccounted) {
    lines.push('Some bytes inside the file belong to no known structure — unexplained data is riding along.');
    addPreview('Unexplained bytes', unaccounted.preview, 'HIGH');
  }

  const dev = byRule(r, 'META-DEV-004');
  if (dev.length > 0) {
    const make = tagValue(r, 'Make');
    const model = tagValue(r, 'Model');
    const software = tagValue(r, 'Software');
    const device = [make, model].filter(Boolean).join(' ');
    lines.push(device
      ? `It says what it was shot/edited with: ${device}${software ? ` (${software})` : ''}.`
      : 'It says what device/software made it.');
    addPreview('Device', device || dev[0]!.preview, 'MEDIUM');
    if (software) addPreview('Software', software, 'MEDIUM');
  }

  const time = byRule(r, 'META-TIME-003')[0];
  if (time) {
    lines.push('It says when it was taken/edited (timestamps).');
    addPreview('Timestamp', tagValue(r, 'DateTimeOriginal', 'CreateDate', 'ModifyDate') ?? time.preview, 'MEDIUM');
  }

  if (byRule(r, 'META-THUMB-006').length > 0) {
    lines.push('It embeds a thumbnail — a small copy that can show what you cropped out.');
  }
  if (byRule(r, 'META-XMP-005').length > 0) {
    lines.push('It carries an edit-history packet (XMP) — tools, document IDs, sometimes more.');
  }
  const text = byRule(r, 'META-TEXT-009');
  if (text.length > 0) {
    lines.push('It contains free-text / unknown metadata chunks — comments and carriers nobody vouched for.');
    addPreview('Free text', text[0]!.preview, text[0]!.severity);
  }
  if (byRule(r, 'META-ICC-007').length > 0) {
    lines.push('It has a colour profile (mostly harmless; removing it can shift colours).');
  }

  // Provenance is a decision, not a leak alarm.
  const c2pa = byRule(r, 'META-C2PA-011')[0];
  const ai = byRule(r, 'META-AI-012')[0];
  if (c2pa) {
    lines.push('It carries Content Credentials (C2PA) — proof of where it came from and how it was edited. '
      + 'Keep them if that proof matters; strip them if it names you or your device.');
    addPreview('Content Credentials (C2PA)',
      tagValue(r, 'C2PAManifest') ?? c2pa.preview, 'MEDIUM');
  }
  if (ai) {
    lines.push('It carries AI generation info — the prompt and settings that made it are readable inside the file. '
      + 'Keep it to be transparent; strip it if the prompt is private.');
    addPreview('AI generation info',
      tagValue(r, 'AIGenerationParams') ?? ai.preview, 'MEDIUM');
  }

  const high = r.findings.filter((f) => f.severity === 'HIGH').length;
  const nonProvenance = r.findings.filter(
    (f) => f.ruleId !== 'META-C2PA-011' && f.ruleId !== 'META-AI-012');
  let verdict: PlainSummary['verdict'];
  let headline: string;
  if (r.findings.length === 0) {
    verdict = 'clean';
    headline = 'Nothing risky found — this file looks clean to share.';
  } else if (high > 0) {
    verdict = 'danger';
    headline = r.format === 'mp3' || r.format === 'flac' || r.format === 'wav' || r.format === 'ogg' || r.format === 'wma'
      ? 'Don’t share this yet — it gives away more than the song.'
      : r.format === 'pdf'
        ? 'Don’t share this yet — it gives away more than the document.'
        : r.format === 'avi' || r.format === 'wmv'
          ? 'Don’t share this yet — it gives away more than the video.'
          : 'Don’t share this yet — it gives away more than the picture.';
  } else if (nonProvenance.length === 0) {
    verdict = 'choice';
    headline = 'No leaks — but this file carries proof of where it came from. You decide whether that stays.';
  } else {
    verdict = 'caution';
    headline = 'Probably fine to share, but it still carries details about you or your device.';
  }
  return { verdict, headline, lines, preview, fileLine };
}
