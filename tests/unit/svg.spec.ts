import { describe, it, expect } from 'vitest';
import { audit, parseMedia, sniffFormat } from '../../src/audit/index.js';
import { sanitizeLossless } from '../../src/sanitize/lossless.js';

const enc = (s: string): Uint8Array => new TextEncoder().encode(s);
const dec = (b: Uint8Array): string => new TextDecoder().decode(b);

const DIRTY = `<?xml version="1.0" encoding="UTF-8"?>
<!-- exported by someone, home address in here -->
<svg xmlns="http://www.w3.org/2000/svg" xmlns:inkscape="http://www.inkscape.org/namespaces/inkscape"
     xmlns:sodipodi="http://sodipodi.sourceforge.net/DTD/sodipodi-0.dtd"
     width="640" height="480" viewBox="0 0 640 480"
     inkscape:version="1.3" sodipodi:docname="secret-home.svg">
  <title>My house</title>
  <desc>drawn at home, do not share</desc>
  <metadata>
    <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#"
             xmlns:dc="http://purl.org/dc/elements/1.1/"
             xmlns:exif="http://ns.adobe.com/exif/1.0/"
             xmlns:geo="http://www.w3.org/2003/01/geo/wgs84_pos#">
      <rdf:Description>
        <dc:creator><rdf:Bag><rdf:li>nocoe</rdf:li></rdf:Bag></dc:creator>
        <dc:date>2026-12-22</dc:date>
        <exif:GPSLatitude>37,46.500N</exif:GPSLatitude>
        <exif:GPSLongitude>122,25.167W</exif:GPSLongitude>
        <geo:lat>37.775</geo:lat><geo:long>-122.419</geo:long>
      </rdf:Description>
    </rdf:RDF>
  </metadata>
  <style>.box { fill: red; } /* keep me */</style>
  <script>const s = "<title>not metadata</title><!-- nor this -->";</script>
  <rect class="box" x="1" y="2" width="30" height="40"/>
  <text x="5" y="20"><![CDATA[hello <title> literal]]></text>
</svg>
`;

describe('svg', () => {
  it('audits metadata/title/desc/comment/editor attrs and finds the GPS', async () => {
    const r = await audit(enc(DIRTY));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.format).toBe('svg');
    expect(r.value.dimensions).toEqual({ width: 640, height: 480 });
    const keys = r.value.tags.map((t) => t.key);
    expect(keys).toContain('SvgMetadata');
    expect(keys).toContain('Title');
    expect(keys).toContain('Description');
    expect(keys).toContain('Comment');
    expect(keys).toContain('Author');
    expect(keys).toContain('EditorAttribute');
    const gps = r.value.findings.find((f) => f.ruleId === 'META-GPS-001');
    expect(gps?.severity).toBe('HIGH');
    expect(gps?.preview).toContain('37.775');
    expect(r.value.residual_score).toBeGreaterThan(50);
    expect(r.value.byte_coverage.unaccounted_bytes).toBe(0);
  });

  it('scrubs metadata but keeps drawing, script, style, CDATA byte-for-byte', async () => {
    const scrubbed = sanitizeLossless(enc(DIRTY));
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const out = dec(scrubbed.value.bytes);
    expect(out).not.toContain('secret-home');
    expect(out).not.toContain('My house');
    expect(out).not.toContain('home address');
    expect(out).not.toContain('GPSLatitude');
    expect(out).not.toContain('nocoe');
    expect(out).not.toContain('inkscape:version');
    // the script/style/CDATA bodies are function, not metadata
    expect(out).toContain('const s = "<title>not metadata</title><!-- nor this -->";');
    expect(out).toContain('.box { fill: red; } /* keep me */');
    expect(out).toContain('<![CDATA[hello <title> literal]]>');
    expect(out).toContain('<rect class="box" x="1" y="2" width="30" height="40"/>');
    const again = await audit(scrubbed.value.bytes);
    expect(again.ok && again.value.residual_score).toBe(0);
    expect(again.ok && again.value.findings).toEqual([]);
  });

  it('flags XXE doctype HIGH and removes it without expanding entities', async () => {
    const xxe = `<?xml version="1.0"?>
<!DOCTYPE svg [ <!ENTITY xxe SYSTEM "file:///etc/passwd"> <!ENTITY lol "lollollol"> ]>
<svg xmlns="http://www.w3.org/2000/svg" width="10" height="10"><rect width="10" height="10"/></svg>`;
    const r = await audit(enc(xxe));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    const f = r.value.findings.find((x) => x.key === 'XxeDoctype');
    expect(f?.severity).toBe('HIGH');
    const scrubbed = sanitizeLossless(enc(xxe));
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const out = dec(scrubbed.value.bytes);
    expect(out).not.toContain('DOCTYPE');
    expect(out).not.toContain('/etc/passwd');
    expect(out).toContain('<rect width="10" height="10"/>');
  });

  it('external-DTD doctype is HIGH, processing instructions are removed', async () => {
    const s = `<?xml version="1.0"?>
<!DOCTYPE svg PUBLIC "-//W3C//DTD SVG 1.1//EN" "http://www.w3.org/Graphics/SVG/1.1/DTD/svg11.dtd">
<?xml-stylesheet type="text/css" href="/home/nocoe/secret.css"?>
<svg xmlns="http://www.w3.org/2000/svg"><circle r="5"/></svg>`;
    const r = await audit(enc(s));
    expect(r.ok).toBe(true);
    if (!r.ok) return;
    expect(r.value.findings.find((f) => f.key === 'XxeDoctype')?.severity).toBe('HIGH');
    expect(r.value.tags.map((t) => t.key)).toContain('SvgProcessingInstruction');
    const scrubbed = sanitizeLossless(enc(s));
    expect(scrubbed.ok && dec(scrubbed.value.bytes)).not.toContain('secret.css');
  });

  it('unclosed metadata does not eat the drawing', () => {
    const s = `<svg xmlns="http://www.w3.org/2000/svg"><metadata><dc:creator>me</dc:creator><rect width="9" height="9"/></svg>`;
    const scrubbed = sanitizeLossless(enc(s));
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const out = dec(scrubbed.value.bytes);
    expect(out).toContain('</svg>');
    expect(out).not.toContain('creator');
  });

  it('nested metadata and title inside a group are removed', async () => {
    const s = `<svg xmlns="http://www.w3.org/2000/svg"><g><title>group secret</title><metadata><metadata><x/></metadata></metadata><rect width="1" height="1"/></g></svg>`;
    const scrubbed = sanitizeLossless(enc(s));
    expect(scrubbed.ok).toBe(true);
    if (!scrubbed.ok) return;
    const out = dec(scrubbed.value.bytes);
    expect(out).not.toContain('group secret');
    expect(out).toContain('<rect width="1" height="1"/>');
    const again = await audit(scrubbed.value.bytes);
    expect(again.ok && again.value.residual_score).toBe(0);
  });

  it('trailing bytes after </svg> are flagged and cut', async () => {
    const s = `<svg xmlns="http://www.w3.org/2000/svg"><rect width="1" height="1"/></svg>SECRET-TAIL`;
    const r = await audit(enc(s));
    expect(r.ok && r.value.tags.map((t) => t.key)).toContain('TrailingData');
    const scrubbed = sanitizeLossless(enc(s));
    expect(scrubbed.ok && dec(scrubbed.value.bytes)).not.toContain('SECRET-TAIL');
  });

  it('sniffing: prolog ok, HTML with inline svg is not an SVG file', () => {
    expect(sniffFormat(enc(DIRTY))).toBe('svg');
    expect(sniffFormat(enc('<svg xmlns="http://www.w3.org/2000/svg"/>'))).toBe('svg');
    expect(sniffFormat(enc('<!doctype html><html><body><svg></svg></body></html>'))).toBeNull();
    expect(sniffFormat(enc('just some text <svg>'))).toBeNull();
    expect(parseMedia(enc('<html></html>')).ok).toBe(false);
  });

  it('clean svg scores 0 and scrub is a no-op', async () => {
    const s = `<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 10 20"><rect width="10" height="20"/></svg>`;
    const r = await audit(enc(s));
    expect(r.ok && r.value.residual_score).toBe(0);
    expect(r.ok && r.value.dimensions).toEqual({ width: 10, height: 20 });
    const scrubbed = sanitizeLossless(enc(s));
    expect(scrubbed.ok && dec(scrubbed.value.bytes)).toBe(s);
  });
});
