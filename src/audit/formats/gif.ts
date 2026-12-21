import type { ParsedMedia, Result, Segment, Finding } from '../../types.js';
import {
  ok, err, bytesPreview, asciiAt, pushSegment, newTagSink, addTag,
  addTags, finishTags, capWarnings, maxDims, MAX_SEGMENTS, LATIN1,
} from '../../types.js';
import { isIccProfile } from '../icc.js';
import { classifyTags } from '../classifier.js';
import { xmpTags } from '../xmp.js';
import {
  scanProvenance, provenanceTagKey, provenanceTagValue,
} from '../provenance.js';
import {
  computeCoverage, segmentIntervals, unaccountedFinding,
} from '../coverage.js';

// GIF block walker. A GIF is header + logical screen descriptor +
// optional global colour table, then a chain of blocks: image
// descriptors (LZW data in sub-blocks), extensions (0x21 + label +
// sub-blocks) and a 0x3B trailer. The metadata hiding spots are the
// comment extension, plain-text extension, and application extensions
// — including the two standardised ones people forget: XMP
// ("XMP Data"/"XMP", GPS and all) and ICC ("ICCRGBG1"/"012").
// NETSCAPE2.0 / ANIMEXTS1.0 loop extensions and graphic control
// extensions are rendering data and stay; everything else unknown is
// guilty until proven innocent, same as the other formats.

/** Reassembling sub-block payloads is only for reporting/validation;
 *  cap it so a hostile comment cannot force a second copy of the file. */
const MAX_REASSEMBLE = 4 * 1024 * 1024;

interface SubBlocks {
  /** Offset just past the 0x00 terminator (or EOF when truncated). */
  end: number;
  /** Reassembled payload, capped at MAX_REASSEMBLE (see truncated). */
  data: Uint8Array;
  truncated: boolean;
  /** First sub-block's payload (GCE / app-id checks need it). */
  first: Uint8Array;
  /** Number of sub-blocks seen. */
  count: number;
}

export function parseGif(b: Uint8Array): Result<ParsedMedia> {
  const version = b.byteLength >= 6 ? asciiAt(b, 0, 6) : '';
  if (version !== 'GIF87a' && version !== 'GIF89a') {
    return err('MALFORMED', 'GIF: bad header');
  }
  if (b.byteLength < 13) return err('TRUNCATED', 'GIF: truncated logical screen descriptor', b.byteLength);
  const u16le = (o: number): number => b[o]! | (b[o + 1]! << 8);
  const segments: Segment[] = [];
  const sink = newTagSink(); const warnings: string[] = []; const extra: Finding[] = [];
  const tooMany = (at: number): Result<never> =>
    err('MALFORMED', `GIF: more than ${MAX_SEGMENTS} blocks`, at);

  const width = u16le(6); const height = u16le(8);
  const packed = b[10]!;
  const gctSize = (packed & 0x80) !== 0 ? 3 * (1 << ((packed & 0x07) + 1)) : 0;
  if (!pushSegment(segments, { offset: 0, length: 13, kind: 'HEADER',
    label: `${version} header + logical screen descriptor`, classification: 'structural' })) return tooMany(0);
  let i = 13;
  if (gctSize > 0) {
    if (i + gctSize > b.byteLength) {
      warnings.push('GIF: global colour table truncated');
      if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'GCT',
        label: 'global colour table (truncated)', classification: 'structural' })) return tooMany(i);
      i = b.byteLength;
    } else {
      if (!pushSegment(segments, { offset: i, length: gctSize, kind: 'GCT',
        label: 'global colour table', classification: 'structural' })) return tooMany(i);
      i += gctSize;
    }
  }
  // LSD aspect-ratio byte (offset 12) is almost always 0; a nonzero
  // value is a free byte riding the header, kept verbatim by scrub.
  if (b[12] !== 0) {
    addTag(sink, { key: 'ReservedBytesGif',
      value: `logical screen aspect ratio byte ${b[12]}`,
      offset: 12, length: 1 });
  }
  let dimensions: ParsedMedia['dimensions'] =
    width > 0 && height > 0 ? { width, height } : undefined;
  let upper = maxDims(undefined, width, height);
  let sawImage = false;
  let sawTrailer = false;
  // A GCE applies to the next image block. A second GCE before any
  // image replaces the first, and a GCE with no image after it
  // applies to nothing: either way the unused one's delay /
  // transparency bytes are a stash. Same for a second loop
  // extension. (Contiguous GCEs also used to coalesce into one
  // segment, hiding the count entirely.)
  let pendingGce: Segment | null = null;
  let seenLoopExt = false;
  const dropPendingGce = (why: string): void => {
    if (!pendingGce) return;
    pendingGce.duplicate = true;
    pendingGce.classification = 'metadata';
    addTag(sink, { key: 'UnknownExtension',
      value: `graphic control extension ${why}`,
      offset: pendingGce.offset, length: pendingGce.length });
    pendingGce = null;
  };

  // Walk one sub-block chain starting at `start`. Never reads past EOF;
  // a chain that runs off the end is truncated, not an exception.
  const subBlocks = (start: number): SubBlocks => {
    const parts: Uint8Array[] = [];
    let total = 0; let truncated = false;
    let first: Uint8Array = new Uint8Array(0);
    let count = 0;
    let j = start;
    while (j < b.byteLength) {
      const n = b[j]!;
      j++;
      if (n === 0) return { end: j, data: joinCapped(parts), truncated, first, count };
      if (j + n > b.byteLength) {
        warnings.push(`GIF: sub-block at ${j - 1} overruns end of file (truncated)`);
        return { end: b.byteLength, data: joinCapped(parts), truncated: true, first, count };
      }
      const payload = b.subarray(j, j + n);
      if (count === 0) first = payload;
      count++;
      if (total + n <= MAX_REASSEMBLE) { parts.push(payload); total += n; }
      else truncated = true;
      j += n;
    }
    warnings.push('GIF: sub-block chain truncated (no terminator)');
    return { end: b.byteLength, data: joinCapped(parts), truncated: true, first, count };
  };
  const joinCapped = (parts: Uint8Array[]): Uint8Array => {
    if (parts.length === 1) return parts[0]!;
    const out = new Uint8Array(parts.reduce((a, p) => a + p.byteLength, 0));
    let o = 0;
    for (const p of parts) { out.set(p, o); o += p.byteLength; }
    return out;
  };

  const provenanceTags = (data: Uint8Array, offset: number, length: number): void => {
    // Reported, not kept: a comment/XMP packet is a mixed carrier, so
    // provenance inside it goes away with the carrier (same rule as
    // XMP/EXIF packets in the other formats).
    for (const hit of scanProvenance(data)) {
      addTag(sink, { key: provenanceTagKey(hit), value: provenanceTagValue(hit), offset, length });
    }
  };

  while (i < b.byteLength) {
    const introducer = b[i]!;
    if (introducer === 0x3b) { // trailer
      if (!pushSegment(segments, { offset: i, length: 1, kind: 'TRAILER',
        label: 'GIF trailer', classification: 'structural' })) return tooMany(i);
      i++;
      sawTrailer = true;
      break;
    }
    if (introducer === 0x2c) { // image descriptor
      if (i + 10 > b.byteLength) {
        warnings.push('GIF: image descriptor truncated');
        if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'IMAGE',
          label: 'image (truncated descriptor)', classification: 'image' })) return tooMany(i);
        i = b.byteLength;
        break;
      }
      const frameW = u16le(i + 5); const frameH = u16le(i + 7);
      upper = maxDims(upper, frameW, frameH);
      const imgPacked = b[i + 9]!;
      // Image descriptor packed byte: LCT flag/interlace/sort/LCT
      // size; bits 3-4 are reserved and must be 0.
      if ((imgPacked & 0x18) !== 0) {
        addTag(sink, { key: 'ReservedBytesGif',
          value: `image descriptor reserved bits 0x${(imgPacked & 0x18).toString(16)}`,
          offset: i + 9, length: 1 });
      }
      const lctSize = (imgPacked & 0x80) !== 0 ? 3 * (1 << ((imgPacked & 0x07) + 1)) : 0;
      const dataStart = i + 10 + lctSize;
      if (dataStart >= b.byteLength) {
        warnings.push('GIF: image data truncated (no LZW data)');
        if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'IMAGE',
          label: `image ${frameW}x${frameH} (truncated)`, classification: 'image' })) return tooMany(i);
        i = b.byteLength;
        break;
      }
      // One LZW minimum-code-size byte, then the sub-block chain.
      // Code size is 2-8 and a frame is at least 1x1; anything else
      // is not a frame decoders accept, so it does not count as
      // image data and scrub drops it instead of keeping a husk.
      const codeSize = b[dataStart]!;
      const badFrame = frameW === 0 || frameH === 0
        || codeSize < 2 || codeSize > 8;
      if (badFrame) {
        addTag(sink, { key: 'ReservedBytesGif',
          value: `image block ${frameW}x${frameH}, LZW minimum code size ${codeSize}`,
          offset: i, length: 10 });
      }
      const chain = subBlocks(dataStart + 1);
      if (!pushSegment(segments, { offset: i, length: chain.end - i, kind: 'IMAGE',
        label: `image ${frameW}x${frameH}`,
        classification: badFrame ? 'metadata' : 'image' })) return tooMany(i);
      if (!badFrame && !chain.truncated && chain.count > 0) sawImage = true;
      pendingGce = null;
      i = chain.end;
      continue;
    }
    if (introducer !== 0x21 || i + 1 >= b.byteLength) {
      // A byte that starts no known block: the rest of the file is
      // unexplained, report it wholesale instead of guessing.
      warnings.push(`GIF: unknown block introducer 0x${introducer.toString(16).padStart(2, '0')} at ${i}`);
      if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'TRAILING',
        label: 'bytes after last GIF block', classification: 'trailing',
        preview: bytesPreview(b.subarray(i)) })) return tooMany(i);
      extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i,
        length: b.byteLength - i, key: 'TrailingBytes',
        preview: bytesPreview(b.subarray(i)),
        remediation: 'Truncate after the last GIF block (either mode)' });
      i = b.byteLength;
      break;
    }
    // Extension: 0x21, label, sub-block chain.
    const label = b[i + 1]!;
    const chain = subBlocks(i + 2);
    const segLen = chain.end - i;
    let lastPushed: Segment | null = null;
    const push = (kind: string, segLabel: string,
      classification: Segment['classification'], icc = false,
      duplicate = false): boolean => {
      lastPushed = { offset: i, length: segLen, kind, label: segLabel,
        classification, preview: bytesPreview(chain.data),
        ...(icc ? { icc: true } : {}),
        ...(duplicate ? { duplicate: true } : {}) };
      return pushSegment(segments, lastPushed);
    };

    if (label === 0xf9) { // graphic control: delay/transparency/disposal
      // Packed byte top 3 bits are reserved; canonical form alone
      // used to keep them (and audit clean).
      if (chain.first.byteLength >= 1 && (chain.first[0]! & 0xe0) !== 0) {
        addTag(sink, { key: 'ReservedBytesGif',
          value: `graphic control reserved bits 0x${(chain.first[0]! & 0xe0).toString(16)}`,
          offset: i + 3, length: 1 });
      }
      const canonical = chain.first.byteLength === 4 && chain.count === 1 && !chain.truncated;
      dropPendingGce('replaced by another GCE before any image');
      if (!push('GCE', 'graphic control extension',
        canonical ? 'structural' : 'metadata', false, true)) return tooMany(i);
      // duplicate:true above only stops segment coalescing; this
      // GCE is the live one until an image (or another GCE) comes.
      const gceSeg = lastPushed as Segment | null;
      if (gceSeg) { gceSeg.duplicate = false; pendingGce = gceSeg; }
      if (!canonical) {
        addTag(sink, { key: 'UnknownExtension',
          value: `graphic control extension with ${chain.count} sub-block(s), first ${chain.first.byteLength} bytes (spec: one 4-byte block)`,
          offset: i, length: segLen });
      }
    } else if (label === 0xfe) { // comment
      if (!push('COMMENT', 'comment extension', 'metadata')) return tooMany(i);
      addTag(sink, { key: 'Comment', value: LATIN1.decode(chain.data.subarray(0, 512)),
        offset: i, length: segLen });
      provenanceTags(chain.data, i, segLen);
    } else if (label === 0x01) { // plain text: 12-byte header block, then text
      if (!push('PLAINTEXT', 'plain text extension', 'metadata')) return tooMany(i);
      const text = chain.first.byteLength === 12
        ? chain.data.subarray(12) : chain.data;
      addTag(sink, { key: 'PlainText', value: LATIN1.decode(text.subarray(0, 512)),
        offset: i, length: segLen });
      provenanceTags(text, i, segLen);
    } else if (label === 0xff) { // application extension
      const appId = chain.first.byteLength >= 11
        ? asciiAt(chain.first, 0, 8) : '';
      const auth = chain.first.byteLength >= 11
        ? asciiAt(chain.first, 8, 3) : '';
      const payload = chain.data.subarray(Math.min(11, chain.data.byteLength));
      const loopApp = (appId === 'NETSCAPE' && auth === '2.0')
        || (appId === 'ANIMEXTS' && auth === '1.0');
      if (loopApp && chain.count === 2 && chain.data.byteLength === 14
          && chain.data[11] === 1 && !chain.truncated) {
        // Exactly the loop-count block and nothing else: rendering.
        const loops = chain.data[12]! | (chain.data[13]! << 8);
        const dupLoop = seenLoopExt;
        seenLoopExt = true;
        if (!push('NETSCAPE', `${appId}${auth} loop extension (loops=${loops})`,
          dupLoop ? 'metadata' : 'structural', false, dupLoop)) return tooMany(i);
        if (dupLoop) {
          addTag(sink, { key: 'UnknownExtension',
            value: `duplicate loop extension (loops=${loops})`,
            offset: i, length: segLen });
        }
      } else if (appId === 'XMP Data' && auth === 'XMP') {
        if (!push('XMP', 'XMP application extension', 'metadata')) return tooMany(i);
        addTag(sink, { key: 'XMP', value: bytesPreview(payload, 200), offset: i, length: segLen });
        addTags(sink, xmpTags(payload, i, segLen));
      } else if (appId === 'ICCRGBG1' && auth === '012') {
        const valid = !chain.truncated && isIccProfile(payload);
        if (!push('ICC', 'ICC profile application extension', 'metadata', valid)) return tooMany(i);
        addTag(sink, valid
          ? { key: 'ICCProfile', value: `${payload.byteLength} bytes`, offset: i, length: segLen }
          : { key: 'ApplicationExtension',
              value: `ICCRGBG1 fake/invalid ICC profile (${payload.byteLength} bytes)`,
              offset: i, length: segLen });
      } else {
        if (!push('APPLICATION', `application extension ${appId || '?'}${auth}`,
          'metadata')) return tooMany(i);
        addTag(sink, { key: 'ApplicationExtension',
          value: `${appId || '(no app id)'}${auth}: ${bytesPreview(payload, 120)}`,
          offset: i, length: segLen });
        provenanceTags(payload, i, segLen);
      }
    } else {
      if (!push('UNKNOWN-EXT', `unknown extension 0x${label.toString(16).padStart(2, '0')}`,
        'metadata')) return tooMany(i);
      addTag(sink, { key: 'UnknownExtension',
        value: `extension label 0x${label.toString(16).padStart(2, '0')}: ${bytesPreview(chain.data, 120)}`,
        offset: i, length: segLen });
      provenanceTags(chain.data, i, segLen);
    }
    i = chain.end;
  }

  dropPendingGce('with no image block after it');
  if (sawTrailer && i < b.byteLength) {
    if (!pushSegment(segments, { offset: i, length: b.byteLength - i, kind: 'TRAILING',
      label: 'bytes after GIF trailer', classification: 'trailing',
      preview: bytesPreview(b.subarray(i)) })) return tooMany(i);
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH', offset: i,
      length: b.byteLength - i, key: 'TrailingBytes',
      preview: bytesPreview(b.subarray(i)),
      remediation: 'Truncate after GIF trailer (either mode)' });
  }
  if (!sawTrailer && i >= b.byteLength
      && !segments.some((s) => s.kind === 'TRAILING')) {
    warnings.push('GIF: no trailer (truncated file?)');
    extra.push({ ruleId: 'META-TRAIL-008', severity: 'HIGH',
      offset: b.byteLength, length: 0, key: 'MissingTrailer',
      preview: 'no GIF trailer byte (truncated file?)',
      remediation: 'Scrub appends the trailer; verify the image still decodes' });
  }
  if (!sawImage || !dimensions) {
    extra.push({ ruleId: 'META-UNACCOUNTED-010', severity: 'HIGH',
      offset: 0, length: 0, key: 'MissingImageData',
      preview: !sawImage ? 'no complete image block' : 'logical screen size is zero',
      remediation: 'Not a complete GIF; do not share as a photo' });
  }
  const tags = finishTags(sink);
  const coverage = computeCoverage(b, segmentIntervals(segments));
  const unaccounted = unaccountedFinding(coverage);
  const findings = [...classifyTags(tags), ...extra,
    ...(unaccounted ? [unaccounted] : [])];
  return ok({ format: 'gif', segments, tags, findings,
    warnings: capWarnings(warnings), coverage,
    ...(dimensions ? { dimensions } : {}),
    ...(upper ? { pixelUpperBound: upper } : {}) });
}
