import { LATIN1, previewText } from '../types.js';

// C2PA / AI-generation provenance scanner.
//
// Provenance is not a leak in the GPS sense: a C2PA manifest ("Content
// Credentials") or a Stable Diffusion / ComfyUI parameter block is
// *evidence about where the image came from*. Some people must keep it
// (disclosure rules, proving an edit history), some must remove it (the
// prompt itself is private, the manifest names the signer/device). So
// MetaXray's job is "see it and decide": these carriers get their own
// findings (META-C2PA-011 / META-AI-012), Mode A keeps dedicated
// provenance carriers by default, and stripping them is an explicit
// user choice (UI checkbox / CLI --strip-provenance), never automatic.
//
// Deliberately a bounded pattern scan, not a JUMBF/CBOR or JSON parser:
// hostile input cannot make it allocate or recurse, and the carriers
// themselves are reported/kept/stripped wholesale by the format parsers.

export type ProvenanceKind = 'c2pa' | 'ai';
export interface ProvenanceHit {
  kind: ProvenanceKind;
  /** Short human label, e.g. "C2PA manifest (Content Credentials)". */
  label: string;
  /** Bounded preview of what was found (prompt start, generator, ...). */
  preview: string;
  // 结构对得上才 true（真参数块 / 真 JUMBF）。光靠 chunk 名叫
  // "parameters"、值里提一句工具名这种，报可以，scrub 默认保留不行
  // ——不然随便塞段私货、改个名就洗白了。
  structured?: boolean;
}

/** Scan at most this much of a carrier; manifest/prompt markers live at
 *  the start, and the carrier is reported wholesale either way. */
const MAX_SCAN_BYTES = 2 * 1024 * 1024;

/** Text-chunk keys that carry generation parameters by convention:
 *  A1111/Forge "parameters", ComfyUI "prompt"/"workflow", NovelAI
 *  "Comment" (JSON), InvokeAI "invokeai_metadata"/"sd-metadata". */
export const AI_TEXT_KEYS = new Set([
  'parameters', 'prompt', 'workflow', 'invokeai_metadata',
  'invokeai', 'sd-metadata', 'generation_data', 'fooocus',
]);

const AI_TOOL = /(stable diffusion|comfyui|novelai|invokeai|fooocus|automatic1111|midjourney|dall[·.\- ]?e|adobe firefly|imagen|flux\.?1|sd ?xl)/i;

const snippet = (text: string, at: number, span = 140): string =>
  previewText(text.slice(Math.max(0, at - 20), at + span).replace(/\s+/g, ' ').trim(), 140);

/** Extract a JSON string field's start (prompt text) for the preview. */
function jsonField(text: string, field: string): string | null {
  const m = new RegExp(`"${field}"\\s*:\\s*"((?:[^"\\\\]|\\\\.){1,200})`).exec(text);
  if (!m) return null;
  try {
    return previewText(JSON.parse(`"${m[1]}"`) as string, 100);
  } catch {
    return previewText(m[1]!, 100);
  }
}

function c2paHit(text: string): ProvenanceHit | null {
  // Strong markers only: a comment merely mentioning the word "c2pa"
  // is not a manifest. Dedicated carriers (APP11/caBX/uuid) are
  // recognised by their container in the format parsers and pass
  // `dedicated` so the JUMBF label alone is enough there.
  const strong =
    /c2pa\.(manifest|assertions|claim|signature|ingredient|thumbnail|actions)/i.exec(text)
    ?? /urn:c2pa/i.exec(text)
    ?? /(xmlns:c2pa|c2pa:(manifest|claim|assertion))/i.exec(text)
    ?? /claim_generator/i.exec(text)
    ?? /content credentials/i.exec(text);
  if (!strong) return null;
  const generator = /claim_generator"?\s*[:=]\s*"?([^",<\s][^",<]{0,60})/i.exec(text)?.[1]?.trim();
  const aiDisclosed = /trainedAlgorithmicMedia/i.test(text);
  return {
    kind: 'c2pa',
    label: 'C2PA manifest (Content Credentials)',
    preview: [
      generator ? `claim_generator=${generator}` : 'C2PA manifest present',
      aiDisclosed ? 'declares AI-generated content (trainedAlgorithmicMedia)' : '',
      snippet(text, strong.index, 90),
    ].filter(Boolean).join(' | '),
  };
}

function aiHit(text: string, key: string | undefined): ProvenanceHit | null {
  const lowerKey = key?.toLowerCase();
  // A1111 / Forge / SD WebUI "parameters" block:
  //   <prompt>\nNegative prompt: ...\nSteps: 20, Sampler: Euler a, ...
  if (/(^|\n)\s*Steps:\s*\d+/i.test(text)
      && /(Sampler|CFG scale|Seed|Model|Size):/i.test(text)) {
    const prompt = text.split(/\nNegative prompt:|\nSteps:/i)[0]!.trim();
    const steps = /Steps:\s*(\d+)/i.exec(text)?.[1];
    const seed = /Seed:\s*(\d+)/i.exec(text)?.[1];
    const model = /Model:\s*([^,\n]+)/i.exec(text)?.[1]?.trim();
    return {
      kind: 'ai',
      label: 'Stable Diffusion generation parameters',
      preview: [
        prompt ? `prompt="${previewText(prompt, 90)}"` : '',
        steps ? `steps=${steps}` : '', seed ? `seed=${seed}` : '',
        model ? `model=${previewText(model, 40)}` : '',
      ].filter(Boolean).join(' | '),
    };
  }
  // ComfyUI: "prompt" is the API graph (class_type nodes), "workflow"
  // is the UI graph (nodes with type). Either names its sampler/model.
  if (/"class_type"\s*:\s*"(KSampler|CheckpointLoaderSimple|CLIPTextEncode|VAEDecode)"/.test(text)
      || (/"last_node_id"\s*:/.test(text) && /"(KSampler|CheckpointLoaderSimple|CLIPTextEncode)"/.test(text))) {
    const prompt = jsonField(text, 'text');
    const ckpt = jsonField(text, 'ckpt_name');
    return {
      kind: 'ai',
      label: 'ComfyUI workflow / prompt graph',
      preview: [
        prompt ? `prompt="${prompt}"` : 'ComfyUI node graph present',
        ckpt ? `checkpoint=${ckpt}` : '',
      ].filter(Boolean).join(' | '),
    };
  }
  // NovelAI: Comment JSON {"prompt": ..., "uc": ..., "seed": ...}
  // plus a Software=NovelAI text chunk in the same file.
  if (/"uc"\s*:/.test(text) && /"prompt"\s*:/.test(text) && /"seed"\s*:/.test(text)) {
    const prompt = jsonField(text, 'prompt');
    return {
      kind: 'ai',
      label: 'NovelAI generation parameters',
      preview: prompt ? `prompt="${prompt}"` : 'NovelAI parameter JSON present',
    };
  }
  // InvokeAI metadata JSON.
  if (/invokeai/i.test(text) && /"(positive_prompt|generation_mode|seed)"/.test(text)) {
    const prompt = jsonField(text, 'positive_prompt');
    return {
      kind: 'ai',
      label: 'InvokeAI generation metadata',
      preview: prompt ? `prompt="${prompt}"` : 'InvokeAI metadata present',
    };
  }
  // Generic generation JSON: a prompt plus the knobs that made it.
  if (/"prompt"\s*:/.test(text)
      && /"(seed|steps|sampler|cfg_scale|negative_prompt|model)"/.test(text)) {
    const prompt = jsonField(text, 'prompt');
    return {
      kind: 'ai',
      label: 'AI generation parameters (JSON)',
      preview: prompt ? `prompt="${prompt}"` : 'generation-parameter JSON present',
    };
  }
  // IPTC digital source type outside a C2PA manifest (plain XMP).
  if (/digitalSourceType[^<]{0,120}(trainedAlgorithmicMedia|compositeWithTrainedAlgorithmicMedia)/i.test(text)) {
    return {
      kind: 'ai',
      label: 'AI-generated disclosure (IPTC digitalSourceType)',
      preview: 'declares trainedAlgorithmicMedia — the file itself says AI made it',
    };
  }
  // Key-aware fallbacks: the chunk key is the convention, the value
  // may be compressed (zTXt) or a bare tool name (Software=NovelAI).
  if (lowerKey && AI_TEXT_KEYS.has(lowerKey) && text.trim().length > 0) {
    // 只有名字像：内容验不出来就不给保留资格，scrub 当普通文本删
    return {
      kind: 'ai', structured: false,
      label: `AI generation parameters ("${key}" text)`,
      preview: previewText(text.replace(/\s+/g, ' ').trim(), 120),
    };
  }
  if (lowerKey && /^(software|creator|creatortool|generator|tool)$/.test(lowerKey)
      && AI_TOOL.test(text)) {
    // 值就是工具名本身（短）才算签名；后面拖一串私货的不算
    const v = text.trim();
    return {
      kind: 'ai', structured: v.length <= 40,
      label: 'AI generation tool signature',
      preview: `${key}=${previewText(v, 80)}`,
    };
  }
  if (/\bfooocus\b/i.test(text) && /prompt/i.test(text)) {
    return { kind: 'ai', structured: false, label: 'Fooocus generation parameters', preview: snippet(text, text.search(/fooocus/i)) };
  }
  return null;
}

// JUMBF 结构校验。以前 dedicated 载体里只要出现 "jumb"/"c2pa" 字样
// 就当 manifest 保留——APP11 里写一句 c2pa + 私货就能过 scrub，
// 这哪行。现在得是真盒子：顶层 jumb、里面 jumd（uuid/label 指明
// c2pa），盒子一个挨一个正好铺满，不多不少。
export function isJumbfManifest(data: Uint8Array, jpegApp11 = false): boolean {
  let b = data;
  // JPEG APP11 的 payload 以 "JP" 开头，后面才是 JUMBF 盒子
  if (jpegApp11 && b.byteLength >= 2 && b[0] === 0x4a && b[1] === 0x50) b = b.subarray(2);
  if (b.byteLength < 16) return false;
  let boxes = 0;
  const walk = (start: number, end: number, depth: number): string[] | null => {
    const types: string[] = [];
    let i = start;
    while (i < end) {
      if (end - i < 8 || ++boxes > 512) return null;
      let size = ((b[i]! << 24) | (b[i + 1]! << 16) | (b[i + 2]! << 8) | b[i + 3]!) >>> 0;
      const type = LATIN1.decode(b.subarray(i + 4, i + 8));
      if (!/^[\x20-\x7e]{4}$/.test(type)) return null;
      let header = 8;
      if (size === 1) { // largesize
        if (end - i < 16) return null;
        const hi = ((b[i + 8]! << 24) | (b[i + 9]! << 16) | (b[i + 10]! << 8) | b[i + 11]!) >>> 0;
        const lo = ((b[i + 12]! << 24) | (b[i + 13]! << 16) | (b[i + 14]! << 8) | b[i + 15]!) >>> 0;
        if (hi > 0x1fffff) return null;
        size = hi * 2 ** 32 + lo; header = 16;
      } else if (size === 0) size = end - i;
      if (size < header || i + size > end) return null;
      types.push(type);
      if (type === 'jumb' && depth < 4) {
        const kids = walk(i + header, i + size, depth + 1);
        if (!kids) return null;
        types.push(...kids.map((k) => `jumb/${k}`));
      }
      if (type === 'jumd') {
        // jumd: uuid(16) + toggles(1) + label\0... uuid 前四字节或
        // label 里得能看出是 c2pa 的，不然就是个普通 JUMBF 盒子
        const p = b.subarray(i + header, i + size);
        if (p.byteLength < 17) return null;
        const uuidHead = LATIN1.decode(p.subarray(0, 4));
        const label = LATIN1.decode(p.subarray(17, Math.min(p.byteLength, 17 + 128)));
        if (uuidHead !== 'c2pa' && !/c2pa/i.test(label)) return null;
        types.push('jumd-c2pa');
      }
      i += size;
    }
    return i === end ? types : null;
  };
  const types = walk(0, b.byteLength, 0);
  if (!types) return false;
  // A manifest store is jumb boxes and nothing else at top level: a
  // 'free' sibling next to a real manifest is a stash riding the
  // provenance keep, not part of the manifest.
  const topLevel = types.filter((t) => !t.includes('/') && t !== 'jumd-c2pa');
  return topLevel.length > 0 && topLevel.every((t) => t === 'jumb')
    && types.includes('jumb/jumd')
    && types.some((t) => t.endsWith('jumd-c2pa'));
}

export interface ProvenanceScanOptions {
  /** Text-chunk / tag key the bytes were stored under, when known. */
  key?: string;
  // 容器本身是 provenance 专用载体（APP11/caBX/C2PA uuid）时传。
  // 注意：传了也得过 JUMBF 结构校验，光有字样不算 manifest。
  // 'jpeg' = APP11，payload 带 JP 前缀。
  dedicated?: boolean | 'jpeg';
}

/**
 * Scan one metadata carrier's bytes for C2PA / AI-generation
 * provenance. Returns at most one hit per kind.
 */
export function scanProvenance(
  data: Uint8Array, opts: ProvenanceScanOptions = {},
): ProvenanceHit[] {
  const text = LATIN1.decode(data.subarray(0, MAX_SCAN_BYTES));
  const hits: ProvenanceHit[] = [];
  let c2pa = c2paHit(text);
  if (opts.dedicated) {
    // 专用载体：结构是真 JUMBF 才认。里面写满 c2pa.manifest 字样
    // 但不是盒子结构的，是冒充——不报 provenance，调用方按未知
    // carrier 报 + 删，免得保留逻辑被字样骗过去。
    if (!isJumbfManifest(data, opts.dedicated === 'jpeg')) c2pa = null;
    else if (!c2pa) {
      c2pa = {
        kind: 'c2pa',
        label: 'C2PA manifest (Content Credentials)',
        preview: 'JUMBF manifest store (box structure verified)',
      };
    }
    if (c2pa) c2pa.structured = true;
  }
  if (c2pa) hits.push(c2pa);
  const ai = aiHit(text, opts.key);
  if (ai && ai.structured === undefined) ai.structured = true;
  // A C2PA manifest that declares AI generation already says so in its
  // preview; a second AI finding for the same bytes would double-count.
  if (ai && !(c2pa && /digitalSourceType/i.test(ai.label))) hits.push(ai);
  return hits;
}

/** Tag key a hit is reported under (classifier maps these to rules). */
export const provenanceTagKey = (hit: ProvenanceHit): string =>
  hit.kind === 'c2pa' ? 'C2PAManifest' : 'AIGenerationParams';

export const provenanceTagValue = (hit: ProvenanceHit): string =>
  `${hit.label}: ${hit.preview}`;
