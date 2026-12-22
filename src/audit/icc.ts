// ICC 真伪 + 一个小 inflate。
// keepIcc 以前是见着 ICC_PROFILE / iCCP / ICCP / colr prof 就留，
// 里面塞啥都行——那不叫保留色彩配置，那叫开后门。所以先验结构：
// 128 字节头、acsp 签名、声明大小跟实际对得上、tag 表不越界。
// 验不过的按普通未知 carrier 处理，keepIcc 也不留。
// PNG 的 iCCP 是 zlib 压的，浏览器里没同步 inflate，只好自己写一个
// 够用的（有输出上限，压炸弹直接拒）。

const u32 = (b: Uint8Array, o: number): number =>
  ((b[o]! << 24) | (b[o + 1]! << 16) | (b[o + 2]! << 8) | b[o + 3]!) >>> 0;
const tag4 = (b: Uint8Array, o: number): string =>
  String.fromCharCode(b[o]!, b[o + 1]!, b[o + 2]!, b[o + 3]!);

const DEV_CLASS = new Set(['mntr', 'prtr', 'scpr', 'link', 'spac', 'abst', 'nmcl']);
const COLOUR_SPACE = new Set([
  'XYZ ', 'Lab ', 'Luv ', 'YCbr', 'Yxy ', 'RGB ', 'GRAY', 'HSV ', 'HLS ',
  'CMYK', 'CMY ', '2CLR', '3CLR', '4CLR', '5CLR', '6CLR', '7CLR', '8CLR',
  '9CLR', 'ACLR', 'BCLR', 'CCLR', 'DCLR', 'ECLR', 'FCLR',
]);

export function isIccProfile(b: Uint8Array): boolean {
  if (b.byteLength < 132 || b.byteLength % 4 !== 0) return false;
  if (u32(b, 0) !== b.byteLength) return false; // 头里写的大小得对上
  if (tag4(b, 36) !== 'acsp') return false;
  if (!DEV_CLASS.has(tag4(b, 12))) return false;
  if (!COLOUR_SPACE.has(tag4(b, 16))) return false;
  const pcs = tag4(b, 20);
  if (pcs !== 'XYZ ' && pcs !== 'Lab ') return false;
  if (b[8]! < 2 || b[8]! > 5) return false; // version major
  if (u32(b, 64) > 3) return false; // rendering intent 就 0..3
  // PCS illuminant 必须是 D50，写死在规范里的那组数，容差给一点
  const ill = [u32(b, 68), u32(b, 72), u32(b, 76)];
  const d50 = [0x0000f6d6, 0x00010000, 0x0000d32d];
  if (ill.some((v, i) => Math.abs(v - d50[i]!) > 0x100)) return false;
  // tag 表
  const count = u32(b, 128);
  if (count === 0 || count > 256) return false;
  if (132 + count * 12 > b.byteLength) return false;
  const tableEnd = 132 + count * 12;
  const ranges: Array<[number, number]> = [[0, tableEnd]];
  for (let i = 0; i < count; i++) {
    const at = 132 + i * 12;
    const sig = tag4(b, at);
    if (!/^[\x20-\x7e]{4}$/.test(sig)) return false;
    const off = u32(b, at + 4); const size = u32(b, at + 8);
    // Tag data must not overlap the header/tag table itself.
    if (off < tableEnd || off % 4 !== 0 || size === 0 || off + size > b.byteLength) return false;
    ranges.push([off, off + size]);
  }
  // Bytes no tag covers are not profile data. A valid-looking header
  // plus one small tag used to launder an arbitrary stash in the gap
  // through keepIcc; alignment padding is zero, anything else is not
  // a profile we vouch for.
  ranges.sort((a, c) => a[0] - c[0]);
  let cursor = 0;
  for (const [start, end] of ranges) {
    for (let i = cursor; i < Math.min(start, b.byteLength); i++) {
      if (b[i] !== 0) return false;
    }
    cursor = Math.max(cursor, end);
  }
  for (let i = cursor; i < b.byteLength; i++) if (b[i] !== 0) return false;
  return true;
}

// ---- inflate（RFC1950 zlib 包装 + RFC1951 deflate）---------------------

interface Huff { counts: Uint16Array; symbols: Uint16Array }
function buildHuff(lengths: Uint8Array): Huff | null {
  const counts = new Uint16Array(16);
  for (const l of lengths) { if (l > 15) return null; counts[l]!++; }
  if (counts[0] === lengths.length) return null;
  // 过订阅 / 不完整都拒（只剩一个码的特殊情况放行，deflate 允许）
  let left = 1;
  for (let len = 1; len <= 15; len++) {
    left <<= 1; left -= counts[len]!;
    if (left < 0) return null;
  }
  const offs = new Uint16Array(16);
  for (let len = 1; len < 15; len++) offs[len + 1] = offs[len]! + counts[len]!;
  const symbols = new Uint16Array(lengths.length);
  for (let s = 0; s < lengths.length; s++) {
    if (lengths[s]) symbols[offs[lengths[s]!]!++] = s;
  }
  return { counts, symbols };
}

const LEN_BASE = [3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31,
  35, 43, 51, 59, 67, 83, 99, 115, 131, 163, 195, 227, 258];
const LEN_EXTRA = [0, 0, 0, 0, 0, 0, 0, 0, 1, 1, 1, 1, 2, 2, 2, 2,
  3, 3, 3, 3, 4, 4, 4, 4, 5, 5, 5, 5, 0];
const DIST_BASE = [1, 2, 3, 4, 5, 7, 9, 13, 17, 25, 33, 49, 65, 97, 129,
  193, 257, 385, 513, 769, 1025, 1537, 2049, 3073, 4097, 6145, 8193,
  12289, 16385, 24577];
const DIST_EXTRA = [0, 0, 0, 0, 1, 1, 2, 2, 3, 3, 4, 4, 5, 5, 6, 6,
  7, 7, 8, 8, 9, 9, 10, 10, 11, 11, 12, 12, 13, 13];
const CLEN_ORDER = [16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15];

export interface InflateResult {
  data: Uint8Array;
  /** Bytes after the zlib stream (adler included in consumed). */
  trailingBytes: number;
  trailingNonZero: boolean;
}

/** zlib 解压，输出超 maxOut 或结构不对就 null。不抛。
 *  Also reports what sits *after* the stream: garbage past the
 *  adler inside an IDAT/iCCP is a stash decoders ignore. */
interface DeflateDone {
  data: Uint8Array;
  /** first byte not consumed by the deflate stream (bit tail aside) */
  pos: number; bitBuf: number; bitCnt: number;
}

/** Raw RFC1951 deflate from `start`. Zip entries carry this with
 *  no zlib wrapper and no adler, so the core lives on its own. */
function inflateDeflate(data: Uint8Array, start: number, maxOut: number): DeflateDone | null {
  let pos = start; let bitBuf = 0; let bitCnt = 0;
  const bits = (n: number): number => {
    while (bitCnt < n) {
      if (pos >= data.byteLength) return -1;
      bitBuf |= data[pos++]! << bitCnt; bitCnt += 8;
    }
    const v = bitBuf & ((1 << n) - 1);
    bitBuf >>>= n; bitCnt -= n;
    return v;
  };
  const decode = (h: Huff): number => {
    let code = 0; let first = 0; let index = 0;
    for (let len = 1; len <= 15; len++) {
      const bit = bits(1);
      if (bit < 0) return -1;
      code |= bit;
      const count = h.counts[len]!;
      if (code - first < count) return h.symbols[index + (code - first)]!;
      index += count; first = (first + count) << 1; code <<= 1;
    }
    return -1;
  };
  // Typed-array output with doubling growth: number[] push per byte
  // plus a modulo per byte in adler made a 400 KB zTXt flood take
  // ~26 s to audit. This is the hot loop for hostile PNGs.
  let out = new Uint8Array(Math.min(maxOut, Math.max(1024, data.byteLength * 3)));
  let outLen = 0;
  const ensure = (extra: number): boolean => {
    if (outLen + extra > maxOut) return false;
    if (outLen + extra > out.byteLength) {
      const grown = new Uint8Array(Math.min(maxOut,
        Math.max(out.byteLength * 2, outLen + extra)));
      grown.set(out.subarray(0, outLen));
      out = grown;
    }
    return true;
  };
  for (;;) {
    const bfinal = bits(1); const btype = bits(2);
    if (bfinal < 0 || btype < 0 || btype === 3) return null;
    if (btype === 0) {
      // stored：对齐到字节边界
      const drop = bitCnt % 8; bitBuf >>>= drop; bitCnt -= drop;
      // bitBuf 里还剩整字节，先吐出来再读 LEN
      const byte = (): number => {
        if (bitCnt >= 8) { const v = bitBuf & 0xff; bitBuf >>>= 8; bitCnt -= 8; return v; }
        return pos < data.byteLength ? data[pos++]! : -1;
      };
      const lo = byte(); const hi = byte(); const nlo = byte(); const nhi = byte();
      if (lo < 0 || hi < 0 || nlo < 0 || nhi < 0) return null;
      const len = lo | (hi << 8);
      if (len !== ((~(nlo | (nhi << 8))) & 0xffff)) return null;
      if (!ensure(len)) return null;
      for (let i = 0; i < len; i++) { const v = byte(); if (v < 0) return null; out[outLen++] = v; }
    } else {
      let lit: Huff | null; let dist: Huff | null;
      if (btype === 1) {
        const ll = new Uint8Array(288);
        ll.fill(8, 0, 144); ll.fill(9, 144, 256); ll.fill(7, 256, 280); ll.fill(8, 280, 288);
        lit = buildHuff(ll);
        dist = buildHuff(new Uint8Array(32).fill(5));
      } else {
        const hlit = bits(5); const hdist = bits(5); const hclen = bits(4);
        if (hlit < 0 || hdist < 0 || hclen < 0) return null;
        const clen = new Uint8Array(19);
        for (let i = 0; i < hclen + 4; i++) {
          const v = bits(3); if (v < 0) return null;
          clen[CLEN_ORDER[i]!] = v;
        }
        const ch = buildHuff(clen);
        if (!ch) return null;
        const lens = new Uint8Array(hlit + 257 + hdist + 1);
        let i = 0;
        while (i < lens.length) {
          const sym = decode(ch);
          if (sym < 0) return null;
          if (sym < 16) { lens[i++] = sym; continue; }
          let rep: number; let val: number;
          if (sym === 16) {
            if (i === 0) return null;
            val = lens[i - 1]!; const e = bits(2); if (e < 0) return null; rep = 3 + e;
          } else if (sym === 17) {
            val = 0; const e = bits(3); if (e < 0) return null; rep = 3 + e;
          } else {
            val = 0; const e = bits(7); if (e < 0) return null; rep = 11 + e;
          }
          if (i + rep > lens.length) return null;
          lens.fill(val, i, i + rep); i += rep;
        }
        if (lens[256] === 0) return null; // end-of-block 码必须有
        lit = buildHuff(lens.subarray(0, hlit + 257));
        dist = buildHuff(lens.subarray(hlit + 257));
      }
      if (!lit || !dist) return null;
      for (;;) {
        const sym = decode(lit);
        if (sym < 0) return null;
        if (sym < 256) {
          if (!ensure(1)) return null;
          out[outLen++] = sym;
          continue;
        }
        if (sym === 256) break;
        const li = sym - 257;
        if (li >= 29) return null;
        const lenExtra = LEN_EXTRA[li]! ? bits(LEN_EXTRA[li]!) : 0;
        if (lenExtra < 0) return null;
        const length = LEN_BASE[li]! + lenExtra;
        const dsym = decode(dist);
        if (dsym < 0 || dsym >= 30) return null;
        const distExtra = DIST_EXTRA[dsym]! ? bits(DIST_EXTRA[dsym]!) : 0;
        if (distExtra < 0) return null;
        const distance = DIST_BASE[dsym]! + distExtra;
        if (distance > outLen || !ensure(length)) return null;
        let from = outLen - distance;
        for (let k = 0; k < length; k++) out[outLen++] = out[from++]!;
      }
    }
    if (bfinal) break;
  }
  return { data: out.slice(0, outLen), pos, bitBuf, bitCnt };
}

/** Raw deflate, exact-fit: nonzero bytes past the stream reject
 *  (zero padding tolerated), same stash rule as inflateZlib. */
export function inflateRaw(data: Uint8Array, maxOut: number): Uint8Array | null {
  const r = inflateDeflate(data, 0, maxOut);
  if (!r) return null;
  for (let i = r.pos; i < data.byteLength; i++) {
    if (data[i] !== 0) return null;
  }
  if (r.bitCnt >= 8 && (r.bitBuf & 0xff) !== 0) return null;
  return r.data;
}

export function inflateZlibInfo(data: Uint8Array, maxOut: number): InflateResult | null {
  if (data.byteLength < 6) return null;
  const cmf = data[0]!; const flg = data[1]!;
  if ((cmf & 0x0f) !== 8 || ((cmf << 8) + flg) % 31 !== 0 || (flg & 0x20)) return null;
  const done = inflateDeflate(data, 2, maxOut);
  if (!done) return null;
  const out = done.data; const outLen = out.byteLength;
  let pos = done.pos; let bitBuf = done.bitBuf; let bitCnt = done.bitCnt;
  // 尾巴上 4 字节 adler32，对不上就是假的/坏的
  const drop = bitCnt % 8; bitBuf >>>= drop; bitCnt -= drop;
  const tail: number[] = [];
  while (bitCnt >= 8 && tail.length < 4) { tail.push(bitBuf & 0xff); bitBuf >>>= 8; bitCnt -= 8; }
  while (tail.length < 4 && pos < data.byteLength) tail.push(data[pos++]!);
  if (tail.length < 4) return null;
  let a = 1; let bsum = 0;
  // Deferred modulo (5552 = largest run that cannot overflow u32).
  for (let i = 0; i < outLen;) {
    const run = Math.min(outLen - i, 5552);
    for (let k = 0; k < run; k++) { a += out[i++]!; bsum += a; }
    a %= 65521; bsum %= 65521;
  }
  const want = ((tail[0]! << 24) | (tail[1]! << 16) | (tail[2]! << 8) | tail[3]!) >>> 0;
  if (want !== (((bsum << 16) | a) >>> 0)) return null;
  let trailingNonZero = false;
  for (let i = pos; i < data.byteLength; i++) {
    if (data[i] !== 0) { trailingNonZero = true; break; }
  }
  if (!trailingNonZero && bitCnt >= 8 && (bitBuf & 0xff) !== 0) trailingNonZero = true;
  return {
    data: out,
    trailingBytes: Math.floor(bitCnt / 8) + (data.byteLength - pos),
    trailingNonZero,
  };
}

/** Plain inflate: nonzero bytes after the stream reject the value
 *  (zero padding is tolerated, a stash is not). */
export function inflateZlib(data: Uint8Array, maxOut: number): Uint8Array | null {
  const r = inflateZlibInfo(data, maxOut);
  return r && !r.trailingNonZero ? r.data : null;
}
