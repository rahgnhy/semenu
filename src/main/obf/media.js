'use strict';
/* ============================================================================
   obf/media.js - readable metadata decoders for media blobs that are not
   source code: PNG images (header, chunks, CRC, text, inflated scanline size)
   and headerless PCM audio (sample statistics + amplitude envelope).
   ========================================================================== */

const zlib = require('zlib');

let crcTable = null;
function crc32(buf) {
  if (!crcTable) {
    crcTable = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
      crcTable[n] = c >>> 0;
    }
  }
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

const PNG_COLOR = { 0: 'grayscale', 2: 'RGB', 3: 'palette', 4: 'grayscale+alpha', 6: 'RGBA' };

function pngInfo(buf) {
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  if (buf.length < 8 || sig.some((b, i) => buf[i] !== b)) return { ok: false, error: 'not a PNG signature' };
  const chunks = [];
  const texts = [];
  const idat = [];
  let ihdr = null;
  let paletteEntries = 0;
  let badCrc = 0;
  let truncated = false;
  let off = 8;
  while (off + 12 <= buf.length) {
    const len = buf.readUInt32BE(off);
    const type = buf.toString('latin1', off + 4, off + 8);
    const ds = off + 8;
    const de = ds + len;
    if (de + 4 > buf.length) { truncated = true; chunks.push({ type, length: len, crcOk: false, offset: off, partial: true }); break; }
    const stored = buf.readUInt32BE(de);
    const calc = crc32(buf.subarray(off + 4, de));
    const crcOk = stored === calc;
    if (!crcOk) badCrc++;
    chunks.push({ type, length: len, crcOk, offset: off });
    if (type === 'IHDR' && len >= 13) {
      ihdr = {
        width: buf.readUInt32BE(ds), height: buf.readUInt32BE(ds + 4),
        bitDepth: buf[ds + 8], colorType: buf[ds + 9],
        compression: buf[ds + 10], filter: buf[ds + 11], interlace: buf[ds + 12],
      };
    } else if (type === 'PLTE') {
      paletteEntries = Math.floor(len / 3);
    } else if (type === 'tEXt' && len > 1) {
      const raw = buf.toString('latin1', ds, de);
      const z = raw.indexOf('\0');
      if (z > 0) texts.push({ key: raw.slice(0, z), value: raw.slice(z + 1) });
    } else if (type === 'IDAT') {
      idat.push(buf.subarray(ds, de));
    }
    off = de + 4;
    if (type === 'IEND') break;
  }
  const trailing = Math.max(0, buf.length - off);
  let inflated = null;
  let inflateError = null;
  if (idat.length) {
    try {
      const raw = zlib.inflateSync(Buffer.concat(idat), { maxOutputLength: 128 * 1024 * 1024 });
      inflated = raw.length;
    } catch (e) { inflateError = e.message; }
  }
  let expected = null;
  if (ihdr && ihdr.interlace === 0) {
    const channels = ihdr.colorType === 2 ? 3 : ihdr.colorType === 4 ? 2 : ihdr.colorType === 6 ? 4 : 1;
    const bitsPerPixel = channels * ihdr.bitDepth;
    expected = ihdr.height * (1 + Math.ceil(ihdr.width * bitsPerPixel / 8));
  }
  return { ok: !!ihdr, ihdr, chunks, texts, paletteEntries, badCrc, truncated, trailing, inflated, expected, inflateError, size: buf.length };
}

function pngText(virt, info) {
  const lines = [];
  lines.push(`# PNG image — ${virt}`);
  lines.push(`# ${info.size} bytes, ${info.chunks.length} chunks, trailing bytes after IEND: ${info.trailing}`);
  if (info.ihdr) {
    const h = info.ihdr;
    lines.push(`# dimensions: ${h.width} x ${h.height} px, bit depth ${h.bitDepth}, color type ${h.colorType} (${PNG_COLOR[h.colorType] || 'unknown'}), interlace ${h.interlace === 1 ? 'Adam7' : 'none'}`);
    if (info.paletteEntries) lines.push(`# palette: ${info.paletteEntries} entries`);
    if (info.inflated != null) {
      lines.push(`# image data: ${info.inflated} bytes inflated from IDAT${info.expected != null ? ` (expected ${info.expected} bytes for ${h.interlace === 0 ? 'non-interlaced' : 'interlaced'} scanlines${info.inflated === info.expected ? ' - match' : ' - size differs'})` : ''}`);
    } else if (info.inflateError) {
      lines.push(`# image data: could not inflate IDAT (${info.inflateError})`);
    }
  }
  if (info.badCrc) lines.push(`# WARNING: ${info.badCrc} chunk(s) have a CRC mismatch`);
  if (info.truncated) lines.push('# WARNING: file ends inside a chunk');
  lines.push('');
  lines.push('# chunks: offset  length  type  crc');
  for (const c of info.chunks) {
    lines.push(` 0x${c.offset.toString(16).padStart(6, '0')}  ${String(c.length).padStart(8)}  ${c.type}  ${c.partial ? 'truncated' : c.crcOk ? 'ok' : 'BAD'}`);
  }
  if (info.texts.length) {
    lines.push('');
    lines.push('# embedded text');
    for (const t of info.texts) lines.push(`  ${t.key}: ${t.value}`);
  }
  return lines.join('\n') + '\n';
}

function pcmInfo(buf) {
  const samples = Math.floor(buf.length / 2);
  if (!samples) return { ok: false, error: 'too small for 16-bit samples' };
  const BUCKETS = 64;
  const env = new Float64Array(BUCKETS);
  let peak = 0, peakAt = 0, sum = 0, sumsq = 0, clipped = 0, zeroCross = 0, silent = 0, prev = 0;
  const first = [];
  for (let i = 0; i < samples; i++) {
    const v = buf.readInt16LE(i * 2);
    if (first.length < 16) first.push(v);
    const a = Math.abs(v);
    if (a > peak) { peak = a; peakAt = i; }
    if (a >= 32767) clipped++;
    if (a < 16) silent++;
    sum += v; sumsq += v * v;
    if (i > 0 && ((prev < 0 && v >= 0) || (prev >= 0 && v < 0))) zeroCross++;
    prev = v;
    const b = Math.min(BUCKETS - 1, Math.floor(i * BUCKETS / samples));
    if (a > env[b]) env[b] = a;
  }
  const maxEnv = Math.max(1, ...env);
  return {
    ok: true, bytes: buf.length, samples, peak, peakAt, mean: sum / samples,
    rms: Math.sqrt(sumsq / samples), clipped, zeroCross, silent, env, maxEnv, first,
  };
}

function pcmText(virt, info) {
  const lines = [];
  const bars = ' .:-=+*#%@';
  lines.push(`# Raw PCM audio — ${virt}`);
  lines.push(`# ${info.bytes} bytes headerless; interpreted below as signed 16-bit little-endian mono (the standard raw .pcm layout)`);
  lines.push(`# samples: ${info.samples} (16-bit LE mono) · stereo frames would be ${Math.floor(info.samples / 2)}`);
  lines.push(`# duration if 44.1 kHz: ${(info.samples / 44100).toFixed(3)} s · if 48 kHz: ${(info.samples / 48000).toFixed(3)} s`);
  lines.push(`# peak: ${info.peak}/32768 (${(info.peak / 32768).toFixed(3)} FS) at sample ${info.peakAt} · RMS: ${(info.rms / 32768).toFixed(3)} FS · mean/DC: ${info.mean.toFixed(1)}`);
  lines.push(`# clipped samples: ${info.clipped} · near-silent (<16): ${(100 * info.silent / info.samples).toFixed(1)}% · zero crossings: ${info.zeroCross}${info.samples ? ` (${(info.zeroCross / 2 / (info.samples / 48000)).toFixed(0)} Hz rough pitch at 48 kHz)` : ''}`);
  lines.push('');
  lines.push('# amplitude envelope (64 slices, full scale = 32768)');
  let line = '';
  for (let b = 0; b < info.env.length; b++) {
    const lvl = Math.round((info.env[b] / 32768) * (bars.length - 1));
    line += bars[Math.max(0, Math.min(bars.length - 1, lvl))];
  }
  lines.push('  |' + line + '|');
  lines.push(`  0${' '.repeat(20)}samples${' '.repeat(20)}${info.samples}`);
  lines.push('');
  lines.push('# first 16 samples (signed 16-bit LE)');
  lines.push('  ' + info.first.join(', '));
  return lines.join('\n') + '\n';
}

module.exports = { pngInfo, pngText, pcmInfo, pcmText, crc32 };
