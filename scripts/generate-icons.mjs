#!/usr/bin/env node
// Generates crisp shield-with-lock PNG icons for the extension with zero external dependencies.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { dirname, join } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

const __dirname = dirname(fileURLToPath(import.meta.url));
const ICONS_DIR = join(__dirname, "..", "extension", "icons");

// Precompute CRC32 table
const crcTable = new Uint32Array(256);
for (let n = 0; n < 256; n++) {
  let c = n;
  for (let k = 0; k < 8; k++) {
    c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
  }
  crcTable[n] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = crcTable[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function chunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(Buffer.concat([typeBuf, data])), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePng(width, height, rgba) {
  const sig = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    raw[y * (stride + 1)] = 0; // filter None
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }
  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    sig,
    chunk("IHDR", ihdr),
    chunk("IDAT", idat),
    chunk("IEND", Buffer.alloc(0)),
  ]);
}

// Signed-distance-ish sampling for a clean shield + lock icon on [0,1]x[0,1]
function insideShield(nx, ny) {
  // Shield spans x in [0.12, 0.88], y in [0.08, 0.93]
  const dx = Math.abs(nx - 0.5);
  if (ny < 0.08 || ny > 0.93) return false;
  // Slightly arched top
  const topY = 0.08 + 0.07 * (dx / 0.38) * (dx / 0.38);
  if (ny < topY) return false;
  if (ny <= 0.48) {
    return dx <= 0.38;
  }
  // Smooth curve tapering to bottom point at (0.5, 0.93)
  const t = (ny - 0.48) / (0.93 - 0.48); // 0..1
  const halfWidth = 0.38 * (1 - t * t);
  return dx <= halfWidth;
}

function insideInnerShield(nx, ny) {
  // Slightly inset shield for a crisp border
  const sx = 0.5 + (nx - 0.5) / 0.86;
  const sy = 0.5 + (ny - 0.5) / 0.86;
  return insideShield(sx, sy);
}

function insideLock(nx, ny) {
  const dx = Math.abs(nx - 0.5);
  // Lock body: optically centered in the shield (y in [0.42, 0.64], width 0.28)
  if (dx <= 0.14 && ny >= 0.42 && ny <= 0.64) {
    // Keyhole cutout centered in body
    const kdist = Math.hypot(nx - 0.5, ny - 0.505);
    if (kdist < 0.032) return false;
    if (dx < 0.016 && ny >= 0.505 && ny <= 0.58) return false;
    return true;
  }
  // Shackle: semicircular arc above y = 0.365 joined seamlessly to vertical legs down to y = 0.42
  const arcY = 0.365;
  const rOuter = 0.105;
  const rInner = 0.062;
  if (ny <= arcY) {
    const r = Math.hypot(nx - 0.5, ny - arcY);
    if (r <= rOuter && r >= rInner) return true;
  } else if (ny <= 0.42) {
    if (dx <= rOuter && dx >= rInner) return true;
  }
  return false;
}

function renderIcon(size) {
  const rgba = Buffer.alloc(size * size * 4);
  const samples = 4; // 4x4 supersampling for clean anti-aliasing

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      let rAcc = 0,
        gAcc = 0,
        bAcc = 0,
        aAcc = 0;
      for (let sy = 0; sy < samples; sy++) {
        for (let sx = 0; sx < samples; sx++) {
          const nx = (x + (sx + 0.5) / samples) / size;
          const ny = (y + (sy + 0.5) / samples) / size;

          if (!insideShield(nx, ny)) continue;

          let r, g, b;
          if (!insideInnerShield(nx, ny)) {
            // Outer rim: deep navy
            r = 15;
            g = 45;
            b = 92;
          } else if (insideLock(nx, ny)) {
            // Crisp white lock
            r = 248;
            g = 250;
            b = 252;
          } else {
            // Subtle vertical gradient slate-blue shield body
            const t = Math.max(0, Math.min(1, (ny - 0.08) / 0.85));
            r = Math.round(30 + (22 - 30) * t);
            g = Math.round(96 + (62 - 96) * t);
            b = Math.round(196 + (138 - 196) * t);
          }
          rAcc += r;
          gAcc += g;
          bAcc += b;
          aAcc += 255;
        }
      }

      const n = samples * samples;
      const idx = (y * size + x) * 4;
      if (aAcc > 0) {
        const count = aAcc / 255;
        rgba[idx] = Math.round(rAcc / count);
        rgba[idx + 1] = Math.round(gAcc / count);
        rgba[idx + 2] = Math.round(bAcc / count);
        rgba[idx + 3] = Math.round(aAcc / n);
      }
    }
  }
  return encodePng(size, size, rgba);
}

const checkOnly = process.argv.includes("--check");

if (checkOnly) {
  let ok = true;
  for (const size of [16, 32, 48, 128]) {
    const expected = renderIcon(size);
    const filePath = join(ICONS_DIR, `icon${size}.png`);
    const actual = readFileSync(filePath);
    if (!actual.equals(expected)) {
      console.error(
        `Icon out of date: extension/icons/icon${size}.png (run node scripts/generate-icons.mjs)`,
      );
      ok = false;
    }
  }
  if (!ok) process.exit(1);
  console.log("All icons match generator output byte-for-byte.");
} else {
  mkdirSync(ICONS_DIR, { recursive: true });
  for (const size of [16, 32, 48, 128]) {
    const png = renderIcon(size);
    writeFileSync(join(ICONS_DIR, `icon${size}.png`), png);
  }
  console.log("Generated icons in", ICONS_DIR);
}
