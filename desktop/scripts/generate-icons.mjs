import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { deflateSync } from "node:zlib";

const here = dirname(fileURLToPath(import.meta.url));
const buildDir = resolve(here, "..", "build");
mkdirSync(buildDir, { recursive: true });

// Standard CRC-32 table for PNG chunks.
const CRC_TABLE = new Uint32Array(256);
for (let i = 0; i < 256; i++) {
  let c = i;
  for (let k = 0; k < 8; k++) {
    c = (c & 1) ? (0xedb88320 ^ (c >>> 1)) : (c >>> 1);
  }
  CRC_TABLE[i] = c >>> 0;
}

function crc32(buf) {
  let c = 0xffffffff;
  for (let i = 0; i < buf.length; i++) {
    c = CRC_TABLE[(c ^ buf[i]) & 0xff] ^ (c >>> 8);
  }
  return (c ^ 0xffffffff) >>> 0;
}

function makeChunk(type, data) {
  const typeBuf = Buffer.from(type, "ascii");
  const lenBuf = Buffer.alloc(4);
  lenBuf.writeUInt32BE(data.length, 0);
  const crcInput = Buffer.concat([typeBuf, data]);
  const crcBuf = Buffer.alloc(4);
  crcBuf.writeUInt32BE(crc32(crcInput), 0);
  return Buffer.concat([lenBuf, typeBuf, data, crcBuf]);
}

function encodePngRgba(width, height, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(width, 0);
  ihdr.writeUInt32BE(height, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0; // compression
  ihdr[11] = 0; // filter
  ihdr[12] = 0; // interlace

  const stride = width * 4;
  const raw = Buffer.alloc((stride + 1) * height);
  for (let y = 0; y < height; y++) {
    const rowStart = y * (stride + 1);
    raw[rowStart] = 0; // filter type 0 (None)
    rgba.copy(raw, rowStart + 1, y * stride, (y + 1) * stride);
  }

  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([
    signature,
    makeChunk("IHDR", ihdr),
    makeChunk("IDAT", idat),
    makeChunk("IEND", Buffer.alloc(0)),
  ]);
}

function clamp(v, min, max) {
  return v < min ? min : v > max ? max : v;
}

function mix(a, b, t) {
  return a + (b - a) * t;
}

function blendPixel(rgba, size, x, y, r, g, b, a) {
  if (x < 0 || y < 0 || x >= size || y >= size || a <= 0) return;
  const idx = (y * size + x) * 4;
  const sa = clamp(a, 0, 1);
  const da = rgba[idx + 3] / 255;
  const outA = sa + da * (1 - sa);
  if (outA <= 0) return;
  rgba[idx] = Math.round((r * sa + rgba[idx] * da * (1 - sa)) / outA);
  rgba[idx + 1] = Math.round((g * sa + rgba[idx + 1] * da * (1 - sa)) / outA);
  rgba[idx + 2] = Math.round((b * sa + rgba[idx + 2] * da * (1 - sa)) / outA);
  rgba[idx + 3] = Math.round(outA * 255);
}

// Signed distance to rounded rectangle centered at (cx, cy).
function sdRoundRect(px, py, cx, cy, hw, hh, radius) {
  const dx = Math.abs(px - cx) - hw + radius;
  const dy = Math.abs(py - cy) - hh + radius;
  const out = Math.hypot(Math.max(dx, 0), Math.max(dy, 0));
  const inside = Math.min(Math.max(dx, dy), 0);
  return out + inside - radius;
}

// Shield SDF in normalized coordinates ([-1, 1] x [-1, 1]).
function sdShield(nx, ny) {
  const ax = Math.abs(nx);
  // Flat slightly arched top, vertical upper sides, tapered curved bottom point.
  const topY = -0.58 + 0.08 * (ax / 0.56) * (ax / 0.56);
  if (ny < topY) {
    return Math.hypot(Math.max(ax - 0.52, 0), topY - ny);
  }
  if (ny <= -0.02) {
    const edgeX = 0.54;
    if (ax <= edgeX) return Math.max(ax - edgeX, topY - ny);
    return ax - edgeX;
  }
  // Taper from (0.54, -0.02) down to (0, 0.66) with gentle convex curve.
  const t = clamp((ny + 0.02) / 0.68, 0, 1);
  if (ny > 0.66) {
    return Math.hypot(ax, ny - 0.66);
  }
  const edgeX = 0.54 * Math.pow(1 - t, 0.72);
  return ax - edgeX;
}

function renderIcon(size, { transparentBg = false } = {}) {
  const rgba = Buffer.alloc(size * size * 4);
  const aa = 1.5 / (size * 0.5);

  for (let y = 0; y < size; y++) {
    for (let x = 0; x < size; x++) {
      const px = (x + 0.5) / size;
      const py = (y + 0.5) / size;
      const nx = (px - 0.5) * 2;
      const ny = (py - 0.5) * 2;

      if (!transparentBg) {
        // Rounded dark slate app tile.
        const tileDist = sdRoundRect(px, py, 0.5, 0.5, 0.44, 0.44, 0.19);
        const tileAlpha = clamp(0.5 - tileDist * size, 0, 1);
        if (tileAlpha > 0) {
          const grad = clamp((py - 0.06) / 0.88, 0, 1);
          const br = mix(17, 10, grad);
          const bg = mix(24, 15, grad);
          const bb = mix(39, 28, grad);
          blendPixel(rgba, size, x, y, br, bg, bb, tileAlpha);

          // Subtle inner border ring.
          const borderAlpha = tileAlpha * clamp(1 - Math.abs(tileDist + 0.008) * size * 0.5, 0, 1) * 0.35;
          if (borderAlpha > 0) {
            blendPixel(rgba, size, x, y, 96, 165, 250, borderAlpha);
          }
        }
      }

      // Shield shape (portcullis shield emblem).
      const sScale = transparentBg ? 1.25 : 1.0;
      const sx = nx / sScale;
      const sy = ny / sScale;
      const dShield = sdShield(sx, sy);
      const shieldAlpha = clamp(0.5 - dShield / aa, 0, 1);

      if (shieldAlpha > 0) {
        const g = clamp((sy + 0.6) / 1.26, 0, 1);
        // Emerald-to-teal security gradient.
        const sr = mix(52, 16, g);
        const sg = mix(211, 148, g);
        const sb = mix(153, 136, g);
        blendPixel(rgba, size, x, y, sr, sg, sb, shieldAlpha);

        // Dark inner cutout to create a crisp shield frame.
        const innerDist = sdShield(sx * 1.22, sy * 1.22 + 0.02);
        const innerAlpha = clamp(0.5 - innerDist / aa, 0, 1);
        if (innerAlpha > 0) {
          const ir = transparentBg ? 15 : 12;
          const ig = transparentBg ? 23 : 19;
          const ib = transparentBg ? 42 : 34;
          blendPixel(rgba, size, x, y, ir, ig, ib, innerAlpha);

          // Portcullis gate bars inside the shield (horizontal & vertical).
          const vBar = Math.abs(sx) < 0.042 || Math.abs(Math.abs(sx) - 0.175) < 0.04;
          const hBar = Math.abs(sy + 0.16) < 0.04 || Math.abs(sy - 0.06) < 0.04;
          if ((vBar && sy > -0.34 && sy < 0.34) || (hBar && Math.abs(sx) < 0.31)) {
            blendPixel(rgba, size, x, y, 226, 232, 240, innerAlpha * 0.96);
          }

          // Top highlight accent bar.
          if (Math.abs(sy + 0.16) < 0.04 && Math.abs(sx) < 0.31) {
            blendPixel(rgba, size, x, y, 110, 231, 183, innerAlpha * 0.85);
          }
        }
      }
    }
  }

  return encodePngRgba(size, size, rgba);
}

const icon512 = renderIcon(512, { transparentBg: false });
const tray32 = renderIcon(32, { transparentBg: true });

writeFileSync(resolve(buildDir, "icon.png"), icon512);
writeFileSync(resolve(buildDir, "tray-icon.png"), tray32);

console.log(`Generated desktop/build/icon.png (${icon512.length} bytes)`);
console.log(`Generated desktop/build/tray-icon.png (${tray32.length} bytes)`);
