/**
 * Forensics++ (ForensicsPP.com)
 * Local-first browser forensics workbench
 *
 * Copyright (c) 2026 DyNooob. All rights reserved.
 * Author: DyNooob
 * Website: https://www.forensicspp.com
 * Platform: DigiForensics.cn
 * Project: https://github.com/DyNooob/ForensicsPP
 *
 * Forensics++ is an open-source, browser-side toolkit for CTF/MISC,
 * lightweight forensic triage, encoding/decoding, metadata inspection,
 * hashes, archive parsing, and local analysis.
 *
 * Do not use this project for unauthorized access, intrusion,
 * privacy infringement, or unlawful activity.
 *
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

import jsQR, { type QRCode } from "jsqr";

const MAX_QR_SCAN_PIXELS = 4_000_000;
const MAX_QR_SCAN_EDGE = 2048;

export type QrScanSize = { width: number; height: number };
export type QrScanRequest = { port: MessagePort; size: QrScanSize };
export type QrScanStrategy = "original" | "mirror" | "binary" | "binary-invert";
export type QrScanSuccess = {
  code: QRCode;
  strategy: QrScanStrategy;
  scanWidth: number;
  scanHeight: number;
};

function toGrayscale(rgba: Uint8ClampedArray) {
  const gray = new Uint8Array(rgba.length / 4);
  for (let index = 0; index < gray.length; index++) {
    const pixel = index * 4;
    gray[index] = Math.round((rgba[pixel] * 299 + rgba[pixel + 1] * 587 + rgba[pixel + 2] * 114) / 1000);
  }
  return gray;
}

function otsuThreshold(gray: Uint8Array): number {
  const histogram = new Array<number>(256).fill(0);
  const total = gray.length;
  if (total === 0) return 127;
  for (let index = 0; index < gray.length; index++) histogram[gray[index]] += 1;
  let sum = 0;
  for (let threshold = 0; threshold < 256; threshold += 1) sum += threshold * histogram[threshold];
  let sumBackground = 0;
  let weightBackground = 0;
  let maxVariance = 0;
  let selected = 127;
  for (let threshold = 0; threshold < 256; threshold += 1) {
    weightBackground += histogram[threshold];
    if (weightBackground === 0) continue;
    const weightForeground = total - weightBackground;
    if (weightForeground === 0) break;
    sumBackground += threshold * histogram[threshold];
    const meanBackground = sumBackground / weightBackground;
    const meanForeground = (sum - sumBackground) / weightForeground;
    const between = weightBackground * weightForeground * (meanBackground - meanForeground) ** 2;
    if (between >= maxVariance) {
      maxVariance = between;
      selected = threshold;
    }
  }
  return selected;
}

function binarize(gray: Uint8Array, threshold: number, invert: boolean): Uint8ClampedArray {
  const out = new Uint8ClampedArray(gray.length * 4);
  for (let index = 0; index < gray.length; index++) {
    const value = gray[index] > threshold ? 255 : 0;
    const resolved = invert ? 255 - value : value;
    const pixel = index * 4;
    out[pixel] = out[pixel + 1] = out[pixel + 2] = resolved;
    out[pixel + 3] = 255;
  }
  return out;
}

function flipHorizontal(rgba: Uint8ClampedArray, width: number, height: number): Uint8ClampedArray {
  const out = new Uint8ClampedArray(rgba.length);
  const rowStride = width * 4;
  for (let y = 0; y < height; y += 1) {
    for (let x = 0; x < width; x += 1) {
      const source = (y * width + x) * 4;
      const destination = (y * width + (width - 1 - x)) * 4;
      out[destination] = rgba[source];
      out[destination + 1] = rgba[source + 1];
      out[destination + 2] = rgba[source + 2];
      out[destination + 3] = rgba[source + 3];
    }
  }
  return out;
}

function scanSizes({ width, height }: QrScanSize): QrScanSize[] {
  const maximum = Math.min(MAX_QR_SCAN_EDGE / Math.max(width, height), Math.sqrt(MAX_QR_SCAN_PIXELS / (width * height)));
  const scales = new Set([1, 2, 0.5].map(scale => Math.min(scale, maximum)));
  return [...scales].map(scale => ({ width: Math.max(1, Math.floor(width * scale)), height: Math.max(1, Math.floor(height * scale)) }));
}

function decode(data: Uint8ClampedArray, width: number, height: number, strategy: QrScanStrategy): QrScanSuccess | null {
  try {
    const code = jsQR(data, width, height);
    return code ? { code, strategy, scanWidth: width, scanHeight: height } : null;
  } catch {
    // Keep trying other candidates when the decoder rejects a single image.
    return null;
  }
}

function hasTransparency(pixels: Uint8ClampedArray) {
  for (let alpha = 3; alpha < pixels.length; alpha += 4) {
    if (pixels[alpha] !== 255) return true;
  }
  return false;
}

function compositeBackground(source: Uint8ClampedArray, target: Uint8ClampedArray, background: number) {
  for (let pixel = 0; pixel < source.length; pixel += 4) {
    const alpha = source[pixel + 3] / 255;
    const matte = background * (1 - alpha);
    target[pixel] = source[pixel] * alpha + matte;
    target[pixel + 1] = source[pixel + 1] * alpha + matte;
    target[pixel + 2] = source[pixel + 2] * alpha + matte;
    target[pixel + 3] = 255;
  }
}

function decodeVariants(pixels: Uint8ClampedArray, width: number, height: number) {
  const original = decode(pixels, width, height, "original");
  if (original) return original;
  const mirrored = decode(flipHorizontal(pixels, width, height), width, height, "mirror");
  if (mirrored) return mirrored;

  const gray = toGrayscale(pixels);
  const threshold = otsuThreshold(gray);
  return decode(binarize(gray, threshold, false), width, height, "binary")
    ?? decode(binarize(gray, threshold, true), width, height, "binary-invert");
}

async function scan({ port, size }: QrScanRequest) {
  for (const { width, height } of scanSizes(size)) {
    const pixels = await new Promise<Uint8ClampedArray | null>(resolve => {
      port.onmessage = event => resolve(event.data);
      port.postMessage({ width, height } satisfies QrScanSize);
    });
    if (!pixels || pixels.length !== width * height * 4) throw new Error("Could not read the image pixels for QR recognition");
    const transparent = hasTransparency(pixels);
    const prepared = transparent ? new Uint8ClampedArray(pixels.length) : pixels;
    if (transparent) compositeBackground(pixels, prepared, 255);
    const result = decodeVariants(prepared, width, height);
    if (result) return result;
    if (transparent) {
      // A transparent image may contain light modules intended for a dark background.
      compositeBackground(pixels, prepared, 0);
      const dark = decodeVariants(prepared, width, height);
      if (dark) return dark;
    }
  }
  return null;
}

self.onmessage = async ({ data }: MessageEvent<QrScanRequest>) => {
  try {
    self.postMessage({ type: "result", result: await scan(data) });
  } catch (error) {
    self.postMessage({ type: "error", error: error instanceof Error ? error.message : String(error) });
  } finally {
    data.port.close();
  }
};
