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

import {
  analyzeImageBasics,
  analyzeImagePixels,
  analyzeUndecodedImageBytes,
  analyzeTiffHiddenPixels,
  buildImageRepairCandidates,
  tryRebuildPngContainer
} from "./analyzer";

import { recoverPngDimensions } from "../png/dimensionRecovery";
import { encodeRgbaPng } from "../png/encode";
import { isWebp } from "./boundaries";
import { decodeTiffRaster, TiffPreviewError, type TiffPreviewIssue } from "./tiffPreview";
import { getWebpExifPayload } from "./webp";

export type ImageAnalysisResult = ReturnType<typeof analyzeImagePixels>;
export type TiffHiddenPixelResult = ReturnType<typeof analyzeTiffHiddenPixels>;
export type ImageBasicsWorkerResult = {
  analysis: ReturnType<typeof analyzeImageBasics>;
  exif: Record<string, unknown>;
  tiffPreview?: TiffPreviewResult;
};
export type TiffPreviewResult =
  | { png: Blob; width: number; height: number; bits: number; orientation: number; compression: number }
  | { issue: TiffPreviewIssue; compression?: number };
export type ImageRepairWorkerResult = {
  dimensions: Awaited<ReturnType<typeof recoverPngDimensions>>;
  candidates: ReturnType<typeof buildImageRepairCandidates>;
  rebuiltPng: ReturnType<typeof tryRebuildPngContainer>;
};

export type ImageWorkerRequest =
  | { action: "basics"; bytes: ArrayBuffer; fileType: string }
  | { action: "hidden-undecoded"; bytes: ArrayBuffer; fileType: string; metadataFields: number; recoveryRows: Array<[string, string]> }
  | { action: "hidden-pixels"; bytes: ArrayBuffer; fileType: string; metadataFields: number; pixels: ArrayBuffer; width: number; height: number }
  | { action: "tiff-hidden-pixels"; file: Parameters<typeof analyzeTiffHiddenPixels>[0]; pixels: ArrayBuffer; width: number; height: number }
  | { action: "tiff-preview"; source: Blob; offset: number }
  | { action: "repair"; bytes: ArrayBuffer; format: string };

function collectResultBuffers(value: unknown, buffers: Set<ArrayBuffer>, seen: WeakSet<object>): void {
  if (value instanceof Uint8Array || value instanceof Uint8ClampedArray) {
    if (value.buffer instanceof ArrayBuffer) buffers.add(value.buffer);
    return;
  }
  if (!value || typeof value !== "object" || seen.has(value)) return;
  seen.add(value);
  for (const item of Array.isArray(value) ? value : Object.values(value)) collectResultBuffers(item, buffers, seen);
}

async function parseImageMetadata(bytes: Uint8Array) {
  const payload = isWebp(bytes) ? getWebpExifPayload(bytes) : bytes;
  if (!payload) return {};
  try {
    const exifrModule = await import("exifr");
    return ((await exifrModule
      .parse(payload, { tiff: true, xmp: true, iptc: true, icc: true, jfif: true, ihdr: true, gps: true, reviveValues: false })
      .catch(() => null)) ?? {}) as Record<string, unknown>;
  } catch {
    return {};
  }
}

async function tiffPreview(source: Uint8Array | Blob, offset?: number): Promise<TiffPreviewResult> {
  try {
    const { pixels, ...page } = await decodeTiffRaster(source, offset);
    return { ...page, png: encodeRgbaPng(pixels, page.width, page.height) };
  } catch (error) {
    if (error instanceof TiffPreviewError) return { issue: error.issue, compression: error.compression };
    return { issue: "corrupt" };
  }
}

self.onmessage = async (event: MessageEvent<ImageWorkerRequest>) => {
  try {
    const request = event.data;
    if (request.action === "tiff-preview") {
      const result = await tiffPreview(request.source, request.offset);
      self.postMessage({ type: "result", result });
      return;
    }
    let result: ImageAnalysisResult | ImageBasicsWorkerResult | ImageRepairWorkerResult | TiffHiddenPixelResult;
    if (request.action === "tiff-hidden-pixels") {
      result = analyzeTiffHiddenPixels(request.file, {
        data: new Uint8ClampedArray(request.pixels), width: request.width, height: request.height
      });
    } else {
      const bytes = new Uint8Array(request.bytes);
      if (request.action === "basics") {
        const exif = await parseImageMetadata(bytes);
        const analysis = analyzeImageBasics(bytes, request.fileType, exif);
        result = analysis.formatLayer?.format === "TIFF" ? { analysis, exif, tiffPreview: await tiffPreview(bytes) } : { analysis, exif };
      } else if (request.action === "hidden-undecoded") {
        result = analyzeUndecodedImageBytes(bytes, request.fileType, request.metadataFields, request.recoveryRows);
      } else if (request.action === "hidden-pixels") {
        result = analyzeImagePixels(bytes, request.fileType, {
          data: new Uint8ClampedArray(request.pixels), width: request.width, height: request.height
        }, request.metadataFields);
      } else {
        result = {
          dimensions: await recoverPngDimensions(bytes),
          candidates: buildImageRepairCandidates(bytes, request.format),
          rebuiltPng: tryRebuildPngContainer(bytes)
        };
      }
    }
    const buffers = new Set<ArrayBuffer>();
    collectResultBuffers(result, buffers, new WeakSet());
    self.postMessage({ type: "result", result }, { transfer: [...buffers] });
  } catch (caught) {
    self.postMessage({ type: "error", error: caught instanceof Error ? caught.message : String(caught) });
  }
};
