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

import { describe, expect, it } from "vitest";
import { buildImageEnvelope } from "../src/features/image/envelope";
import { buildFormatLayer } from "../src/features/image/analyzer";
import type { ImageInfo } from "../src/models";
import { clearAnalysisResults, currentAnalysisResult, publishAnalysisResult } from "../src/features/analysis/resultStore";
import { analysisResultText, envelopeReportMarkdown } from "../src/features/analysis/result";
import { isAnalysisSnapshot, serializeAnalysisSnapshot } from "../src/features/analysis/snapshot";
import { copy } from "../src/i18n";

function makeImageInfo(overrides: Partial<ImageInfo> = {}): ImageInfo {
  return {
    name: "evidence.png",
    size: 2048,
    type: "image/png",
    decoded: true,
    width: 64,
    height: 64,
    dataUrl: "data:image/png;base64,",
    repairStatus: "Image opened successfully.",
    recoveryRows: [],
    exif: { Make: "ACME" },
    structureRows: [["Format", "PNG"]],
    formatLayers: [],
    hiddenRows: [],
    trailerBytes: new Uint8Array(0),
    trailerPreview: "",
    trailerText: "",
    lsbCandidates: [],
    hiddenPayloads: [],
    pngTextEntries: [],
    pngChunks: [],
    autoRevealPreviews: [],
    channelDataUrls: {
      red: "", green: "", blue: "", alpha: "", lsb: "", lsbRed: "", lsbGreen: "", lsbBlue: "",
      lowBitHeatmap: "", noiseMap: "", bitPlanes: []
    },
    ...overrides
  };
}

describe("buildImageEnvelope", () => {
  it("reports the original range of a TIFF tail candidate alongside the checked structure", () => {
    const directory = Buffer.from("49492a0008000000010000010400010000000100000000000000", "hex");
    const tail = Buffer.from("retained TIFF tail");
    const bytes = Buffer.concat([directory, tail]);
    const layer = buildFormatLayer(bytes, "TIFF")!;
    const result = buildImageEnvelope(makeImageInfo({ name: "evidence.tif", type: "TIFF", size: bytes.length, formatLayers: [layer] }));
    expect(result.artifacts).toMatchObject([{
      kind: "image-tiff-tail-candidate", offset: directory.length, size: tail.length, confidence: "medium"
    }]);
    expect(result.findings.map(finding => finding.code)).toContain("IMAGE_TIFF_TAIL_CANDIDATE");
    expect(result.findings.map(finding => finding.title)).not.toContain("Trailer data present");
    expect(result.limitations).toContainEqual(expect.objectContaining({ code: "IMAGE_TIFF_TAIL_SCOPE" }));
    expect(result.summary.metrics).toContainEqual({ label: "TIFF bytes beyond known references", value: String(tail.length) });
  });

  it("reports decode status and EXIF metadata as findings", () => {
    const envelope = buildImageEnvelope(makeImageInfo());
    expect(envelope.findings.some((finding) => finding.title === "Image decoded")).toBe(true);
    expect(envelope.findings.some((finding) => finding.title === "EXIF / metadata present")).toBe(true);
    expect(envelope.findings.every((finding) => finding.code)).toBe(true);
    expect(envelope.indicators).toHaveLength(0);
    expect(envelope.timeline).toHaveLength(0);
  });

  it("attributes TIFF render-derived analysis to its page and retains the original file range", () => {
    const directory = { page: 2, offset: 160 };
    const tiffPage = { ...directory, width: 244, height: 212, rendering: "rgba8" as const };
    const pixelScope = { width: 244, height: 212, sourceWidth: 244, sourceHeight: 212, tiffPage };
    const payload = { label: "Trailer", source: "Container trailer", offset: 300, offsetBasis: "file" as const,
      size: 2, extension: "bin", mime: "application/octet-stream", preview: "bytes", bytes: new Uint8Array(2) };
    const stream = { ...payload, label: "LSB payload", source: "LSB byte stream", offset: 16, offsetBasis: "lsb-stream" as const };
    const result = buildImageEnvelope(makeImageInfo({ name: "evidence.tif", type: "image/tiff", decoded: false,
      hiddenScan: { tiffDirectory: directory, pixelScope }, channelScope: pixelScope, hiddenPayloads: [payload, stream] }));
    expect(result.source[0].name).toBe("evidence.tif");
    expect(result.artifacts[0]).toMatchObject({ label: "Trailer", offset: 300 });
    expect(result.artifacts[1]).toMatchObject({ label: "LSB payload · TIFF page 2 at 0xA0", streamOffset: 16 });
    expect(result.data.tiffPixelAnalysis).toEqual({ hidden: { directory, pixelScope }, channels: pixelScope });
    expect(result.summary.metrics).toEqual(expect.arrayContaining([{ label: "Dimensions", value: "244 × 212" }, { label: "Decoded", value: "yes" }]));
    expect(result.limitations.map(item => item.code)).not.toContain("IMAGE_NOT_DECODED");
  });

  it("records a TIFF file-level scan for a page without decodable pixels", () => {
    const directory = { page: 3, offset: 312 };
    const result = buildImageEnvelope(makeImageInfo({ name: "evidence.tif", type: "image/tiff", hiddenScan: { tiffDirectory: directory } }));
    expect(result.data.tiffPixelAnalysis).toEqual({ hidden: { directory } });
    expect(result.summary.metrics).toContainEqual({ label: "Decoded", value: "no" });
    expect(result.limitations).toContainEqual(expect.objectContaining({ code: "IMAGE_NOT_DECODED", detail: expect.stringMatching(/TIFF page 3/) }));
  });

  it("keeps original-file and derived-stream offsets distinct through exports", () => {
    const payload = { label: "Trailer ZIP", source: "Container trailer", offset: 128, offsetBasis: "file" as const, size: 2, extension: "zip", mime: "application/zip", preview: "PK", bytes: new Uint8Array([0x50, 0x4b]) };
    const stream = { ...payload, label: "LSB R bit 0 MSB ZIP", source: "LSB byte stream (R bit 0 MSB)", offset: 16, offsetBasis: "lsb-stream" as const };
    const envelope = buildImageEnvelope(makeImageInfo({ hiddenPayloads: [payload, stream] }));
    const finding = envelope.findings.find((item) => item.title === "Reviewable payloads");
    expect(finding?.level).toBe("warn");
    expect(finding?.review).toBe(true);
    expect(envelope.artifacts).toHaveLength(2);
    expect(envelope.artifacts[0]).toMatchObject({ kind: "image-hidden-payload", offset: 128 });
    expect(envelope.artifacts[0].streamOffset).toBeUndefined();
    expect(envelope.artifacts[1]).toMatchObject({ kind: "image-hidden-payload", streamOffset: 16 });
    expect(envelope.artifacts[1].offset).toBeUndefined();
    const snapshot = serializeAnalysisSnapshot(envelope);
    expect(isAnalysisSnapshot(snapshot)).toBe(true);
    expect(snapshot.artifacts).toEqual(envelope.artifacts);
    expect(envelopeReportMarkdown(envelope, copy.en)).toContain("| LSB R bit 0 MSB ZIP | image-hidden-payload | LSB stream +0x10 | 2 |");
    expect(analysisResultText(envelope, copy.zh)).toContain("LSB R bit 0 MSB ZIP @ LSB 字节流 +0x10");
    snapshot.artifacts[1].streamOffset = -1;
    expect(isAnalysisSnapshot(snapshot)).toBe(false);
  });

  it("reports pending and completed native-pixel scans separately", () => {
    const pending = buildImageEnvelope(makeImageInfo());
    expect(pending.data).toMatchObject({ hiddenScanCompleted: false });
    expect(pending.limitations.map((item) => item.code)).toContain("IMAGE_HIDDEN_SCAN_PENDING");
    const pixelScope = { width: 1400, height: 714, sourceWidth: 1400, sourceHeight: 1000 };
    const scanned = buildImageEnvelope(makeImageInfo({ width: 1400, height: 1000, hiddenScan: { pixelScope } }));
    expect(scanned.data).toMatchObject({ hiddenScanCompleted: true, pixelScope });
    expect(scanned.limitations).toContainEqual({
      code: "IMAGE_PIXEL_SCOPE",
      detail: "Scanned the top-left 1400 × 714 pixels of the 1400 × 1000 image at native size."
    });
    expect(scanned.limitations.map((item) => item.code)).not.toContain("IMAGE_HIDDEN_SCAN_PENDING");
  });

  it("reports verified PNG recovery as a derived copy of the damaged original", () => {
    const envelope = buildImageEnvelope(makeImageInfo({
      decoded: false, width: 73, height: 2,
      dimensionRecovery: {
        status: "recovered", reason: "crc-and-scanlines", declaredWidth: 73, declaredHeight: 2,
        inflatedBytes: 12013, searchedWidth: 65535, candidateCount: 1, candidates: [{ width: 73, height: 41, crcMatch: true }]
      },
      repairCopies: [{
        filename: "evidence-recovered-1.png", label: "PNG dimensions 73 × 41", notes: ["Dimensions repaired"],
        method: "png-dimensions", extension: "png", mime: "image/png", bytes: Uint8Array.of(137, 80),
        preview: { src: "blob:preview", width: 73, height: 41 }
      }]
    }));
    expect(envelope.source.map((source) => source.name)).toEqual(["evidence.png"]);
    expect(envelope.summary.metrics).toContainEqual({ label: "Declared dimensions (unverified)", value: "73 × 2" });
    expect(envelope.findings.find((item) => item.code === "IMAGE_PNG_DIMENSIONS_RECOVERED")?.detail).toContain("Recovered 73 × 41");
    expect(envelope.limitations).toEqual(expect.arrayContaining([
      expect.objectContaining({ code: "IMAGE_NOT_DECODED" }), expect.objectContaining({ code: "IMAGE_REPAIR_SCOPE" })
    ]));
    expect(envelope.artifacts).toMatchObject([{ kind: "image-repair-copy", size: 2, mime: "image/png" }]);
    expect(envelope.artifacts[0].offset).toBeUndefined();
    expect(envelopeReportMarkdown(envelope, copy.en)).toContain("evidence-recovered-1.png");
    expect(envelope.data).toMatchObject({ decoded: false, repair: { copies: [{ size: 2, dimensions: { width: 73, height: 41 } }] } });
    expect(JSON.stringify(envelope.data)).not.toMatch(/blob:preview|"bytes"/);
  });

  it("records a completed repair check with no copies and flags unverified dimensions", () => {
    const original = makeImageInfo({ repairCopies: [] });
    const result = buildImageEnvelope(original);
    expect(result.findings).toContainEqual(expect.objectContaining({ code: "IMAGE_REPAIR_CHECKED", detail: "Created 0 repair copies. 0 opened for preview." }));
    expect(result.artifacts).toEqual([]);
    const ambiguous = buildImageEnvelope({
      ...original,
      dimensionRecovery: {
        status: "ambiguous", reason: "scanlines-only", declaredWidth: 64, declaredHeight: 2,
        inflatedBytes: 584, searchedWidth: 65535, candidateCount: 2, candidates: [{ width: 18, height: 8, crcMatch: false }]
      }
    });
    expect(ambiguous.findings).toContainEqual(expect.objectContaining({ code: "IMAGE_PNG_DIMENSIONS_CHECKED", level: "warn", review: true }));
    expect(ambiguous.findings.map((item) => item.code)).not.toContain("IMAGE_PNG_DIMENSIONS_RECOVERED");
  });

  it("publishes under the image tool key", () => {
    clearAnalysisResults();
    publishAnalysisResult("image", buildImageEnvelope(makeImageInfo()));
    const stored = currentAnalysisResult("image");
    expect(stored).not.toBeNull();
    expect(stored?.run.sequence).toBe(1);
    expect(stored?.summary.metrics.some((metric) => metric.label === "EXIF fields")).toBe(true);
    clearAnalysisResults();
  });
});
