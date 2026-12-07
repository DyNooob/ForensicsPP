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

import { appVersion } from "../../config/app";
import type { CaseEvidenceFile, ImageInfo } from "../../models";
import type { AnalysisArtifact, AnalysisEnvelope, AnalysisFinding, AnalysisLimitation } from "../analysis/result";
import { dimensionRecoveryMessage } from "../png/presentation";

export type ImageEnvelopeMeta = {
  startedAt?: string;
  completedAt?: string;
};

const ARTIFACT_CAP = 200;

/**
 * Map an image analysis to a unified AnalysisEnvelope (beta.6 P0-2, C-B4).
 *
 * Image forensics surfaces container structure (PNG chunk CRC / risk chunks),
 * EXIF metadata, hidden data (LSB / trailer / embedded payloads), and repair
 * viability. Each extracted embedded payload becomes an artifact; structural
 * anomalies become review findings.
 */
export function buildImageEnvelope(image: ImageInfo, meta: ImageEnvelopeMeta = {}): AnalysisEnvelope {
  const startedAt = meta.startedAt ?? new Date().toISOString();
  const completedAt = meta.completedAt ?? new Date().toISOString();
  const pngBadCrc = image.pngChunks.filter((chunk) => !chunk.ok);
  const pngRiskChunks = image.pngChunks.filter((chunk) => chunk.risk.length);
  const hiddenTiffDirectory = image.hiddenScan?.tiffDirectory;
  const pixelScope = image.hiddenScan?.pixelScope;
  const hiddenTiffPage = pixelScope?.tiffPage;
  const channelTiffPage = image.channelScope?.tiffPage;
  const renderedPage = hiddenTiffPage ?? channelTiffPage;
  const analysisPage = renderedPage ?? hiddenTiffDirectory;
  const pageLabel = analysisPage ? `TIFF page ${analysisPage.page} at 0x${analysisPage.offset.toString(16).toUpperCase()}` : null;
  const decoded = analysisPage ? Boolean(renderedPage) : image.decoded;
  const dimensions = renderedPage ? `${renderedPage.width} × ${renderedPage.height}` : analysisPage ? "--"
    : image.width && image.height ? `${image.width} × ${image.height}` : "--";

  const findings: AnalysisFinding[] = [];
  findings.push({
    level: decoded ? "info" : "warn",
    title: decoded ? "Image decoded" : "Image not decoded",
    detail: pageLabel ? (decoded ? `Decoded pixels from ${pageLabel} are available for analysis.` : `Pixels from ${pageLabel} were unavailable. Original file evidence remains available.`)
      : decoded ? "Browser-decoded pixels are available for optional analysis."
        : "Container opened but pixel data could not be decoded. Run Repair to attempt container recovery; QR / channel analysis are unavailable until decode succeeds.",
    category: "image-decode",
    confidence: "high"
  });
  if (pngBadCrc.length) {
    findings.push({
      level: "warn",
      title: "PNG CRC mismatch",
      detail: `${pngBadCrc.length} PNG chunk(s) failed CRC validation; the file may be tampered or corrupted.`,
      category: "image-png-crc",
      review: true,
      confidence: "high"
    });
  }
  if (pngRiskChunks.length) {
    findings.push({
      level: "warn",
      title: "Risky / private PNG chunks",
      detail: `${pngRiskChunks.length} PNG chunk(s) carry risk flags (${pngRiskChunks.slice(0, 8).map((chunk) => `${chunk.type}@0x${chunk.offset.toString(16).toUpperCase()}`).join(", ")}${pngRiskChunks.length > 8 ? " …" : ""}).`,
      category: "image-png-risk",
      review: true,
      confidence: "medium"
    });
  }
  if (image.hiddenPayloads.length) {
    findings.push({
      level: "warn",
      title: "Reviewable payloads",
      detail: `${image.hiddenPayloads.length} payload record(s) available for review (${image.hiddenPayloads.slice(0, 6).map((payload) => payload.label).join(", ")}${image.hiddenPayloads.length > 6 ? " …" : ""}).`,
      category: "image-hidden-payload",
      review: true,
      confidence: "high"
    });
  }
  if (image.lsbCandidates.length) {
    findings.push({
      level: "warn",
      title: "LSB steganography candidates",
      detail: `${image.lsbCandidates.length} LSB plane(s) produced readable text; review for hidden messages.`,
      category: "image-lsb",
      review: true,
      confidence: "medium"
    });
  }
  if (image.trailerBytes.length) {
    findings.push({
      level: "info",
      title: "Trailer data present",
      detail: `${image.trailerBytes.length.toLocaleString()} byte(s) follow the declared image end; may contain appended data.`,
      category: "image-trailer",
      confidence: "high"
    });
  }
  const pictureLayer = image.formatLayers.find((layer) => layer.format === "JPEG" || layer.format === "GIF" || layer.format === "WEBP" || layer.format === "BMP" || layer.format === "HEIF/AVIF");
  const webp = pictureLayer?.format === "WEBP" ? pictureLayer.webp : undefined;
  const heif = pictureLayer?.format === "HEIF/AVIF" ? pictureLayer.heif : undefined;
  const tiffLayer = image.formatLayers.find((layer) => layer.format === "TIFF");
  const tiffExtent = tiffLayer?.tiff.referencedExtent;
  const tiffTail = tiffExtent?.status === "resolved" && tiffExtent.trailingBytes > 0 ? tiffExtent : null;
  const tiffTailLabel = "TIFF tail candidate";
  if (tiffTail) {
    findings.push({
      code: "IMAGE_TIFF_TAIL_CANDIDATE",
      level: "info",
      title: tiffTailLabel,
      detail: `${tiffTail.trailingBytes.toLocaleString()} byte(s) follow the known TIFF references at file offset 0x${tiffTail.end.toString(16).toUpperCase()}.`,
      category: "image-tiff",
      confidence: "medium",
      review: true
    });
  }
  for (const finding of tiffLayer?.findings ?? []) {
    const warning = finding.level === "warn";
    findings.push({ ...finding, level: warning ? "warn" : "info", category: "image-tiff", review: warning });
  }
  if (pictureLayer?.format === "HEIF/AVIF") {
    for (const finding of pictureLayer.findings) {
      const warning = finding.level === "warn";
      findings.push({ ...finding, level: warning ? "warn" : "info", category: "image-heif", review: warning });
    }
  }
  if (pictureLayer) {
    const end = pictureLayer.format === "JPEG" ? pictureLayer.jpeg.logicalEnd
      : pictureLayer.format === "GIF" ? pictureLayer.gif.logicalEnd
        : pictureLayer.format === "BMP" ? pictureLayer.bmp.logicalEnd
          : pictureLayer.format === "HEIF/AVIF" ? pictureLayer.heif.logicalEnd : pictureLayer.webp.logicalEnd;
    const found = end >= 0;
    findings.push({
      code: found ? "IMAGE_CONTAINER_END" : "IMAGE_CONTAINER_END_UNRESOLVED",
      level: found ? "info" : "warn",
      title: found ? "Image container boundary" : "Image container boundary unresolved",
      detail: found
        ? `${pictureLayer.format} ends at file offset 0x${end.toString(16).toUpperCase()} (exclusive).`
        : pictureLayer.format === "WEBP"
          ? "The WEBP RIFF range could not be verified. The trailer size is undetermined."
          : pictureLayer.format === "BMP"
            ? "The BMP file size could not be verified. The trailer size is undetermined."
            : pictureLayer.format === "HEIF/AVIF"
              ? "The HEIF box range could not be verified. The trailer size is undetermined."
              : `${pictureLayer.format} structure stops before a valid end marker. The trailer size is undetermined.`,
      category: "image-boundary"
    });
  }
  if (Object.keys(image.exif).length) {
    findings.push({
      level: "info",
      title: "EXIF / metadata present",
      detail: `${Object.keys(image.exif).length} metadata field(s) extracted.`,
      category: "image-exif",
      confidence: "high"
    });
  }

  const recovery = image.dimensionRecovery;
  const repairCopies = image.repairCopies;
  if (repairCopies) {
    const previewCount = repairCopies.filter((candidate) => candidate.preview).length;
    findings.push({
      code: "IMAGE_REPAIR_CHECKED",
      level: "info",
      title: "Image repair check completed",
      detail: `Created ${repairCopies.length} repair copies. ${previewCount} opened for preview.`,
      category: "image-repair"
    });
    if (recovery) {
      const verified = recovery.status === "recovered";
      findings.push({
        code: verified ? "IMAGE_PNG_DIMENSIONS_RECOVERED" : "IMAGE_PNG_DIMENSIONS_CHECKED",
        level: verified || recovery.status === "consistent" ? "info" : "warn",
        title: verified ? "PNG dimensions recovered" : "PNG dimensions checked",
        detail: dimensionRecoveryMessage(recovery, true),
        category: "image-repair",
        confidence: verified || recovery.status === "consistent" ? "high" : "medium",
        review: recovery.status === "ambiguous" || recovery.status === "unavailable"
      });
    }
  }

  const availableArtifacts = ARTIFACT_CAP - Number(Boolean(tiffTail));
  const includedPayloads = image.hiddenPayloads.slice(0, Math.max(0, availableArtifacts - (repairCopies?.length ?? 0)));
  const trailerIndex = includedPayloads.findIndex((payload) => payload.source === "Container trailer");
  const artifacts: AnalysisArtifact[] = includedPayloads
    .map((payload, index) => {
      const derived = payload.offsetBasis === "lsb-stream";
      const withinTrailer = payload.source === "Embedded in trailer" && trailerIndex >= 0;
      return {
        id: `payload-${index}`,
        label: derived && hiddenTiffPage ? `${payload.label} · TIFF page ${hiddenTiffPage.page} at 0x${hiddenTiffPage.offset.toString(16).toUpperCase()}` : payload.label,
        kind: "image-hidden-payload",
        ...(withinTrailer ? { parentId: `payload-${trailerIndex}` } : {}),
        ...(derived ? { streamOffset: payload.offset } : { offset: payload.offset }),
        size: payload.size,
        extension: payload.extension,
        mime: payload.mime,
        confidence: derived ? "medium" : "high"
      };
    });
  if (tiffTail) {
    artifacts.push({
      id: "tiff-tail",
      label: tiffTailLabel,
      kind: "image-tiff-tail-candidate",
      offset: tiffTail.end,
      size: tiffTail.trailingBytes,
      extension: "bin",
      mime: "application/octet-stream",
      confidence: "medium"
    });
  }
  for (const [index, candidate] of (repairCopies ?? []).slice(0, availableArtifacts).entries()) {
    artifacts.push({
      id: `repair-${index}`,
      label: `${candidate.filename} · ${candidate.label}`,
      kind: "image-repair-copy",
      size: candidate.bytes.byteLength,
      extension: candidate.extension,
      mime: candidate.mime
    });
  }

  const limitations: AnalysisLimitation[] = [
    { code: "IMAGE_TRIAGE_SCOPE", detail: "This workbench supports container and metadata checks, bounded hidden-data scans, and repair candidates." }
  ];
  if (tiffTail) {
    limitations.push({ code: "IMAGE_TIFF_TAIL_SCOPE", detail: "The candidate follows known TIFF references. It may contain padding or bytes referenced by private tags." });
  }
  if (hiddenTiffPage || channelTiffPage) {
    limitations.push({ code: "IMAGE_TIFF_RENDERED_PIXELS", detail: "TIFF pixel checks use the rendered pixels from the recorded page. The local RGBA8 renderer applies TIFF orientation and uses display RGB values. Source ICC data can be reviewed in the TIFF directory." });
  }
  if (!image.hiddenScan) {
    limitations.push({ code: "IMAGE_HIDDEN_SCAN_PENDING", detail: "Hidden-data scanning has not completed for this image." });
  }
  if (pixelScope) {
    limitations.push(
      { code: "IMAGE_PIXEL_SCOPE", detail: `Scanned the top-left ${pixelScope.width} × ${pixelScope.height} pixels of the ${pixelScope.sourceWidth} × ${pixelScope.sourceHeight} image at native size.` },
      { code: "IMAGE_LSB_SCOPE", detail: "LSB checks inspect prefixes of derived streams from browser-decoded pixels. Color management and transparency can affect the decoded RGB values." }
    );
  }
  if (!decoded) {
    limitations.push({ code: "IMAGE_NOT_DECODED", detail: hiddenTiffDirectory
      ? `TIFF page ${hiddenTiffDirectory.page} could not supply pixels for the hidden-data scan. File-level findings remain available.`
      : "Pixel-dependent analysis (QR, channel planes) was skipped because the image could not be decoded." });
  }
  if (repairCopies?.length) {
    limitations.push({ code: "IMAGE_REPAIR_SCOPE", detail: "Original evidence is preserved. Repair copies are derived files. Preview validation covers browser decoding." });
  }

  const source: CaseEvidenceFile = {
    name: image.name,
    size: image.size,
    type: image.type,
    lastModified: ""
  };
  const byteSummary = tiffExtent
    ? tiffExtent.status === "resolved" ? `${tiffExtent.trailingBytes.toLocaleString()} byte(s) beyond known TIFF references` : "TIFF referenced end unresolved"
    : `${image.trailerBytes.length.toLocaleString()} trailer byte(s)`;

  return {
    schemaVersion: "1",
    id: `image-${startedAt}-${Math.random().toString(36).slice(2, 8)}`,
    analyzer: { id: "image", version: appVersion },
    source: [source],
    run: { startedAt, completedAt, parameters: { format: image.type } },
    summary: {
      title: "Image analysis",
      text: `${image.type}${pageLabel ? ` · ${pageLabel}` : ""} · ${dimensions} · ${decoded ? "decoded" : "not decoded"} · ${image.hiddenPayloads.length} embedded payload(s), ${Object.keys(image.exif).length} EXIF field(s), ${byteSummary}.`,
      metrics: [
        { label: "Name", value: image.name },
        { label: "Type", value: image.type },
        { label: "Size", value: `${image.size.toLocaleString()} B` },
        ...(pageLabel ? [{ label: "TIFF analysis page", value: pageLabel }] : []),
        { label: decoded ? "Dimensions" : "Declared dimensions (unverified)", value: dimensions },
        { label: "Decoded", value: decoded ? "yes" : "no" },
        { label: "EXIF fields", value: String(Object.keys(image.exif).length) },
        { label: "Embedded payloads", value: String(image.hiddenPayloads.length) },
        { label: "PNG chunks", value: String(image.pngChunks.length) },
        { label: "PNG bad CRC", value: String(pngBadCrc.length) },
        { label: "PNG risk chunks", value: String(pngRiskChunks.length) },
        { label: "LSB candidates", value: String(image.lsbCandidates.length) },
        tiffExtent
          ? { label: "TIFF bytes beyond known references", value: tiffExtent.status === "resolved" ? String(tiffExtent.trailingBytes) : "–" }
          : { label: "Trailer bytes", value: String(image.trailerBytes.length) },
        ...(webp?.frameCount ? [
          { label: "WEBP animation frames", value: String(webp.frameCount) },
          { label: "WEBP frame duration sum (ms)", value: String(webp.durationMs) }
        ] : []),
        ...(repairCopies ? [{ label: "Repair copies", value: String(repairCopies.length) }] : [])
      ]
    },
    findings: findings.map((finding) => ({ ...finding, code: finding.code ?? finding.category ?? "image.finding" })),
    indicators: [],
    artifacts,
    timeline: [],
    coverage: { status: "structural" },
    limitations,
    data: {
      name: image.name,
      type: image.type,
      size: image.size,
      decoded: image.decoded,
      width: image.width,
      height: image.height,
      exifFieldCount: Object.keys(image.exif).length,
      pngChunkCount: image.pngChunks.length,
      pngBadCrc: pngBadCrc.length,
      pngRiskChunks: pngRiskChunks.length,
      hiddenPayloadCount: image.hiddenPayloads.length,
      hiddenScanCompleted: Boolean(image.hiddenScan),
      ...(pixelScope ? { pixelScope } : {}),
      ...(webp ? { webp } : {}),
      ...(heif ? { heif } : {}),
      ...(tiffLayer ? { tiff: tiffLayer.tiff } : {}),
      ...(image.tiffPixelPreview ? { tiffPixelPreview: image.tiffPixelPreview } : {}),
      ...(hiddenTiffDirectory || channelTiffPage ? { tiffPixelAnalysis: {
        ...(hiddenTiffDirectory ? { hidden: { directory: hiddenTiffDirectory, ...(pixelScope ? { pixelScope } : {}) } } : {}),
        ...(channelTiffPage ? { channels: image.channelScope } : {})
      } } : {}),
      lsbCandidateCount: image.lsbCandidates.length,
      trailerBytes: image.trailerBytes.length,
      repairStatus: image.repairStatus,
      ...(repairCopies ? { repair: {
        ...(recovery ? { dimensions: recovery } : {}),
        copies: repairCopies.map(({ bytes, preview, ...metadata }) => ({
          ...metadata,
          size: bytes.byteLength,
          ...(preview ? { dimensions: { width: preview.width, height: preview.height } } : {})
        }))
      } } : {})
    }
  };
}
