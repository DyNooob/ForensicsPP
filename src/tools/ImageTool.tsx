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

import { AnalysisNotice, FindingCard, ErrorNotice, FileOpenFeedback } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import { localizeAnalysisText, sortFindings } from "../core/analysisPresentation";
import { dimensionRecoveryMessage } from "../features/png/presentation";
import { PNG_CHUNK_LIMIT } from "../features/png/parser";
import React from "react";
import { PasteButton } from "../components/ClipboardImport";
import { AutoTextarea } from "../components/AutoTextarea";
import { Modal } from "antd";
import { ImageViewer, type ImageViewState } from "../components/image/ImageViewer";
import { ImageMetadata, ImageMetadataHighlights } from "../components/image/ImageMetadata";
import { ImageReviewSummary } from "../components/image/ImageReviewSummary";
import { ImageHiddenDirectory } from "../components/image/ImageHiddenDirectory";
import { GifFrameDirectory } from "../components/image/GifFrameDirectory";
import { JpegMarkerDirectory } from "../components/image/JpegMarkerDirectory";
import { WebpDirectory } from "../components/image/WebpDirectory";
import { HeifBoxDirectory } from "../components/image/HeifBoxDirectory";
import { BmpDirectory } from "../components/image/BmpDirectory";
import { TiffDirectory } from "../components/image/TiffDirectory";
import { TiffExtentSummary, TiffTailDialog } from "../components/image/TiffFileExtent";
import { TiffPagePicker, TiffPreviewPane, tiffPageLabel, tiffPreviewMessage } from "../components/image/TiffPreviewPane";
import { useTiffPageRaster } from "../components/image/useTiffPageRaster";
import { PngChunkDirectory } from "../components/image/PngChunkDirectory";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { AButton, ALinearProgress, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle, ResponsiveDataTable } from "../components/ui";
import { copy } from "../i18n";
import type { ImageInfo, ImagePixelScope, ImageRepairCopy, ImageTiffDirectoryRef, ImageTiffPageSource } from "../models";
import { buildImageEnvelope } from "../features/image/envelope";
import { scanQrRobust } from "../features/qr/scan";
import { qrOriginalLocation } from "../features/qr/analyzer";
import type { QrScanStrategy } from "../features/qr/qr.worker";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import type { ImageAnalysisResult, ImageBasicsWorkerResult, ImageRepairWorkerResult, ImageWorkerRequest, TiffHiddenPixelResult, TiffPreviewResult } from "../features/image/image.worker";

type ImageService = (...args: any[]) => any;
type ImageRepairCandidate = Pick<ImageRepairCopy, "method" | "label" | "notes" | "bytes" | "mime">;
type ImageLightboxState = { src: string; label: string; filename?: string | null; open?: boolean; view?: ImageViewState };
type ImageWorkspace = { name: string; type: string; lastModified: number; bytes: Uint8Array };
type TiffPageScan = { result: TiffHiddenPixelResult; pixelScope: ImagePixelScope };
type TiffHiddenFile = NonNullable<ImageBasicsWorkerResult["analysis"]["tiffHidden"]> & {
  pages: Map<number, TiffPageScan>;
};
type ImageSource = { file: File; bytes: Uint8Array; image: HTMLImageElement | null; exif: Record<string, unknown>; format: string; tiffHidden?: TiffHiddenFile };
type QrPoint = [string, string];
type ImageQrResult = {
  found: boolean;
  tiffPage?: ImageTiffPageSource;
  payload: string;
  payloadBytes: number[];
  payloadType: string;
  decodedBytes: number;
  scanWidth: number;
  scanHeight: number;
  scanStrategy: QrScanStrategy | null;
  payloadRows: QrPoint[];
  cornerRows: QrPoint[];
  geometryRows: QrPoint[];
};
const MAX_IMAGE_FILE_BYTES = 64 * 1024 * 1024;
const MAX_PERSISTED_IMAGE_BYTES = 8 * 1024 * 1024;
const RECENT_TIFF_SCANS = 3;

const runImageWorker = <T,>(request: ImageWorkerRequest, transfer: Transferable[], signal: AbortSignal) => runWorkerTask<ImageWorkerRequest, T>({
  createWorker: () => new Worker(new URL("../features/image/image.worker.ts", import.meta.url), { type: "module" }),
  request,
  transfer,
  signal,
  timeoutMs: 120_000
});
const readTiffPage = (source: File, offset: number, signal: AbortSignal) =>
  runImageWorker<TiffPreviewResult>({ action: "tiff-preview", source, offset }, [], signal);

function imageStem(name: string) {
  return name.replace(/\.[^.]+$/, "") || "image";
}

function applyTiffHiddenScan(image: ImageInfo, tiffDirectory: ImageTiffDirectoryRef, result: TiffHiddenPixelResult, pixelScope?: ImagePixelScope): ImageInfo {
  return {
    ...image,
    hiddenScan: { tiffDirectory, pixelScope },
    hiddenFindings: result.findings,
    hiddenRows: result.hiddenRows,
    lsbCandidates: result.lsbCandidates,
    hiddenPayloads: [...image.hiddenPayloads.filter(payload => payload.offsetBasis === "file"), ...result.hiddenPayloads]
  };
}

function rememberTiffPageScan(pages: Map<number, TiffPageScan>, offset: number, scan: TiffPageScan) {
  pages.delete(offset);
  pages.set(offset, scan);
  if (pages.size > RECENT_TIFF_SCANS) {
    const oldest = pages.keys().next();
    if (!oldest.done) pages.delete(oldest.value);
  }
}

function pixelScopeText(scope: ImagePixelScope, t: (typeof copy)["zh"]) {
  return t.imageNativePixelScope
    .replace("{tileWidth}", String(scope.width))
    .replace("{tileHeight}", String(scope.height))
    .replace("{imageWidth}", String(scope.sourceWidth))
    .replace("{imageHeight}", String(scope.sourceHeight));
}

function formatExifValue(value: unknown) {
  if (value == null) return "--";
  if (typeof value === "string") return value || "--";
  if (value instanceof Date) return Number.isNaN(value.getTime()) ? String(value) : value.toISOString();
  if (typeof value !== "object") return String(value);
  const seen = new WeakSet<object>();
  try {
    return JSON.stringify(value, (_key, item: unknown) => {
      if (typeof item === "bigint") return item.toString();
      if (item instanceof Date) return Number.isNaN(item.getTime()) ? String(item) : item.toISOString();
      if (ArrayBuffer.isView(item)) {
        const bytes = new Uint8Array(item.buffer, item.byteOffset, item.byteLength);
        const preview = Array.from(bytes.subarray(0, 256), (byte) => byte.toString(16).padStart(2, "0")).join(" ");
        return bytes.byteLength > 256 ? `${preview} ... (${bytes.byteLength} bytes)` : preview;
      }
      if (item && typeof item === "object") {
        if (seen.has(item)) return "[Circular]";
        seen.add(item);
      }
      return item;
    }, 2) ?? String(value);
  } catch {
    return String(value);
  }
}

function sanitizeChannelLabel(label: string) {
  const slug = label.replace(/[^\w.-]+/g, "-").replace(/^-+|-+$/g, "") || "channel";
  return slug;
}

export type ImageToolServices = {
  buildAutoRevealPreviews: ImageService;
  bytesToDataUrl: ImageService;
  createChannelPreviews: typeof import("../features/image/analyzer").createChannelPreviews;
  createImageAnalysisPixels: typeof import("../features/image/analyzer").createImageAnalysisPixels;
  detectImageFormat: ImageService;
  emptyImageChannels: ImageService;
  guessImageDimensions: ImageService;
  imageExtensionForMime: ImageService;
  imageMimeForFormat: ImageService;
  imagePlaceholderDataUrl: ImageService;
  loadBrowserImage: ImageService;
  revokeImageObjectUrls: ImageService;
  revokeImagePreviewUrl: ImageService;
  revokeImagePreviewUrls: ImageService;
  classifyQrPayload: (payload: string) => string;
  parseQrPayloadDetails: (payload: string, payloadType: string) => QrPoint[];
  qrPointRow: (label: string, point: unknown) => QrPoint | null;
  qrGeometryRows: (location: Record<string, unknown>, imageWidth: number, imageHeight: number) => QrPoint[];
};

export function ImageTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: ImageToolServices; active?: boolean }) {
  const {
    buildAutoRevealPreviews, bytesToDataUrl, createChannelPreviews, createImageAnalysisPixels,
    detectImageFormat, emptyImageChannels, guessImageDimensions,
    imageExtensionForMime, imageMimeForFormat, imagePlaceholderDataUrl,
    loadBrowserImage, revokeImagePreviewUrl, revokeImagePreviewUrls, revokeImageObjectUrls
  } = services;
  const isEnglish = t.waiting === "Waiting";
  const [imageInfo, setImageInfo] = React.useState<ImageInfo | null>(null);
  const [tiffPageOffset, setTiffPageOffset] = React.useState<number | null>(null);
  const [tiffDirectoryOffset, setTiffDirectoryOffset] = React.useState<number | null>(null);
  const [showTiffTail, setShowTiffTail] = React.useState(false);
  const [tiffPrimaryIssue, setTiffPrimaryIssue] = React.useState<Exclude<TiffPreviewResult, { png: Blob }> | undefined>();
  const [previewVersion, setPreviewVersion] = React.useState<"original" | "recovered">("original");
  const sourceRuntime = useToolRuntime("image", active, { background: true });
  const loading = sourceRuntime.status === "running";
  const cancelled = sourceRuntime.status === "cancelled";
  const openError = sourceRuntime.error?.error ?? "";
  const [openingFile, setOpeningFile] = React.useState("");
  const [attempt, setAttempt] = React.useState<{ file: File; persist: boolean } | null>(null);
  const [advancedTask, setAdvancedTask] = React.useState<"hidden" | "channels" | "repair" | "">("");
  const hiddenScanning = advancedTask === "hidden";
  const advancedTaskRef = React.useRef<typeof advancedTask>("");
  const updateAdvancedTask = (task: typeof advancedTask) => {
    advancedTaskRef.current = task;
    setAdvancedTask(task);
  };
  const [error, setError] = React.useState("");
  const [storageNotice, setStorageNotice] = React.useState("");
  const [isImageDropActive, setIsImageDropActive] = React.useState(false);
  const [imagePage, setImagePage] = React.useState<"overview" | "structure" | "hidden" | "channels" | "qr" | "repair">(() => {
    if (typeof window === "undefined") return "overview";
    const legacy = window.location.hash.replace(/^#/, "").toLowerCase();
    if (["png", "gif", "jpeg", "webp", "bmp", "tiff", "heif"].includes(legacy)) return "structure";
    return legacy === "qr" ? "qr" : "overview";
  });
  const [imageFormatLayer, setImageFormatLayer] = React.useState<"container" | "exif" | "PNG" | "GIF" | "JPEG" | "WEBP" | "BMP" | "TIFF" | "HEIF/AVIF">("container");
  const [qrResult, setQrResult] = React.useState<ImageQrResult | null>(null);
  const qrRuntime = useToolRuntime("image", active, { background: true });
  const qrScanning = qrRuntime.status === "running";
  const [lightbox, setLightbox] = React.useState<ImageLightboxState | null>(null);
  const overviewViews = React.useRef(new Map<string, ImageViewState>());
  const [restoredSource, setRestoredSource] = React.useState<ImageWorkspace | null>(null);
  React.useEffect(() => {
    if (!active || typeof window === "undefined") return;
    const legacy = window.location.hash.replace(/^#/, "").toLowerCase();
    if (legacy === "png") { setImagePage("structure"); setImageFormatLayer("PNG"); }
    else if (["gif", "jpeg", "webp", "bmp", "tiff", "heif"].includes(legacy)) { setImagePage("structure"); setImageFormatLayer(legacy === "heif" ? "HEIF/AVIF" : legacy.toUpperCase() as "GIF" | "JPEG" | "WEBP" | "BMP" | "TIFF"); }
    else if (legacy === "qr") setImagePage("qr");
  }, [active]);

  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const analysisIdRef = React.useRef(0);
  const advancedAbortRef = React.useRef<AbortController | null>(null);
  const channelTimerRef = React.useRef<number | null>(null);
  const autoHiddenAnalysisRef = React.useRef<number | null>(null);
  const restoreStartedRef = React.useRef(false);
  const sourceRef = React.useRef<ImageSource | null>(null);
  const tiffLayer = imageInfo?.formatLayers.find(layer => layer.format === "TIFF");
  const tiffExtent = tiffLayer?.tiff.referencedExtent;
  const tiffTail = tiffExtent?.status === "resolved" && tiffExtent.trailingBytes > 0 ? tiffExtent : null;
  const tiffPages = React.useMemo(() => tiffLayer?.tiff.directories.filter(directory => directory.offset === tiffLayer.tiff.ifd0Offset || directory.raster) ?? [], [tiffLayer]);
  const tiffPageIndex = Math.max(0, tiffPages.findIndex(directory => directory.offset === tiffPageOffset));
  const activeTiffDirectory = tiffPages[tiffPageIndex];
  const tiffDirectory: ImageTiffDirectoryRef | undefined = activeTiffDirectory && { page: tiffPageIndex + 1, offset: activeTiffDirectory.offset };
  const secondaryTiffOffset = tiffPageIndex > 0 ? tiffDirectory?.offset ?? null : null;
  const tiffRaster = useTiffPageRaster(sourceRef.current?.file, secondaryTiffOffset, readTiffPage, loadBrowserImage);
  const pageLoading = secondaryTiffOffset !== null && !tiffRaster;
  const pixelImage = secondaryTiffOffset === null ? sourceRef.current?.image ?? null : tiffRaster && "image" in tiffRaster ? tiffRaster.image : null;
  const tiffPageSource: ImageTiffPageSource | undefined = tiffDirectory && pixelImage ? {
    ...tiffDirectory, width: pixelImage.naturalWidth, height: pixelImage.naturalHeight,
    rendering: secondaryTiffOffset !== null || imageInfo?.tiffPixelPreview ? "rgba8" : "browser"
  } : undefined;
  const originalUrlRef = React.useRef("");
  const tiffPrimaryUrlRef = React.useRef("");
  const releaseOriginalUrl = React.useCallback(() => {
    if (originalUrlRef.current) URL.revokeObjectURL(originalUrlRef.current);
    if (tiffPrimaryUrlRef.current) URL.revokeObjectURL(tiffPrimaryUrlRef.current);
    originalUrlRef.current = "";
    tiffPrimaryUrlRef.current = "";
  }, []);
  const workspace = useToolWorkspace<ImageWorkspace>({
    id: "image",
    version: 2,
    isValid: (value): value is ImageWorkspace => Boolean(value && typeof value === "object" && typeof (value as ImageWorkspace).name === "string" && (value as ImageWorkspace).bytes instanceof Uint8Array),
    onRestore: setRestoredSource
  });

  useWorkspaceSessionData(Boolean(attempt || (imageInfo && (workspace.state !== "saved"
    || imageInfo.size > MAX_PERSISTED_IMAGE_BYTES || previewVersion === "recovered" || tiffPageOffset !== null))));

  React.useEffect(() => () => {
    analysisIdRef.current += 1;
    advancedAbortRef.current?.abort();
    if (channelTimerRef.current !== null) window.clearTimeout(channelTimerRef.current);
    revokeImageObjectUrls();
    releaseOriginalUrl();
  }, [revokeImageObjectUrls, releaseOriginalUrl]);

  React.useEffect(() => {
    if (active) return;
    setLightbox(null);
    analysisIdRef.current += 1;
    advancedAbortRef.current?.abort();
    advancedAbortRef.current = null;
    if (channelTimerRef.current !== null) {
      window.clearTimeout(channelTimerRef.current);
      channelTimerRef.current = null;
    }
    updateAdvancedTask("");
    setIsImageDropActive(false);
  }, [active]);

  const selectTiffPage = (offset: number) => {
    const index = tiffPages.findIndex(directory => directory.offset === offset);
    if (!imageInfo || index < 0 || offset === tiffDirectory?.offset) return;
    analysisIdRef.current += 1;
    advancedAbortRef.current?.abort();
    advancedAbortRef.current = null;
    if (channelTimerRef.current !== null) window.clearTimeout(channelTimerRef.current);
    channelTimerRef.current = null;
    updateAdvancedTask("");
    setError("");
    setLightbox(null);
    qrRuntime.reset();
    setQrResult(null);
    revokeImagePreviewUrls(imageInfo.channelDataUrls);
    const resetPage: ImageInfo = {
      ...imageInfo,
      hiddenScan: undefined,
      hiddenFindings: [],
      hiddenRows: [],
      lsbCandidates: [],
      hiddenPayloads: imageInfo.hiddenPayloads.filter(payload => payload.offsetBasis === "file"),
      channelScope: undefined,
      channelDataUrls: emptyImageChannels(""),
      autoRevealPreviews: []
    };
    const source = sourceRef.current;
    const pages = source?.tiffHidden?.pages;
    const cached = pages?.get(offset);
    if (source && pages && cached) {
      rememberTiffPageScan(pages, offset, cached);
      const next = applyTiffHiddenScan(resetPage, { page: index + 1, offset }, cached.result, cached.pixelScope);
      setImageInfo(next);
      publishAnalysisResult("image", buildImageEnvelope(next), [source.file]);
    } else setImageInfo(resetPage);
    setTiffPageOffset(offset);
  };

  const handleImage = async (file: File | undefined, persist = true) => {
    if (!file || !active) return;
    setLightbox(null);
    if (persist) {
      restoreStartedRef.current = true;
      setRestoredSource(null);
    }
    sourceRuntime.cancel();
    analysisIdRef.current += 1;
    advancedAbortRef.current?.abort();
    advancedAbortRef.current = null;
    if (channelTimerRef.current !== null) {
      window.clearTimeout(channelTimerRef.current);
      channelTimerRef.current = null;
    }
    updateAdvancedTask("");
    setOpeningFile(file.name);
    setError("");
    const oversized = file.size > MAX_IMAGE_FILE_BYTES;
    setAttempt(oversized ? null : { file, persist });
    try {
      await sourceRuntime.run(async ({ signal, requestId }) => {
        if (oversized) throw new Error(isEnglish
          ? "This image exceeds the 64 MiB browser analysis limit."
          : "图片超过 64 MiB，无法在浏览器中直接分析。");
        let rawDataUrl = "";
        let displayDataUrl = "";
        let committed = false;
        try {
          const bytes = new Uint8Array(await file.arrayBuffer());
          signal.throwIfAborted();
          const detectedFormat = detectImageFormat(bytes, file.type);
          const guessedDimensions = guessImageDimensions(bytes, detectedFormat);
          const oversizedHeader = guessedDimensions.width * guessedDimensions.height > 50_000_000 || guessedDimensions.width > 65535 || guessedDimensions.height > 65535;
          const isTiff = detectedFormat === "TIFF";
          const sourceMime = !isTiff && detectedFormat !== "HEIF/AVIF" && /^image\//i.test(file.type)
            ? file.type : imageMimeForFormat(detectedFormat, file.type || "application/octet-stream", bytes);
          rawDataUrl = oversizedHeader ? "" : URL.createObjectURL(file.type === sourceMime ? file : file.slice(0, file.size, sourceMime));
          signal.throwIfAborted();
          let image: HTMLImageElement | null = null;
          displayDataUrl = rawDataUrl;
          let heicPreview = false;
          let heicError = "";
          if (!isTiff && !oversizedHeader) image = await loadBrowserImage(rawDataUrl).catch(() => null);
          if (!image && !oversizedHeader && detectedFormat === "HEIF/AVIF") {
            try {
              const png = await runWorkerTask<{ file: Blob }, ArrayBuffer>({
                createWorker: () => new Worker(new URL("../features/image/heic.worker.ts", import.meta.url), { type: "module" }),
                request: { file }, signal, timeoutMs: 120_000
              });
              signal.throwIfAborted();
              displayDataUrl = await bytesToDataUrl(new Uint8Array(png), "image/png");
              signal.throwIfAborted();
              image = await loadBrowserImage(displayDataUrl);
              heicPreview = true;
            } catch (caught) {
              signal.throwIfAborted();
              heicError = caught instanceof Error ? caught.message : String(caught);
            }
          }
          signal.throwIfAborted();
          const workerBytes = bytes.slice();
          const { analysis, exif, tiffPreview } = await runImageWorker<ImageBasicsWorkerResult>({
            action: "basics", bytes: workerBytes.buffer, fileType: file.type
          }, [workerBytes.buffer], signal);
          signal.throwIfAborted();
          let tiffPixelPreview: ImageInfo["tiffPixelPreview"];
          let tiffIssue: Exclude<TiffPreviewResult, { png: Blob }> | undefined;
          if (tiffPreview && analysis.formatLayer?.format === "TIFF") {
            if ("png" in tiffPreview) {
              displayDataUrl = URL.createObjectURL(tiffPreview.png);
              image = await loadBrowserImage(displayDataUrl).catch(() => null);
              const offset = analysis.formatLayer.tiff.ifd0Offset;
              if (image && offset !== null) tiffPixelPreview = { offset, bits: tiffPreview.bits,
                orientation: tiffPreview.orientation, compression: tiffPreview.compression };
              else {
                URL.revokeObjectURL(displayDataUrl);
                displayDataUrl = rawDataUrl;
                tiffIssue = { issue: "corrupt" };
              }
            } else if (tiffPreview.issue === "layout" || tiffPreview.issue === "compression") {
              if (!oversizedHeader) image = await loadBrowserImage(rawDataUrl).catch(() => null);
              if (!image) tiffIssue = tiffPreview;
            } else tiffIssue = tiffPreview;
          }
          signal.throwIfAborted();
          if (image && image.naturalWidth * image.naturalHeight > 50_000_000) {
            throw new Error(isEnglish ? "Decoded image dimensions exceed the 50 megapixel analysis limit." : "解码后的图片尺寸超过 5000 万像素分析上限。");
          }
          const decoded = Boolean(image);
          const dimensions = image ? { width: image.naturalWidth, height: image.naturalHeight } : guessedDimensions;
          const placeholderDataUrl = imagePlaceholderDataUrl(
            isEnglish ? "Image pixels could not be decoded" : "图片像素暂时无法解码",
            isEnglish ? "Open Repair to recover dimensions and container." : "原始数据已保留，请进入修复页检查宽高与容器。",
            "warn"
          );
          const effectiveDisplayDataUrl = image ? displayDataUrl : placeholderDataUrl;
          const nextImageInfo: ImageInfo = {
            name: file.name,
            size: file.size,
            type: `${file.type || "unknown"} / ${detectedFormat}`,
            decoded,
            width: dimensions.width,
            height: dimensions.height,
            dataUrl: effectiveDisplayDataUrl,
            tiffPixelPreview,
            repairStatus: tiffPixelPreview ? (isEnglish ? "First TIFF image decoded locally." : "已在本地解码 TIFF 首页。") : tiffIssue ? tiffPreviewMessage(tiffIssue, isEnglish) : heicPreview ? (isEnglish ? "HEIC/HEIF decoded locally for preview; metadata comes from the original file." : "已在本地解码 HEIC/HEIF 预览；元数据读取自原文件。") : heicError ? `${isEnglish ? "HEIC/HEIF preview unavailable; original metadata is still analyzed" : "HEIC/HEIF 预览解码未成功，仍分析原文件元数据"} (${heicError})` : decoded ? (isEnglish ? "Image opened successfully." : "图片可正常打开。") : (isEnglish ? "Open Repair to try recovery." : "可进入修复页尝试恢复。"),
            recoveryRows: [],
            exif,
            containerFindings: analysis.findings,
            hiddenFindings: [],
            structureRows: analysis.rows,
            hiddenRows: analysis.hiddenRows,
            trailerBytes: analysis.trailerBytes,
            trailerPreview: analysis.trailerPreview,
            trailerText: analysis.trailerText,
            lsbCandidates: analysis.lsbCandidates,
            hiddenPayloads: analysis.tiffHidden
              ? analysis.tiffHidden.file.hiddenPayloads.map(payload => ({ ...payload, bytes: bytes.subarray(payload.offset, payload.offset + payload.size) }))
              : analysis.hiddenPayloads,
            pngTextEntries: analysis.pngTextEntries,
            pngChunks: analysis.pngChunks,
            autoRevealPreviews: [],
            formatLayers: analysis.formatLayer ? [analysis.formatLayer] : [],
            channelDataUrls: emptyImageChannels(placeholderDataUrl)
          };
          sourceRuntime.commit(requestId, () => {
            revokeImageObjectUrls(effectiveDisplayDataUrl);
            releaseOriginalUrl();
            originalUrlRef.current = rawDataUrl;
            tiffPrimaryUrlRef.current = tiffPixelPreview ? displayDataUrl : "";
            sourceRef.current = {
              file, bytes, image, exif, format: detectedFormat,
              tiffHidden: analysis.tiffHidden ? { ...analysis.tiffHidden, pages: new Map() } : undefined
            };
            autoHiddenAnalysisRef.current = null;
            qrRuntime.reset();
            setQrResult(null);
            setStorageNotice("");
            overviewViews.current.clear();
            setPreviewVersion("original");
            setTiffPrimaryIssue(tiffIssue);
            setTiffPageOffset(null);
            setTiffDirectoryOffset(null);
            setShowTiffTail(false);
            setImagePage(page => page === "qr" ? "qr" : "overview");
            setImageFormatLayer("container");
            setImageInfo(nextImageInfo);
            setAttempt(null);
            committed = true;
            publishAnalysisResult("image", buildImageEnvelope(nextImageInfo), [file]);
            if (persist) {
              if (file.size <= MAX_PERSISTED_IMAGE_BYTES) {
                workspace.save({ name: file.name, type: file.type, lastModified: file.lastModified, bytes });
              } else {
                workspace.clear();
                setStorageNotice(isEnglish
                  ? "This image is available for the current session only; images over 8 MiB are not restored automatically."
                  : "当前图片仅在本次打开期间保留；超过 8 MiB 的图片不会自动恢复。");
              }
            }
          });
        } finally {
          if (!committed) {
            if (rawDataUrl) URL.revokeObjectURL(rawDataUrl);
            if (displayDataUrl !== rawDataUrl) revokeImagePreviewUrl(displayDataUrl);
          }
        }
      }, { recovery: oversized ? "reset" : "retry" });
    } catch {
      // The source runtime publishes failures and cancellations to the workspace.
    }
  };
  const handleImageRef = React.useRef(handleImage);
  handleImageRef.current = handleImage;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("image");
      if (handoff) void handleImageRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("image", consume);
  }, [active]);

  React.useEffect(() => {
    if (!active || !restoredSource || restoreStartedRef.current) return;
    restoreStartedRef.current = true;
    setRestoredSource(null);
    const bytes = restoredSource.bytes.slice();
    const file = new File([bytes.buffer], restoredSource.name, { type: restoredSource.type, lastModified: restoredSource.lastModified });
    void handleImage(file, false);
  }, [active, restoredSource]);
  const runHiddenAnalysis = async () => {
    const source = sourceRef.current;
    if (!active || loading || pageLoading || !source || !imageInfo || advancedTaskRef.current) return;
    const analysisId = analysisIdRef.current;
    advancedAbortRef.current?.abort();
    const controller = new AbortController();
    advancedAbortRef.current = controller;
    autoHiddenAnalysisRef.current = analysisId;
    updateAdvancedTask("hidden");
    setError("");
    try {
      const pixels = pixelImage ? createImageAnalysisPixels(pixelImage) : null;
      const pixelBuffer = pixels?.data.buffer as ArrayBuffer | undefined;
      const pixelScope: ImagePixelScope | undefined = pixels && pixelImage ? {
        width: pixels.width, height: pixels.height, sourceWidth: pixelImage.naturalWidth, sourceHeight: pixelImage.naturalHeight,
        ...(tiffPageSource ? { tiffPage: tiffPageSource } : {})
      } : undefined;
      const canCommit = () => !controller.signal.aborted && analysisId === analysisIdRef.current && sourceRef.current === source;
      let next: ImageInfo;
      if (source.tiffHidden && tiffDirectory) {
        const { file, noPixels, pages } = source.tiffHidden;
        const result: TiffHiddenPixelResult = pixels && pixelBuffer
          ? await runImageWorker<TiffHiddenPixelResult>({
            action: "tiff-hidden-pixels", file, pixels: pixelBuffer, width: pixels.width, height: pixels.height
          }, [pixelBuffer], controller.signal)
          : { ...noPixels, lsbCandidates: [], hiddenPayloads: [] };
        if (!canCommit()) return;
        if (pixelScope) rememberTiffPageScan(pages, tiffDirectory.offset, { result, pixelScope });
        next = applyTiffHiddenScan(imageInfo, tiffDirectory, result, pixelScope);
      } else {
        const workerBytes = source.bytes.slice();
        const fileType = source.file.type;
        const metadataFields = Object.keys(source.exif).length;
        const analysis = pixels && pixelBuffer
          ? await runImageWorker<ImageAnalysisResult>({
            action: "hidden-pixels", bytes: workerBytes.buffer, fileType, metadataFields,
            pixels: pixelBuffer, width: pixels.width, height: pixels.height
          }, [workerBytes.buffer, pixelBuffer], controller.signal)
          : await runImageWorker<ImageAnalysisResult>({
            action: "hidden-undecoded", bytes: workerBytes.buffer, fileType, metadataFields,
            recoveryRows: [["Original container", "failed"]]
          }, [workerBytes.buffer], controller.signal);
        if (!canCommit()) return;
        next = {
          ...imageInfo,
          hiddenScan: { pixelScope, ...(tiffDirectory ? { tiffDirectory } : {}) },
          hiddenFindings: analysis.findings,
          hiddenRows: analysis.hiddenRows,
          trailerBytes: analysis.trailerBytes,
          trailerPreview: analysis.trailerPreview,
          trailerText: analysis.trailerText,
          lsbCandidates: analysis.lsbCandidates,
          hiddenPayloads: analysis.hiddenPayloads,
          pngTextEntries: analysis.pngTextEntries,
          pngChunks: analysis.pngChunks
        };
      }
      setImageInfo(next);
      publishAnalysisResult("image", buildImageEnvelope(next), [source.file]);
    } catch (caught) {
      if (analysisId === analysisIdRef.current && !controller.signal.aborted) {
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (advancedAbortRef.current === controller) advancedAbortRef.current = null;
      if (analysisId === analysisIdRef.current) updateAdvancedTask("");
    }
  };
  React.useEffect(() => {
    if (!active || !imageInfo || imageInfo.hiddenScan || loading || pageLoading || openError || advancedTask || !sourceRef.current) return;
    if (autoHiddenAnalysisRef.current === analysisIdRef.current) return;
    const scheduledId = analysisIdRef.current;
    const timer = window.setTimeout(() => {
      if (advancedTaskRef.current || scheduledId !== analysisIdRef.current) return;
      void runHiddenAnalysis();
    }, 120);
    return () => window.clearTimeout(timer);
    // Run once for the active pixel source after file intake or a TIFF page change.
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [active, imageInfo?.name, imageInfo?.hiddenScan, loading, pageLoading, tiffDirectory?.offset, openError, advancedTask]);
  const runChannelAnalysis = () => {
    const source = sourceRef.current;
    if (!active || loading || !source || !pixelImage || !imageInfo || advancedTaskRef.current) return;
    const analysisId = analysisIdRef.current;
    updateAdvancedTask("channels");
    setError("");
    if (channelTimerRef.current !== null) window.clearTimeout(channelTimerRef.current);
    channelTimerRef.current = window.setTimeout(() => {
      channelTimerRef.current = null;
      void (async () => {
        try {
          if (!active || analysisId !== analysisIdRef.current) return;
          const result = await createChannelPreviews(pixelImage, () => analysisId !== analysisIdRef.current);
          if (!result) return;
          const { channels, pixelScope } = result;
          if (!active || analysisId !== analysisIdRef.current) {
            revokeImagePreviewUrls(channels);
            return;
          }
          revokeImagePreviewUrls(imageInfo.channelDataUrls);
          const next = { ...imageInfo, channelScope: { ...pixelScope, ...(tiffPageSource ? { tiffPage: tiffPageSource } : {}) },
            channelDataUrls: channels, autoRevealPreviews: buildAutoRevealPreviews(channels, false) };
          setImageInfo(next);
          if (tiffPageSource) publishAnalysisResult("image", buildImageEnvelope(next), [source.file]);
        } catch (caught) {
          if (analysisId === analysisIdRef.current) setError(caught instanceof Error ? caught.message : String(caught));
        } finally {
          if (analysisId === analysisIdRef.current) updateAdvancedTask("");
        }
      })();
    }, 0);
  };
  const runRepairAnalysis = async () => {
    const source = sourceRef.current;
    if (!active || loading || !source || !imageInfo || advancedTaskRef.current) return;
    const analysisId = analysisIdRef.current;
    const startedAt = new Date().toISOString();
    advancedAbortRef.current?.abort();
    const controller = new AbortController();
    advancedAbortRef.current = controller;
    updateAdvancedTask("repair");
    setLightbox(null);
    setError("");
    const previewUrls: string[] = [];
    let committed = false;
    try {
      const workerBytes = source.bytes.slice();
      const repair = await runImageWorker<ImageRepairWorkerResult>({ action: "repair", bytes: workerBytes.buffer, format: source.format }, [workerBytes.buffer], controller.signal);
      const dimensionResult = repair.dimensions;
      const candidates: ImageRepairCandidate[] = dimensionResult.candidates.map((candidate) => ({
        method: "png-dimensions",
        label: `PNG dimensions ${candidate.width} × ${candidate.height}`,
        notes: [candidate.crcMatch
          ? "Original IHDR CRC and full filtered scanlines match. Only dimensions and IHDR CRC are written; other bytes are preserved."
          : "Scanline candidate only; original CRC does not confirm it. Compare the preview before choosing."],
        bytes: candidate.bytes,
        mime: "image/png"
      }));
      for (const { note, ...candidate } of repair.candidates) candidates.push({ ...candidate, notes: [note], method: "container-adjustment" });
      const rebuiltPng = repair.rebuiltPng;
      if (rebuiltPng) candidates.push({ method: "png-rebuild", label: "Rebuilt PNG critical chunks", notes: rebuiltPng.notes, bytes: rebuiltPng.bytes, mime: "image/png" });
      const repairCopies: ImageRepairCopy[] = [];
      const rows: Array<[string, string]> = dimensionResult.status !== "not-png" ? [
        [isEnglish ? "Declared dimensions" : "文件头声明尺寸", `${dimensionResult.declaredWidth} × ${dimensionResult.declaredHeight}`],
        [isEnglish ? "Dimension recovery" : "宽高恢复结论", dimensionRecoveryMessage(dimensionResult, isEnglish)],
        [isEnglish ? "Inflated scanline bytes" : "解压扫描行字节", formatBytes(dimensionResult.inflatedBytes)],
        [isEnglish ? "Search width range" : "宽度搜索范围", dimensionResult.searchedWidth ? `1–${dimensionResult.searchedWidth}` : "—"],
        [isEnglish ? "Candidate count" : "尺寸候选数", `${dimensionResult.candidateCount}${dimensionResult.candidateCount > dimensionResult.candidates.length ? (isEnglish ? ` (first ${dimensionResult.candidates.length} shown)` : `（展示前 ${dimensionResult.candidates.length} 个）`) : ""}`]
      ] : [];
      for (const [index, candidate] of candidates.entries()) {
        if (!active || controller.signal.aborted || analysisId !== analysisIdRef.current) return;
        const extension = imageExtensionForMime(candidate.mime);
        const copy: ImageRepairCopy = { ...candidate, extension, filename: `${imageStem(imageInfo.name)}-recovered-${index + 1}.${extension}` };
        repairCopies.push(copy);
        const guessed = guessImageDimensions(candidate.bytes, detectImageFormat(candidate.bytes, candidate.mime));
        const label = localizeAnalysisText(candidate.label, isEnglish);
        if (guessed.width * guessed.height > 50_000_000 || guessed.width > 65535 || guessed.height > 65535) {
          rows.push([label, isEnglish ? "Preview skipped: declared dimensions exceed limits" : "声明尺寸超限，跳过像素预览；容器候选仍可下载核对"]);
          continue;
        }
        const src = await bytesToDataUrl(candidate.bytes, candidate.mime);
        previewUrls.push(src);
        try {
          const decoded = await loadBrowserImage(src);
          if (decoded.naturalWidth * decoded.naturalHeight > 50_000_000) throw new Error("pixel-limit");
          copy.preview = { src, width: decoded.naturalWidth, height: decoded.naturalHeight };
          rows.push([label, isEnglish ? "Decoded" : "预览解码通过"]);
        }
        catch { rows.push([label, isEnglish ? "Decode failed" : "预览解码失败（保留候选供核对）"]); }
      }
      if (!active || controller.signal.aborted || analysisId !== analysisIdRef.current) return;
      const retained = new Set(repairCopies.flatMap((copy) => copy.preview ? [copy.preview.src] : []));
      previewUrls.filter((url) => !retained.has(url)).forEach(revokeImagePreviewUrl);
      const next: ImageInfo = {
        ...imageInfo,
        dimensionRecovery: dimensionResult.status === "not-png" ? undefined : {
          ...dimensionResult,
          candidates: dimensionResult.candidates.map(({ bytes: _bytes, ...metadata }) => metadata)
        },
        repairStatus: retained.size
          ? (isEnglish ? "A repair copy opened for preview." : "有修复副本可预览。")
          : repairCopies.length
            ? (isEnglish ? "Repair copies are available for download and review." : "修复副本可下载核对。")
            : (isEnglish ? "No repair copies were created." : "未生成修复副本。"),
        recoveryRows: rows,
        repairCopies
      };
      for (const copy of imageInfo.repairCopies ?? []) if (copy.preview) revokeImagePreviewUrl(copy.preview.src);
      setImageInfo(next);
      setPreviewVersion(retained.size ? "recovered" : "original");
      committed = true;
      publishAnalysisResult("image", buildImageEnvelope(next, { startedAt }), [source.file]);
    } catch (caught) {
      if (analysisId === analysisIdRef.current && !controller.signal.aborted) setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (!committed) previewUrls.forEach(revokeImagePreviewUrl);
      if (advancedAbortRef.current === controller) advancedAbortRef.current = null;
      if (analysisId === analysisIdRef.current) updateAdvancedTask("");
    }
  };
  const handleImageDrop = (event: React.DragEvent<HTMLDivElement>) => {
    setIsImageDropActive(false);
    const file = takeToolDropFiles(event)?.[0];
    if (file) void handleImage(file);
  };
  const runQrAnalysis = async () => {
    const source = sourceRef.current;
    if (!active || loading || !source || !pixelImage || qrScanning) return;
    const image = pixelImage;
    try {
      await qrRuntime.run(async ({ signal, requestId }) => {
        const result = await scanQrRobust(image, signal);
        if (sourceRef.current !== source) return;
        const payload = result?.code.data ?? "";
        const payloadBytes = result?.code.binaryData ?? [];
        const payloadType = payload ? services.classifyQrPayload(payload) : payloadBytes.length ? "Binary" : "Empty";
        const location = result ? qrOriginalLocation(result.code.location, result.scanWidth, result.scanHeight,
          image.naturalWidth, image.naturalHeight, result.strategy === "mirror") : {};
        qrRuntime.commit(requestId, () => setQrResult({
          found: result !== null,
          ...(tiffPageSource ? { tiffPage: tiffPageSource } : {}),
          payload,
          payloadBytes,
          payloadType,
          decodedBytes: payloadBytes.length,
          scanWidth: result?.scanWidth ?? 0,
          scanHeight: result?.scanHeight ?? 0,
          scanStrategy: result?.strategy ?? null,
          payloadRows: payload ? services.parseQrPayloadDetails(payload, payloadType) : [],
          cornerRows: [
            services.qrPointRow("Top-left", location.topLeftCorner),
            services.qrPointRow("Top-right", location.topRightCorner),
            services.qrPointRow("Bottom-left", location.bottomLeftCorner),
            services.qrPointRow("Bottom-right", location.bottomRightCorner),
          ].filter(Boolean) as QrPoint[],
          geometryRows: result ? services.qrGeometryRows(location, image.naturalWidth, image.naturalHeight) : [],
        }));
      });
    } catch {
      // The runtime reports failure or cancellation, preserving a previous scan of this image.
    }
  };
  const clearImage = () => {
    setLightbox(null);
    overviewViews.current.clear();
    restoreStartedRef.current = true;
    sourceRuntime.reset();
    setAttempt(null);
    setRestoredSource(null);
    workspace.clear();
    analysisIdRef.current += 1;
    advancedAbortRef.current?.abort();
    advancedAbortRef.current = null;
    if (channelTimerRef.current !== null) {
      window.clearTimeout(channelTimerRef.current);
      channelTimerRef.current = null;
    }
    services.revokeImageObjectUrls();
    releaseOriginalUrl();
    sourceRef.current = null;
    setImageInfo(null);
    setTiffPrimaryIssue(undefined);
    setTiffPageOffset(null);
    setTiffDirectoryOffset(null);
    setShowTiffTail(false);
    clearAnalysisResult("image");
    setStorageNotice("");
    setError("");
    setOpeningFile("");
    updateAdvancedTask("");
    qrRuntime.reset();
    setQrResult(null);
    setIsImageDropActive(false);
    setImagePage(page => page === "qr" ? "qr" : "overview");
    setImageFormatLayer("container");
    if (inputRef.current) inputRef.current.value = "";
  };
  const downloadTrailer = () => {
    if (!imageInfo?.trailerBytes.length) return;
    const copy = new Uint8Array(imageInfo.trailerBytes.byteLength);
    copy.set(imageInfo.trailerBytes);
    downloadBlob(`${imageInfo.name}-trailer.bin`, new Blob([copy.buffer], { type: "application/octet-stream" }));
  };
  const downloadRepairCopy = (candidate: ImageRepairCopy) => {
    downloadBlob(candidate.filename, new Blob([candidate.bytes.slice().buffer as ArrayBuffer], { type: candidate.mime }));
  };
  const downloadHiddenPayload = (payload: ImageInfo["hiddenPayloads"][number], index: number) => {
    const copy = new Uint8Array(payload.bytes.byteLength);
    copy.set(payload.bytes);
    const base = imageInfo?.name.replace(/\.[^.]+$/, "") || "image";
    const location = payload.offsetBasis === "lsb-stream" ? `lsb-${payload.offset}` : `file-${payload.offset}`;
    const page = payload.offsetBasis === "lsb-stream" && imageInfo?.hiddenScan?.pixelScope?.tiffPage;
    downloadBlob(`${base}${page ? `-page-${page.page}` : ""}-payload-${index + 1}-${location}.${payload.extension}`, new Blob([copy.buffer], { type: payload.mime }));
  };
  const copyHiddenText = () => {
    if (!imageInfo) return;
    const page = imageInfo.hiddenScan?.pixelScope?.tiffPage;
    const content = [
      page && imageInfo.lsbCandidates.length ? tiffPageLabel(page, isEnglish) : "",
      ...imageInfo.lsbCandidates.map((candidate) => `[${candidate.mode}]\n${candidate.text}`),
      ...imageInfo.pngTextEntries.filter(entry => !entry.decodeError).map((entry) => `[PNG ${entry.chunk} ${entry.keyword} @ ${entry.offset}]\n${entry.text}`),
      imageInfo.trailerText ? `[Trailer]\n${imageInfo.trailerText}` : ""
    ].filter(Boolean).join("\n\n");
    void copyText(content || "");
  };
  const hasHiddenText = Boolean(imageInfo?.lsbCandidates.length || imageInfo?.pngTextEntries.some(entry => !entry.decodeError && entry.text) || imageInfo?.trailerText);
  const hasHiddenResults = Boolean(tiffTail || imageInfo?.hiddenPayloads.length || imageInfo?.pngTextEntries.length || imageInfo?.lsbCandidates.length || imageInfo?.trailerBytes.length);
  const pngBadCrc = imageInfo?.pngChunks.filter((chunk) => !chunk.ok) ?? [];
  const repairCopies = imageInfo?.repairCopies ?? [];
  const previewCopy = repairCopies.find((candidate) => candidate.preview);
  const rebuiltCopy = repairCopies.find((candidate) => candidate.method === "png-rebuild");
  const comparedCopy = previewVersion === "recovered" ? previewCopy : undefined;
  const comparisonUrl = comparedCopy?.preview?.src ?? imageInfo?.dataUrl ?? "";
  const comparisonLabel = comparedCopy?.filename ?? imageInfo?.name ?? "";
  const originalPreviewName = imageInfo?.decoded
    ? (imageInfo.dataUrl === originalUrlRef.current ? imageInfo.name : `${imageStem(imageInfo.name)}-preview.png`)
    : null;
  const tiffSelectionIssue = secondaryTiffOffset === null ? tiffPrimaryIssue : tiffRaster && "issue" in tiffRaster ? tiffRaster : undefined;
  const tiffAnalysisPicker = tiffDirectory && <div className="tiff-analysis-page" aria-busy={pageLoading}>
    <TiffPagePicker pages={tiffPages} index={tiffPageIndex} onChange={selectTiffPage} english={isEnglish} showDimensions={false} />
    <p className="tool-storage-note" role="status" data-tiff-page-offset={tiffDirectory.offset}>
      {tiffPageLabel(tiffDirectory, isEnglish)}
      {tiffPageSource && ` · ${tiffPageSource.width} × ${tiffPageSource.height}`}
      {pageLoading && (isEnglish ? " · Decoding pixels…" : " · 正在解码像素…")}
      {tiffSelectionIssue && ` · ${tiffPreviewMessage(tiffSelectionIssue, isEnglish)}`}
    </p>
  </div>;
  const channelTiffPage = imageInfo?.channelScope?.tiffPage;
  const openChannel = (src: string, label: string) => setLightbox({ src, label,
    ...(channelTiffPage && imageInfo ? { filename: `${imageStem(imageInfo.name)}-page-${channelTiffPage.page}-${sanitizeChannelLabel(label)}.png` } : {}) });
  const qrFilename = `${imageStem(imageInfo?.name ?? "image")}${qrResult?.tiffPage ? `-page-${qrResult.tiffPage.page}` : ""}-qr`;
  const pngRiskChunks = imageInfo?.pngChunks.filter((chunk) => chunk.risk.length) ?? [];
  const pngIdatBytes = imageInfo?.pngChunks.filter((chunk) => chunk.type === "IDAT").reduce((sum, chunk) => sum + chunk.length, 0) ?? 0;
  const pngHasIend = imageInfo?.pngChunks.some((chunk) => chunk.type === "IEND") ?? false;
  const pngReachedLimit = !pngHasIend && imageInfo?.pngChunks.length === PNG_CHUNK_LIMIT;
  const channelItems: Array<[string, string]> = imageInfo ? [
    [t.red, imageInfo.channelDataUrls.red],
    [t.green, imageInfo.channelDataUrls.green],
    [t.blue, imageInfo.channelDataUrls.blue],
    [t.alpha, imageInfo.channelDataUrls.alpha],
    [isEnglish ? "Noise" : "噪声", imageInfo.channelDataUrls.noiseMap],
    [isEnglish ? "Low-bit heatmap" : "低位热图", imageInfo.channelDataUrls.lowBitHeatmap],
    [t.lsb, imageInfo.channelDataUrls.lsb],
    ["LSB R", imageInfo.channelDataUrls.lsbRed],
    ["LSB G", imageInfo.channelDataUrls.lsbGreen],
    ["LSB B", imageInfo.channelDataUrls.lsbBlue]
  ] : [];

  return (
    <div className={`tool-grid image-workbench image-workbench-simple ${imageInfo ? "has-image" : "empty-image"}`}>
      <div
        className="tool-panel wide-panel image-source-panel"
        onDragOver={(event) => { event.preventDefault(); setIsImageDropActive(true); }}
        onDragLeave={() => setIsImageDropActive(false)}
        onDrop={handleImageDrop}
      >
        <PanelTitle title={t.uploadImage} />
        {imageInfo && <div className="tool-source-file image-source-file"><strong>{imageInfo.name}</strong><span>{formatBytes(imageInfo.size)} · {imageInfo.width} × {imageInfo.height}</span></div>}
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept="image/*,.png,.jpg,.jpeg,.gif,.webp,.bmp,.tif,.tiff,.heic,.heif,.bin" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleImage(file); }} />
        <div className={`desktop-drop-zone ${isImageDropActive ? "active" : ""}`} role="button" tabIndex={0} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}>
          <strong>{imageInfo?.name || t.dropFileTitle}</strong>
          <span>{imageInfo ? `${imageInfo.type} · ${formatBytes(imageInfo.size)}` : (isEnglish ? "PNG, JPEG, GIF, WebP, BMP, TIFF, HEIC, or image-like data" : "支持 PNG、JPEG、GIF、WebP、BMP、TIFF、HEIC 和疑似图片数据")}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <PasteButton english={isEnglish} />
          <AButton variant="text" disabled={!imageInfo && !error && !openError && !loading && !cancelled} onClick={clearImage}>{t.clear}</AButton>
        </div>
        {storageNotice && <div className="tool-storage-note" role="status">{storageNotice}</div>}
        {(loading || advancedTask) && <ALinearProgress />}
        <FileOpenFeedback fileName={openingFile} currentName={imageInfo?.name} loading={loading} cancelled={cancelled} error={openError}
          onCancel={sourceRuntime.cancel} onRetry={attempt && (cancelled || sourceRuntime.error?.recovery === "retry")
            ? () => void handleImage(attempt.file, attempt.persist) : undefined} t={t} />
        {error && <ErrorNotice message={error} />}
      </div>

      {imageInfo && <>
        <ASegmentedGroup className="image-page-tabs wide-panel" value={imagePage} selects="single" aria-label={isEnglish ? "Image result pages" : "图片结果分页"}>
          <ASegmentedButton value="overview" onClick={() => setImagePage("overview")}>{isEnglish ? "Overview" : "概览"}</ASegmentedButton>
          <ASegmentedButton value="structure" onClick={() => setImagePage("structure")}>{isEnglish ? "Structure" : "结构"}</ASegmentedButton>
          <ASegmentedButton value="hidden" onClick={() => setImagePage("hidden")}>{isEnglish ? "Hidden data" : "隐藏数据"}</ASegmentedButton>
          <ASegmentedButton value="channels" onClick={() => setImagePage("channels")}>{isEnglish ? "Channels" : "通道"}</ASegmentedButton>
          <ASegmentedButton value="qr" onClick={() => setImagePage("qr")}>{isEnglish ? "QR" : "二维码"}</ASegmentedButton>
          <ASegmentedButton value="repair" onClick={() => setImagePage("repair")}>{isEnglish ? "Repair" : "修复"}</ASegmentedButton>
        </ASegmentedGroup>

        {imagePage === "overview" && <div className="tool-panel wide-panel image-simple-overview-panel">
          <ImageReviewSummary image={imageInfo} english={isEnglish} onNavigate={setImagePage}
            pixelStatus={tiffDirectory ? pageLoading ? "pending" : pixelImage ? "decoded" : "unavailable" : undefined} />
          <div className="image-simple-overview">
            <div className="image-simple-preview">
              {previewCopy && <ASegmentedGroup value={previewVersion} selects="single" aria-label={isEnglish ? "Compare original and recovery" : "原图与修复副本对照"}><ASegmentedButton value="original" onClick={() => setPreviewVersion("original")}>{isEnglish ? "Original" : "原始图片"}</ASegmentedButton><ASegmentedButton value="recovered" onClick={() => setPreviewVersion("recovered")}>{isEnglish ? "Recovered copy" : "修复副本"}</ASegmentedButton></ASegmentedGroup>}
              {tiffLayer && sourceRef.current && !comparedCopy ? <TiffPreviewPane pages={tiffPages} index={tiffPageIndex} file={sourceRef.current.file}
                first={{ src: imageInfo.dataUrl, decoded: imageInfo.decoded, filename: originalPreviewName, issue: tiffPrimaryIssue }}
                raster={tiffRaster} onChange={selectTiffPage} english={isEnglish} views={overviewViews.current}
                onInspect={offset => { setTiffDirectoryOffset(offset); setImageFormatLayer("TIFF"); setImagePage("structure"); }}
                onExpand={(src, label, filename, view) => setLightbox({ src, label, filename, view })} />
                : <ImageViewer key={comparisonUrl} src={comparisonUrl} label={comparisonLabel} english={isEnglish}
                initialView={overviewViews.current.get(comparisonUrl)} onViewChange={view => overviewViews.current.set(comparisonUrl, view)}
                onExpand={view => setLightbox({ src: comparisonUrl, label: comparisonLabel, filename: comparedCopy?.filename ?? originalPreviewName, view })} />}
            </div>
            <div className="image-simple-facts">
              <PanelTitle title={t.imageOverview} />
              <InfoTable rows={[
                [isEnglish ? "Name" : "名称", imageInfo.name],
                [t.fileType, imageInfo.type],
                [t.fileSize, formatBytes(imageInfo.size)],
                [imageInfo.decoded ? (tiffLayer ? (isEnglish ? "First image dimensions" : "首页图像尺寸") : t.dimensions)
                  : (isEnglish ? "Declared dimensions (unverified)" : "声明尺寸（未验证）"), imageInfo.width && imageInfo.height ? `${imageInfo.width} × ${imageInfo.height}` : "--"],
                [isEnglish ? "Display" : "显示状态", imageInfo.decoded ? (isEnglish ? "Opened" : "可打开") : (isEnglish ? "Not decoded" : "无法解码")],
                [t.repairStatus, imageInfo.repairStatus],
                [t.exif, String(Object.keys(imageInfo.exif).length)],
                [isEnglish ? "Extracted items" : "提取项", String(imageInfo.hiddenPayloads.length)],
                tiffExtent
                  ? [isEnglish ? "TIFF tail candidate" : "TIFF 末端候选", tiffExtent.status === "resolved" ? formatBytes(tiffExtent.trailingBytes) : "–"]
                  : [isEnglish ? "Trailer" : "尾部数据", formatBytes(imageInfo.trailerBytes.length)]
              ]} />
              <div className="action-row">
                {imageInfo.decoded && imageInfo.type.includes("HEIF/AVIF") && <AButton variant="outlined" onClick={async () => {
                  const image = sourceRef.current?.image;
                  if (!image) return;
                  const canvas = document.createElement("canvas");
                  try {
                    canvas.width = image.naturalWidth; canvas.height = image.naturalHeight;
                    canvas.getContext("2d")!.drawImage(image, 0, 0);
                    const blob = await new Promise<Blob | null>((resolve) => canvas.toBlob(resolve, "image/png"));
                    if (blob) downloadBlob(`${imageInfo.name.replace(/\.[^.]+$/, "")}-preview.png`, blob);
                  } finally { canvas.width = 1; canvas.height = 1; }
                }}>{isEnglish ? "Export PNG preview" : "导出 PNG 预览"}</AButton>}
                {previewCopy && <AButton variant="outlined" onClick={() => downloadRepairCopy(previewCopy)}>{t.downloadRepaired}</AButton>}
                <AButton variant="outlined" disabled={!hasHiddenResults} onClick={() => setImagePage("hidden")}>{isEnglish ? "Review hidden data" : "查看隐藏内容"}</AButton>
              </div>
            </div>
          </div>
          <ImageMetadataHighlights metadata={imageInfo.exif} english={isEnglish} />
          <ImageMetadata metadata={imageInfo.exif} name={imageInfo.name} english={isEnglish} formatValue={formatExifValue} showHighlights={false} />
        </div>}

        {imagePage === "structure" && <div className="tool-panel wide-panel image-simple-structure-panel">
          <div className="panel-heading-row">
            <PanelTitle title={t.imageStructure} />
            <AButton variant="outlined" onClick={() => {
              const layer = imageInfo.formatLayers.find((item) => item.format === imageFormatLayer);
              const data = layer?.format === "PNG"
                ? { ...layer, chunks: imageInfo.pngChunks, text: imageInfo.pngTextEntries }
                : layer ?? { rows: imageInfo.structureRows, findings: imageInfo.containerFindings,
                    metadata: Object.fromEntries(Object.entries(imageInfo.exif).map(([key, value]) => [key, formatExifValue(value)])) };
              downloadJsonFile("image-structure.json", { source: imageInfo.name, layer: imageFormatLayer, data });
            }}>{t.exportJson}</AButton>
          </div>
          <ASegmentedGroup className="image-format-layer-tabs" value={imageFormatLayer} selects="single" aria-label={isEnglish ? "Format analysis layers" : "格式分析层"}>
            <ASegmentedButton value="container" onClick={() => setImageFormatLayer("container")}>{isEnglish ? "Container" : "容器"}</ASegmentedButton>
            {imageInfo.formatLayers.map((layer) => (
              <ASegmentedButton key={layer.format} value={layer.format} onClick={() => setImageFormatLayer(layer.format)}>{layer.format}</ASegmentedButton>
            ))}
          </ASegmentedGroup>

          {imageFormatLayer === "container" && <>
            <div className="finding-list">{sortFindings([...(imageInfo.containerFindings ?? []), ...imageInfo.formatLayers.flatMap(layer => layer.findings)]).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
            <InfoTable rows={imageInfo.structureRows.map(([key,value]) => [key, localizeAnalysisText(value, isEnglish)] as [string,string])} />
            <ImageMetadata metadata={imageInfo.exif} name={imageInfo.name} english={isEnglish} formatValue={formatExifValue} />
          </>}

          {imageInfo.formatLayers.filter((layer) => layer.format === imageFormatLayer).map((layer) => (
            <React.Fragment key={layer.format}>
              {layer.format === "TIFF" && <>
                <TiffExtentSummary extent={layer.tiff.referencedExtent} english={isEnglish} onInspect={() => setShowTiffTail(true)} />
                {sourceRef.current && <TiffDirectory tiff={layer.tiff} source={sourceRef.current} english={isEnglish} t={t} initialOffset={tiffDirectoryOffset}
                  onPreview={offset => { selectTiffPage(offset); setPreviewVersion("original"); setImagePage("overview"); }} />}
                {layer.findings.length > 0 && <details className="tiff-format-findings" open={layer.tiff.directories.length ? undefined : true}>
                  <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard finding={finding} english={isEnglish} key={index} />)}</div>
                </details>}
              </>}

              {layer.format === "PNG" && imageInfo.pngChunks.length > 0 && <>
                <PanelTitle title={isEnglish ? "PNG forensic structure" : "PNG 取证结构"} />
                <InfoTable rows={[
                  ["Chunks", String(imageInfo.pngChunks.length)],
                  ["IDAT", formatBytes(pngIdatBytes)],
                  ["CRC", pngBadCrc.length ? (isEnglish ? `${pngBadCrc.length} mismatch` : `${pngBadCrc.length} 个块校验失败`) : (isEnglish ? "Passed" : "校验通过")],
                  ["IEND", pngHasIend ? (isEnglish ? "Present" : "存在") : (isEnglish ? "Not parsed" : "未解析到")],
                  [isEnglish ? "Text chunks" : "文本块", String(imageInfo.pngTextEntries.length)],
                  [isEnglish ? "Risk / private chunks" : "风险 / 私有块", String(pngRiskChunks.length)],
                  [isEnglish ? "Trailer" : "尾部数据", formatBytes(imageInfo.trailerBytes.length)]
                ]} />
                {pngReachedLimit && <p className="analysis-text-warn" role="status">{isEnglish
                  ? `Chunk scan stopped at ${PNG_CHUNK_LIMIT.toLocaleString()} entries. The original file may have more chunks.`
                  : `本次最多解析 ${PNG_CHUNK_LIMIT.toLocaleString()} 个块，原文件中可能还有其他块。`}</p>}
                {sourceRef.current && <PngChunkDirectory chunks={imageInfo.pngChunks} text={imageInfo.pngTextEntries}
                  source={sourceRef.current} english={isEnglish} t={t} />}
              </>}
              {layer.format === "PNG" && <details className="png-format-findings" open={imageInfo.pngChunks.length ? undefined : true}>
                <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                <InfoTable rows={layer.rows.map(([key, value]) => [key, localizeAnalysisText(value, isEnglish)])} />
                <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard finding={finding} english={isEnglish} key={index} />)}</div>
              </details>}

              {layer.format === "GIF" && <>
                <PanelTitle title={isEnglish ? "GIF summary" : "GIF 概要"} />
                <InfoTable rows={[
                  ["Version", layer.gif.version],
                  ["Screen", `${layer.gif.screenWidth} × ${layer.gif.screenHeight}`],
                  [isEnglish ? "Global color table" : "全局色表", layer.gif.globalColorTable ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  [isEnglish ? "Loop count" : "循环次数", layer.gif.loopCount === null ? (isEnglish ? "Unspecified (play once)" : "未设置（播放一次）") : layer.gif.loopCount === 0 ? (isEnglish ? "Infinite" : "无限循环") : String(layer.gif.loopCount)],
                  [isEnglish ? "Frame count" : "帧数", String(layer.gif.frameCount)],
                  [isEnglish ? "Declared duration per pass" : "单轮声明时长", `${(layer.gif.durationCentiseconds * 10).toLocaleString()} ms`],
                  [isEnglish ? "Comment count" : "注释数", String(layer.gif.commentCount)],
                  [isEnglish ? "Logical end" : "逻辑结束偏移", layer.gif.logicalEnd >= 0 ? `0x${layer.gif.logicalEnd.toString(16).toUpperCase()}` : "--"],
                  [isEnglish ? "Trailing bytes" : "尾部残留", layer.gif.logicalEnd >= 0 ? formatBytes(layer.gif.trailingBytes) : "--"]
                ]} />
                {sourceRef.current && layer.gif.frames.length > 0 && <GifFrameDirectory gif={layer.gif}
                  source={sourceRef.current} english={isEnglish} t={t} />}
                <details className="gif-format-findings" open={layer.gif.frames.length ? undefined : true}>
                  <summary>{isEnglish ? "Format findings and extensions" : "格式检查及扩展块"}</summary>
                  <InfoTable rows={layer.rows.map(([key, value]) => [key, localizeAnalysisText(value, isEnglish)])} />
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
                  {layer.gif.comments.length > 0 && <>
                    <PanelTitle title={isEnglish ? "GIF comments" : "GIF 注释"} />
                    <div className="image-text-result-list">{layer.gif.comments.map((comment, index) => <label key={`gif-comment-${index}`}>{`${isEnglish ? "Comment" : "注释"} #${index + 1}`}<AutoTextarea className="single-textarea compact-textarea" value={comment} readOnly /></label>)}</div>
                  </>}
                  {layer.gif.applicationExtensions.length > 0 && <>
                    <PanelTitle title={isEnglish ? "GIF application extensions" : "GIF 应用扩展"} />
                    <div className="image-text-result-list">{layer.gif.applicationExtensions.map((ext, index) => <label key={`gif-appext-${index}`}>{`${isEnglish ? "App extension" : "应用扩展"} #${index + 1}`}<AutoTextarea className="single-textarea compact-textarea" value={ext} readOnly /></label>)}</div>
                  </>}
                </details>
              </>}

              {layer.format === "JPEG" && <>
                <PanelTitle title={isEnglish ? "JPEG summary" : "JPEG 概要"} />
                <InfoTable rows={[
                  [isEnglish ? "Marker count" : "标记数", String(layer.jpeg.markerCount)],
                  [isEnglish ? "Logical end" : "逻辑结束偏移", layer.jpeg.logicalEnd >= 0 ? `0x${layer.jpeg.logicalEnd.toString(16).toUpperCase()}` : "--"],
                  [isEnglish ? "Dimensions" : "尺寸", layer.jpeg.sof ? `${layer.jpeg.sof.width} × ${layer.jpeg.sof.height}` : "--"],
                  ["APP0 / JFIF", layer.jpeg.app0 ? `${layer.jpeg.app0.version} (${layer.jpeg.app0.density})` : (isEnglish ? "not present" : "不存在")],
                  ["EXIF", layer.jpeg.hasExif ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  ["XMP", layer.jpeg.hasXmp ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  ["Adobe APP14", layer.jpeg.hasAdobe === null ? "–" : (isEnglish ? `Transform ${layer.jpeg.hasAdobe}` : `变换 ${layer.jpeg.hasAdobe}`)],
                  [isEnglish ? "Comments" : "注释", String(layer.jpeg.commentCount)],
                  [isEnglish ? "Verified thumbnails" : "已核验缩略图", String(layer.jpeg.thumbnailCount)]
                ]} />
                {sourceRef.current && layer.jpeg.markers.length > 0 && <JpegMarkerDirectory jpeg={layer.jpeg}
                  source={sourceRef.current} english={isEnglish} t={t} />}
                <details className="jpeg-format-findings" open={layer.jpeg.markers.length ? undefined : true}>
                  <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                  <InfoTable rows={layer.rows.map(([key, value]) => [key, localizeAnalysisText(value, isEnglish)])} />
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
                </details>
              </>}

              {layer.format === "WEBP" && <>
                <PanelTitle title={isEnglish ? "WEBP summary" : "WEBP 概要"} />
                <InfoTable rows={[
                  [isEnglish ? "Chunk count" : "块数", String(layer.webp.chunkCount)],
                  [isEnglish ? "Declared RIFF end" : "声明的 RIFF 结束偏移", layer.webp.declaredEnd !== null ? `0x${layer.webp.declaredEnd.toString(16).toUpperCase()}` : "--"],
                  [isEnglish ? "Verified RIFF end" : "经核验的 RIFF 结束偏移", layer.webp.logicalEnd >= 0 ? `0x${layer.webp.logicalEnd.toString(16).toUpperCase()}` : "--"],
                  ["VP8X", layer.webp.hasVp8x ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  [isEnglish ? "Canvas" : "画布", layer.webp.canvasWidth ? `${layer.webp.canvasWidth} × ${layer.webp.canvasHeight}` : "--"],
                  [isEnglish ? "VP8X declared features" : "VP8X 声明的特性", layer.webp.declaredFeatures.join(" · ") || "--"],
                  [isEnglish ? "Alpha data or hint" : "透明通道数据或提示", layer.webp.hasAlpha ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  [isEnglish ? "Animation" : "动画", layer.webp.isAnimation ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  ["EXIF", layer.webp.hasExif ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  ["XMP", layer.webp.hasXmp ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")],
                  ["ICC", layer.webp.hasIcc ? (isEnglish ? "yes" : "是") : (isEnglish ? "no" : "否")]
                ]} />
                {(layer.webp.frameCount > 0 || layer.webp.invalidFrameCount > 0) && <InfoTable rows={[
                  [isEnglish ? "Frame count" : "已解析帧数", String(layer.webp.frameCount)],
                  [isEnglish ? "Invalid frame records" : "帧结构异常", String(layer.webp.invalidFrameCount)],
                  [isEnglish ? "Parsed frame duration" : "已解析帧时长", `${layer.webp.durationMs.toLocaleString()} ms`],
                  [isEnglish ? "Loop count" : "循环次数", layer.webp.loopCount === null ? "–" : layer.webp.loopCount === 0 ? (isEnglish ? "Infinite" : "无限循环") : String(layer.webp.loopCount)],
                  [isEnglish ? "Animation background (RGBA)" : "动画背景（RGBA）", layer.webp.backgroundRgba ?? "–"]
                ]} />}
                {sourceRef.current && layer.webp.chunks.length > 0 && <WebpDirectory webp={layer.webp}
                  source={sourceRef.current} english={isEnglish} t={t} />}
                <details className="webp-format-findings" open={layer.webp.chunks.length ? undefined : true}>
                  <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                  <InfoTable rows={layer.rows.map(([key, value]) => [key, localizeAnalysisText(value, isEnglish)])} />
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
                </details>
              </>}

              {layer.format === "BMP" && <>
                <PanelTitle title={isEnglish ? "BMP header" : "BMP 文件头"} />
                <InfoTable rows={[
                  [isEnglish ? "DIB header" : "DIB 头", layer.bmp.dibHeaderType],
                  [isEnglish ? "Dimensions" : "尺寸", layer.bmp.width && layer.bmp.height ? `${layer.bmp.width} × ${layer.bmp.height}` : "--"],
                  [isEnglish ? "Row order" : "行顺序", layer.bmp.topDown === null ? "--" : layer.bmp.topDown ? (isEnglish ? "Top-down" : "从上到下") : (isEnglish ? "Bottom-up" : "从下到上")],
                  [isEnglish ? "Planes" : "面数", layer.bmp.topDown === null ? "--" : String(layer.bmp.planes)],
                  [isEnglish ? "Bits per pixel" : "每像素位数", layer.bmp.topDown === null ? "--" : String(layer.bmp.bpp)],
                  [isEnglish ? "Compression" : "压缩", layer.bmp.topDown === null ? "--" : `${layer.bmp.compression} (${layer.bmp.compressionName})`],
                  [isEnglish ? "Declared size" : "声明文件大小", layer.bmp.declaredEnd === null ? "--" : formatBytes(layer.bmp.declaredEnd)],
                  [isEnglish ? "Verified end offset" : "已核对的结束偏移", layer.bmp.logicalEnd < 0 ? "--" : `0x${layer.bmp.logicalEnd.toString(16).toUpperCase()}`],
                  [isEnglish ? "Pixel offset" : "像素起始偏移", layer.bmp.pixelOffset === null ? "--" : `0x${layer.bmp.pixelOffset.toString(16).toUpperCase()}`],
                  [isEnglish ? "Row stride" : "每行字节数（含填充）", layer.bmp.rowStride === null ? "--" : formatBytes(layer.bmp.rowStride)],
                  [isEnglish ? "Important colors" : "重要颜色", layer.bmp.importantColors ? String(layer.bmp.importantColors) : "--"],
                  [isEnglish ? "Color masks" : "颜色掩码", layer.bmp.colorMasks ? `R:0x${layer.bmp.colorMasks.red.toString(16)} G:0x${layer.bmp.colorMasks.green.toString(16)} B:0x${layer.bmp.colorMasks.blue.toString(16)} A:0x${layer.bmp.colorMasks.alpha.toString(16)}` : (isEnglish ? "not present" : "不存在")]
                ]} />
                {sourceRef.current && layer.bmp.dib && <BmpDirectory bmp={layer.bmp} source={sourceRef.current} english={isEnglish} t={t} />}
                {layer.findings.length > 0 && <details className="bmp-format-findings" open={layer.bmp.logicalEnd < 0 ? true : undefined}>
                  <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
                </details>}
              </>}

              {layer.format === "HEIF/AVIF" && <>
                <InfoTable rows={[
                  [t.imageHeifMajorBrand, layer.heif.majorBrand || "--"],
                  [t.imageHeifCompatibleBrands, layer.heif.compatibleBrands.join(", ") + (layer.heif.compatibleBrands.length < layer.heif.brandCount ? ` … (${layer.heif.brandCount})` : "") || "--"],
                  [t.imageTiffDimensions, layer.heif.width && layer.heif.height ? `${layer.heif.width} × ${layer.heif.height}` : "--"],
                  [t.imageHeifParsedEnd, `0x${layer.heif.parsedEnd.toString(16).toUpperCase()}`],
                  [t.imageHeifRangeEnd, layer.heif.logicalEnd >= 0 ? `0x${layer.heif.logicalEnd.toString(16).toUpperCase()}` : t.imageHeifUndetermined],
                  ...(layer.heif.problem?.declaredEnd != null ? [[t.imageHeifBoxDeclaredEnd, `0x${layer.heif.problem.declaredEnd.toString(16).toUpperCase()}`] as [string, string]] : [])
                ]} />
                {sourceRef.current && <HeifBoxDirectory heif={layer.heif} source={sourceRef.current} english={isEnglish} t={t} />}
                {layer.findings.length > 0 && <details className="heif-format-findings">
                  <summary>{isEnglish ? "Format findings" : "格式检查记录"} ({layer.findings.length})</summary>
                  <div className="finding-list">{sortFindings(layer.findings).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
                </details>}
              </>}
            </React.Fragment>
          ))}

          {imageFormatLayer !== "container" && !imageInfo.formatLayers.some((layer) => layer.format === imageFormatLayer) && <div className="empty-state">{isEnglish ? "This file was not detected as that format, so no dedicated structure layer is shown." : "该图片未被识别为此格式，无独立结构层。"}</div>}
        </div>}

        {imagePage === "hidden" && <div className="tool-panel wide-panel image-simple-hidden-panel">
          <div className="panel-heading-row">
            <PanelTitle title={t.hiddenData} />
            <div className="button-row compact-buttons">
              <AButton variant={hiddenScanning ? "outlined" : "filled"} className="image-hidden-scan-action"
                disabled={!hiddenScanning && (loading || pageLoading || Boolean(advancedTask))}
                onClick={() => hiddenScanning ? advancedAbortRef.current?.abort() : void runHiddenAnalysis()}>
                {hiddenScanning ? (isEnglish ? "Cancel scan" : "取消扫描") : (isEnglish ? "Reveal common steganography" : "一键还原常见隐写")}
              </AButton>
              {imageInfo.trailerBytes.length > 0 && <AButton variant="outlined" onClick={downloadTrailer}>{t.downloadHiddenData}</AButton>}
              {hasHiddenText && <AButton variant="text" onClick={copyHiddenText}>{t.copyHiddenText}</AButton>}
            </div>
          </div>
          {tiffAnalysisPicker}
          {hiddenScanning && <p className="tool-storage-note" role="status">{isEnglish ? "Scanning hidden data…" : "正在扫描隐藏数据…"}</p>}
          {tiffTail && <TiffExtentSummary extent={tiffTail} english={isEnglish} onInspect={() => setShowTiffTail(true)} />}
          {imageInfo.hiddenScan?.pixelScope && <p className="inline-note image-pixel-scope">{pixelScopeText(imageInfo.hiddenScan.pixelScope, t)}</p>}
          <ImageHiddenDirectory key={tiffDirectory?.offset} image={imageInfo} source={sourceRef.current} onDownload={downloadHiddenPayload} t={t} english={isEnglish} />
          {imageInfo.trailerBytes.length > 0 && <details className="image-hidden-diagnostics">
            <summary>{isEnglish ? "Trailer preview" : "尾部预览"} · {`0x${(imageInfo.size - imageInfo.trailerBytes.length).toString(16).toUpperCase()}`} · {formatBytes(imageInfo.trailerBytes.length)}</summary>
            <textarea className="text-input image-trailer-preview" rows={7} aria-label={t.trailerData}
              value={`${imageInfo.trailerPreview || "--"}\n\n${imageInfo.trailerText || ""}`} readOnly />
          </details>}
          {(imageInfo.hiddenFindings?.length || imageInfo.hiddenRows.length) > 0 && <details className="image-hidden-diagnostics">
            <summary>{isEnglish ? "Scan details" : "扫描详情"}</summary>
            <div className="finding-list">{sortFindings(imageInfo.hiddenFindings ?? []).map((finding, index) => <FindingCard key={index} finding={finding} english={isEnglish} />)}</div>
            <InfoTable rows={imageInfo.hiddenRows.map(([key, value]) => [key, localizeAnalysisText(value, isEnglish)])} />
          </details>}
          {!imageInfo.hiddenScan && !hiddenScanning && <div className="empty-state">{t.imageHiddenScanPending}</div>}
          {imageInfo.hiddenScan && !hasHiddenResults && <div className="empty-state">{t.noHiddenCandidate}</div>}
        </div>}

        {imagePage === "channels" && <div className="tool-panel wide-panel image-simple-channels-panel">
          <div className="panel-heading-row"><PanelTitle title={t.channels} /><AButton variant="filled" disabled={loading || !pixelImage || Boolean(advancedTask)} onClick={runChannelAnalysis}>{advancedTask === "channels" ? (isEnglish ? "Generating..." : "正在生成...") : (isEnglish ? "Generate channels" : "生成通道图")}</AButton></div>
          {tiffAnalysisPicker}
          {imageInfo.channelScope && <>
            <p className="inline-note image-pixel-scope">{pixelScopeText(imageInfo.channelScope, t)}</p>
            <div className="image-channel-grid">{channelItems.map(([label, src]) => <figure key={label} role="button" tabIndex={0} onClick={() => openChannel(src, label)} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openChannel(src, label); } }}><img src={src} alt={label} /><figcaption>{label}</figcaption></figure>)}</div>
          </>}
          {!imageInfo.channelScope && !pageLoading && !tiffSelectionIssue && advancedTask !== "channels" && <div className="empty-state">{pixelImage ? t.imageChannelPreviewPending : t.imageChannelDecodeRequired}</div>}
          {imageInfo.autoRevealPreviews.length > 0 && <><PanelTitle title={t.autoReveal} /><div className="image-channel-grid">{imageInfo.autoRevealPreviews.map((item) => <figure key={item.label} role="button" tabIndex={0} onClick={() => openChannel(item.src, item.label)} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); openChannel(item.src, item.label); } }}><img src={item.src} alt={item.label} /><figcaption>{item.label}</figcaption></figure>)}</div></>}
        </div>}


        {imagePage === "qr" && <div className="tool-panel wide-panel image-simple-qr-panel">
          <div className="panel-heading-row">
            <PanelTitle title={t.qr} />
            <div className="button-row compact-buttons">
              <AButton variant="filled" disabled={loading || !pixelImage || qrScanning} onClick={() => void runQrAnalysis()}>{t.qrScanAction}</AButton>
              {qrScanning && <AButton variant="outlined" onClick={qrRuntime.cancel}>{t.qrScanCancel}</AButton>}
            </div>
          </div>
          {tiffAnalysisPicker}
          {!pixelImage && !pageLoading && !tiffSelectionIssue && <div className="empty-state">{t.qrScanUndecoded}</div>}
          {pixelImage && !qrResult && qrRuntime.status === "idle" && <div className="empty-state">{t.qrScanReady}</div>}
          {qrScanning && <p className="tool-storage-note" role="status">{t.qrScanRunning}</p>}
          {qrRuntime.status === "cancelled" && <p className="tool-storage-note" role="status">{t.qrScanCancelled}</p>}
          {qrRuntime.error && <ErrorNotice message={qrRuntime.error.error} english={isEnglish} />}
          {qrResult && !qrResult.found && <div className="empty-state" role="status">{t.qrNotFoundHint}</div>}
          {qrResult?.found && <>
            <div className="panel-heading-row">
              <PanelTitle title={t.qr_code_payload} />
              <div className="button-row compact-buttons">
                <AButton variant="outlined" disabled={!qrResult.payload} onClick={() => void copyText(qrResult.payload)}>{t.copy}</AButton>
                <AButton variant="text" disabled={!qrResult.payload}
                  onClick={() => downloadTextFile(`${qrFilename}.txt`, qrResult.payload, "text/plain;charset=utf-8")}>{t.qrExportText}</AButton>
                <AButton variant="text" onClick={() => downloadJsonFile(`${qrFilename}.json`, qrResult)}>{t.exportJson}</AButton>
                <AButton variant="text" disabled={!qrResult.payloadBytes.length} onClick={() => {
                  const bytes = Uint8Array.from(qrResult.payloadBytes);
                  downloadBlob(`${qrFilename}.bin`, new Blob([bytes], { type: "application/octet-stream" }));
                }}>{t.save_bytes}</AButton>
              </div>
            </div>
            {qrResult.payload ? <AutoTextarea aria-label={t.qr_code_payload} className="single-textarea compact-textarea" value={qrResult.payload} readOnly />
              : <p className="tool-storage-note">{qrResult.payloadBytes.length ? t.qrBinaryPayload : t.qrEmptyPayload}</p>}
            <InfoTable rows={[
              [t.qrScanResult, t.qrScanDecoded],
              [t.qrPayloadType, qrResult.payloadType],
              [t.qrDecodedBytes, String(qrResult.decodedBytes)],
            ]} />
            {qrResult.payloadRows.length > 0 && <><PanelTitle title={t.qrPayloadDetails} /><InfoTable rows={qrResult.payloadRows} /></>}
            <details className="image-advanced-shell">
              <summary>{t.image_and_geometry}</summary>
              <InfoTable rows={[
                [t.scan_size, `${qrResult.scanWidth} × ${qrResult.scanHeight}`],
                [t.qrScanStrategy, qrResult.scanStrategy ? {
                  original: t.qrOriginal, mirror: t.qrMirror, binary: t.qrBinary, "binary-invert": t.qrBinaryInvert,
                }[qrResult.scanStrategy] : "--"],
                ...qrResult.cornerRows,
                ...qrResult.geometryRows,
              ]} />
            </details>
          </>}
        </div>}

        {imagePage === "repair" && <div className="tool-panel wide-panel image-simple-repair-panel">
          <div className="panel-heading-row">
            <PanelTitle title={t.recoveryPlan} />
            <div className="button-row compact-buttons">
              <AButton variant="filled" disabled={loading || Boolean(advancedTask)} onClick={() => void runRepairAnalysis()}>{advancedTask === "repair" ? (isEnglish ? "Checking..." : "正在检查...") : (isEnglish ? "Recover dimensions / check repair" : "恢复宽高 / 检查修复")}</AButton>
              {rebuiltCopy && rebuiltCopy !== previewCopy && <AButton variant="outlined" onClick={() => downloadRepairCopy(rebuiltCopy)}>{t.downloadContainerRepair}</AButton>}
              {previewCopy && <AButton variant="outlined" onClick={() => downloadRepairCopy(previewCopy)}>{t.downloadRepaired}</AButton>}
            </div>
          </div>
          <AnalysisNotice level={imageInfo.dimensionRecovery?.status === "recovered" ? "success" : imageInfo.dimensionRecovery?.status === "ambiguous" ? "warn" : "info"} title={isEnglish ? "Recovery conclusion" : "恢复结论"} english={isEnglish}>
            {imageInfo.dimensionRecovery
              ? dimensionRecoveryMessage(imageInfo.dimensionRecovery, isEnglish)
              : imageInfo.repairCopies
                ? imageInfo.repairStatus
                : (isEnglish ? "Run recovery to check the container and use IHDR CRC and IDAT scanlines to recover PNG dimensions." : "运行修复检查可检查图片容器，并用 IHDR CRC 和 IDAT 扫描行核对 PNG 宽高。")}
            <p>{isEnglish ? "Recovery creates copies. The original bytes, metadata and appended evidence remain available." : "修复结果均为副本；原文件、元数据和尾部证据不会被覆盖。"}</p>
          </AnalysisNotice>
          <InfoTable rows={imageInfo.recoveryRows.map(([key,value]) => [key, localizeAnalysisText(value, isEnglish)] as [string,string])} />
          {previewCopy && <div className="image-repair-preview-grid">{repairCopies.map(({ filename, label, preview }) => {
            if (!preview) return null;
            const title = localizeAnalysisText(label, isEnglish);
            const open = () => setLightbox({ src: preview.src, label: title, filename });
            return <figure key={filename} role="button" tabIndex={0} onClick={open} onKeyDown={(event) => {
              if (event.key === "Enter" || event.key === " ") { event.preventDefault(); open(); }
            }}>
              <img src={preview.src} alt={title} />
              <figcaption><strong>{filename}</strong><span>{preview.width} × {preview.height} · {title}</span></figcaption>
            </figure>;
          })}</div>}
          {repairCopies.length > 0 && <ResponsiveDataTable
            label={isEnglish ? "Repair copies" : "修复副本"}
            headings={[isEnglish ? "Copy" : "副本", t.fileSize, isEnglish ? "Changes" : "改动", t.action]}
            rows={repairCopies.map((candidate) => ({
              key: candidate.filename,
              cells: [
                <code>{candidate.filename}</code>,
                formatBytes(candidate.bytes.byteLength),
                candidate.notes.map((note) => localizeAnalysisText(note, isEnglish)).join(" "),
                <div className="button-row compact-buttons">
                  <AButton variant="outlined" onClick={() => downloadRepairCopy(candidate)}>{t.download}</AButton>
                  <AButton variant="text" onClick={() => void handleImage(new File([candidate.bytes.slice().buffer as ArrayBuffer], candidate.filename, { type: candidate.mime }))}>{isEnglish ? "Analyze this copy" : "分析此副本"}</AButton>
                </div>
              ]
            }))}
          />}
        </div>}
      </>}
      {tiffTail && sourceRef.current && <TiffTailDialog key={imageInfo?.name} extent={tiffTail} english={isEnglish} t={t}
        source={sourceRef.current} filename={`${imageStem(sourceRef.current.file.name)}-tail-${tiffTail.end.toString(16)}.bin`}
        open={showTiffTail} onClose={() => setShowTiffTail(false)} />}
      {lightbox && <ImageLightbox {...lightbox} name={imageInfo?.name ?? ""} english={isEnglish} t={t} onClose={() => setLightbox((current) => current ? { ...current, open: false } : null)} />}
    </div>
  );
}

function ImageLightbox({ open = true, src, label, filename, name, english, t, onClose, view }: ImageLightboxState & { name: string; english: boolean; t: (typeof copy)["zh"]; onClose: () => void }) {
  const content = React.useRef<HTMLDivElement>(null);
  return <Modal open={open} title={<span className="image-lightbox-title" title={label}>{label}</span>}
    onCancel={onClose} afterOpenChange={visible => {
      if (visible) content.current?.querySelector<HTMLElement>(".image-viewer-viewport")?.focus({ preventScroll: true });
    }} footer={null} width="min(1200px, calc(100vw - 24px))" centered className="image-lightbox-modal" destroyOnHidden>
    <div ref={content}>
      <ImageViewer key={src} src={src} label={label} english={english} initialView={view} large
        action={filename !== null && <div className="image-lightbox-download"><AButton size="small" href={src}
          download={filename ?? `${imageStem(name)}-${sanitizeChannelLabel(label)}.png`}>{t.download}</AButton></div>} />
    </div>
  </Modal>;
}
