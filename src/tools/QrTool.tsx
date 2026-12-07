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

import { copyText } from "../utils/clipboard";
import React from "react";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AutoTextarea } from "../components/AutoTextarea";
import { AButton, ALinearProgress, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import { downloadTextFile, formatBytes } from "../utils/files";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { scanQrRobust } from "../features/qr/scan";

type QrPoint = [string, string];
type CompactQrAnalysis = {
  name: string;
  size: number;
  mime: string;
  format: string;
  width: number;
  height: number;
  scanWidth: number;
  scanHeight: number;
  previewUrl: string;
  payload: string;
  payloadType: string;
  decodedBytes: number;
  scanStrategy: string;
  payloadRows: QrPoint[];
  cornerRows: QrPoint[];
  geometryRows: QrPoint[];
};

export type QrToolServices = {
  classifyQrPayload: (payload: string) => string;
  detectImageFormat: (bytes: Uint8Array, mime: string) => string;
  parseQrPayloadDetails: (payload: string, payloadType: string) => QrPoint[];
  qrPointRow: (label: string, point: unknown) => QrPoint | null;
  qrGeometryRows: (location: Record<string, unknown>, imageWidth: number, imageHeight: number) => QrPoint[];
};

const MAX_QR_FILE_BYTES = 96 * 1024 * 1024;
const MAX_QR_SOURCE_PIXELS = 40_000_000;
const MAX_PERSISTED_QR_PREVIEW_BYTES = 8 * 1024 * 1024;
type QrWorkspace = { analysis: Omit<CompactQrAnalysis, "previewUrl">; previewBytes: Uint8Array | null };

function isQrWorkspace(value: unknown): value is QrWorkspace {
  return Boolean(value && typeof value === "object" && "analysis" in value && "previewBytes" in value);
}

function scaledQrLocation(location: Record<string, unknown>, scaleX: number, scaleY: number) {
  return Object.fromEntries(Object.entries(location).map(([key, value]) => {
    if (!value || typeof value !== "object") return [key, value];
    const point = value as { x?: number; y?: number };
    if (typeof point.x !== "number" || typeof point.y !== "number") return [key, value];
    return [key, { ...point, x: point.x * scaleX, y: point.y * scaleY }];
  }));
}

export function QrTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: QrToolServices; active?: boolean }) {
  const { classifyQrPayload, detectImageFormat, parseQrPayloadDetails, qrGeometryRows, qrPointRow } = services;  const [analysis, setAnalysis] = React.useState<CompactQrAnalysis | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [storageNotice, setStorageNotice] = React.useState("");
  const [isDropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const requestIdRef = React.useRef(0);
  const previewUrlRef = React.useRef("");
  const workspace = useToolWorkspace<QrWorkspace>({
    id: "qr",
    version: 2,
    isValid: isQrWorkspace,
    onRestore: ({ analysis: restored, previewBytes }) => {
      let previewUrl = "";
      if (previewBytes?.byteLength) {
        const copy = new Uint8Array(previewBytes.length);
        copy.set(previewBytes);
        previewUrl = URL.createObjectURL(new Blob([copy.buffer], { type: restored.mime }));
      }
      setAnalysis({ ...restored, previewUrl });
      previewUrlRef.current = previewUrl;
      setStorageNotice(restored.size > MAX_PERSISTED_QR_PREVIEW_BYTES && !previewBytes?.byteLength
        ? (t.this_image_is_available_for_the_current_session_only_reopen_it_after_a_refresh)
        : "");
      setError("");
    }
  });

  useWorkspaceSessionData(Boolean(analysis && (workspace.state !== "saved"
    || (analysis.previewUrl && analysis.size > MAX_PERSISTED_QR_PREVIEW_BYTES))));
  React.useEffect(() => () => {
    requestIdRef.current += 1;
    if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
  }, []);
  React.useEffect(() => {
    if (active) return;
    requestIdRef.current += 1;
    setLoading(false);
  }, [active]);

  const handleFile = async (file: File | undefined) => {
    if (!file || !active) return;
    const requestId = ++requestIdRef.current;
    let pendingPreviewUrl = "";
    setDropActive(false);
    workspace.clear();
    if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
    previewUrlRef.current = "";
    setAnalysis(null);
    setLoading(true);
    setError("");
    setStorageNotice("");
    try {
      if (file.size > MAX_QR_FILE_BYTES) throw new Error(t.image_is_too_large_96_mib_maximum);
      const sampleBytes = new Uint8Array(await file.slice(0, 1024 * 1024).arrayBuffer());
      const previewUrl = URL.createObjectURL(file);
      pendingPreviewUrl = previewUrl;
      const image = await new Promise<HTMLImageElement>((resolve, reject) => {
        const next = new Image();
        next.onload = () => resolve(next);
        next.onerror = () => reject(new Error(t.the_image_could_not_be_decoded));
        next.src = previewUrl;
      });
      if (!active || requestId !== requestIdRef.current) {
        URL.revokeObjectURL(previewUrl);
        return;
      }
      const sourcePixels = image.naturalWidth * image.naturalHeight;
      if (!sourcePixels || sourcePixels > MAX_QR_SOURCE_PIXELS) throw new Error(t.image_dimensions_are_too_large_40_megapixels_maximum);
      await new Promise<void>((resolve) => window.setTimeout(resolve, 0));
      const result = await scanQrRobust(image);
      if (!active || requestId !== requestIdRef.current) {
        URL.revokeObjectURL(previewUrl);
        return;
      }
      const code = result?.code ?? null;
      const scanWidth = result?.scanWidth ?? image.naturalWidth;
      const scanHeight = result?.scanHeight ?? image.naturalHeight;
      const scanStrategy = result?.strategy ?? "original";
      const payload = code?.data ?? "";
      const payloadType = classifyQrPayload(payload);
      const scanLocation = (code as unknown as { location?: Record<string, unknown> } | null)?.location ?? {};
      const location = scaledQrLocation(scanLocation, image.naturalWidth / scanWidth, image.naturalHeight / scanHeight);
      const cornerRows = [
        qrPointRow("Top-left", location.topLeftCorner),
        qrPointRow("Top-right", location.topRightCorner),
        qrPointRow("Bottom-left", location.bottomLeftCorner),
        qrPointRow("Bottom-right", location.bottomRightCorner)
      ].filter(Boolean) as QrPoint[];
      const decodedBytes = Array.isArray((code as unknown as { binaryData?: number[] } | null)?.binaryData)
        ? (code as unknown as { binaryData: number[] }).binaryData.length
        : new Blob([payload]).size;
      setAnalysis({
        name: file.name,
        size: file.size,
        mime: file.type || "unknown",
        format: detectImageFormat(sampleBytes, file.type),
        width: image.naturalWidth,
        height: image.naturalHeight,
        scanWidth,
        scanHeight,
        previewUrl,
        payload,
        payloadType,
        decodedBytes,
        scanStrategy,
        payloadRows: parseQrPayloadDetails(payload, payloadType),
        cornerRows,
        geometryRows: qrGeometryRows(location, image.naturalWidth, image.naturalHeight)
      });
      const persisted = {
        name: file.name,
        size: file.size,
        mime: file.type || "unknown",
        format: detectImageFormat(sampleBytes, file.type),
        width: image.naturalWidth,
        height: image.naturalHeight,
        scanWidth,
        scanHeight,
        payload,
        payloadType,
        decodedBytes,
        scanStrategy,
        payloadRows: parseQrPayloadDetails(payload, payloadType),
        cornerRows,
        geometryRows: qrGeometryRows(location, image.naturalWidth, image.naturalHeight)
      } satisfies Omit<CompactQrAnalysis, "previewUrl">;
      setStorageNotice(file.size > MAX_PERSISTED_QR_PREVIEW_BYTES
        ? (t.this_image_is_available_for_the_current_session_only_it_is_not_restored_automatically)
        : "");
      workspace.save({ analysis: persisted, previewBytes: file.size <= MAX_PERSISTED_QR_PREVIEW_BYTES ? new Uint8Array(await file.arrayBuffer()) : null });
      if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
      previewUrlRef.current = previewUrl;
      pendingPreviewUrl = "";
    } catch (caught) {
      if (pendingPreviewUrl) URL.revokeObjectURL(pendingPreviewUrl);
      if (requestId === requestIdRef.current) {
        setAnalysis(null);
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (requestId === requestIdRef.current) setLoading(false);
    }
  };

  const clear = () => {
    requestIdRef.current += 1;
    workspace.clear();
    if (previewUrlRef.current) URL.revokeObjectURL(previewUrlRef.current);
    previewUrlRef.current = "";
    setAnalysis(null);
    setError("");
    setStorageNotice("");
    setLoading(false);
    setDropActive(false);
    if (inputRef.current) inputRef.current.value = "";
  };

  const infoRows: QrPoint[] = analysis ? [
    [t.name, analysis.name],
    [t.fileSize, formatBytes(analysis.size)],
    [t.fileType, `${analysis.mime} / ${analysis.format}`],
    [t.dimensions, `${analysis.width} x ${analysis.height}`],
    [t.scan_size, `${analysis.scanWidth} x ${analysis.scanHeight}`],
    [t.qrScanStrategy, analysis.scanStrategy]
  ] : [];

  return (
    <div className={`tool-grid qr-workbench ${analysis ? "has-qr" : "empty-qr"}`}>
      <div className="tool-panel wide-panel qr-preview-panel">
        <PanelTitle title={t.qr_image} />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept="image/*" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleFile(file); }} />
        <div
          className={`desktop-drop-zone ${isDropActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(event) => {
            event.preventDefault();
            setDropActive(true);
          }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void handleFile(file);
          }}
        >
          <strong>{analysis?.name || t.dropFileTitle}</strong>
          <span>{analysis ? `${analysis.payload ? analysis.payloadType : (t.no_qr_code)} · ${analysis.width} x ${analysis.height}` : t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading} onClick={clear}>{t.clear}</AButton>
        </div>
        {storageNotice && <div className="tool-storage-note" role="status">{storageNotice}</div>}
        {loading && <ALinearProgress />}
        {error && <pre className="result-box">{error}</pre>}
        {analysis && (analysis.previewUrl
          ? <img className="image-preview" src={analysis.previewUrl} alt={analysis.name} />
          : <div className="empty-state">{storageNotice ? (t.preview_not_restored) : "--"}</div>)}
      </div>

      {analysis && (
        <>
          <div className="tool-panel wide-panel qr-result-panel">
            <div className="panel-heading-row">
              <PanelTitle title={t.decoded_content} />
              <AButton variant="text" disabled={!analysis.payload} onClick={() => void copyText(analysis.payload)}>{t.copy}</AButton>
            </div>
            <div className="qr-primary-grid">
              <div className="result-copy-card"><span>{t.qrPayloadType}</span><strong>{analysis.payload ? analysis.payloadType : "--"}</strong></div>
              <div className="result-copy-card"><span>{t.qrDecodedBytes}</span><strong>{analysis.decodedBytes}</strong></div>
              <div className="result-copy-card"><span>{t.dimensions}</span><strong>{analysis.width} x {analysis.height}</strong></div>
            </div>
            <AutoTextarea aria-label={t.qr_code_payload} className="single-textarea qr-payload-box" value={analysis.payload || t.qrNoCode} readOnly />
            {!analysis.payload && <div className="tool-storage-note" role="status">{t.qrNotFoundHint}</div>}
          </div>

          {analysis.payload && (
            <div className="tool-panel wide-panel qr-fields-panel">
              <div className="panel-heading-row">
                <PanelTitle title={t.qrPayloadDetails} />
                <AButton variant="text" onClick={() => downloadTextFile(`qr-payload-${Date.now()}.txt`, analysis.payload, "text/plain;charset=utf-8")}>TXT</AButton>
              </div>
              <InfoTable rows={analysis.payloadRows} />
            </div>
          )}

          <details className="image-advanced-shell qr-advanced-shell wide-panel">
            <summary>{t.image_and_geometry}</summary>
            <div className="qr-advanced-stack">
              <div className="tool-panel wide-panel"><PanelTitle title={t.qrImageInfo} /><InfoTable rows={infoRows} /></div>
              {analysis.cornerRows.length ? <div className="tool-panel wide-panel"><PanelTitle title={t.qrCorners} /><InfoTable rows={analysis.cornerRows} /></div> : null}
              {analysis.geometryRows.length ? <div className="tool-panel wide-panel"><PanelTitle title={t.geometry} /><InfoTable rows={analysis.geometryRows} /></div> : null}
            </div>
          </details>
        </>
      )}
    </div>
  );
}
