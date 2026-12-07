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

import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AutoTextarea } from "../components/AutoTextarea";
import { AButton, ALinearProgress, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import type { PngWorkerRequest } from "../features/png/png.worker";
import type { PngAnalysis } from "../models";
import { downloadBlob, formatBytes } from "../utils/files";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const MAX_PNG_BYTES = 128 * 1024 * 1024;
const MAX_PERSISTED_PNG_PREVIEW_BYTES = 8 * 1024 * 1024;
type PngWorkspace = { analysis: PngAnalysis; previewBytes: Uint8Array | null };

function isPngWorkspace(value: unknown): value is PngWorkspace {
  return Boolean(value && typeof value === "object" && "analysis" in value && "previewBytes" in value);
}

export function PngTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {  const [analysis, setAnalysis] = React.useState<PngAnalysis | null>(null);
  const [previewUrl, setPreviewUrl] = React.useState("");
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [storageNotice, setStorageNotice] = React.useState("");
  const [dropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const requestRef = React.useRef(0);
  const abortRef = React.useRef<AbortController | null>(null);
  const workspace = useToolWorkspace<PngWorkspace>({
    id: "png",
    version: 2,
    isValid: isPngWorkspace,
    onRestore: ({ analysis: restored, previewBytes }) => {
      setAnalysis(restored);
      setStorageNotice(restored.size > MAX_PERSISTED_PNG_PREVIEW_BYTES && !previewBytes?.byteLength
        ? (t.this_image_is_available_for_the_current_session_only_reopen_it_after_a_refresh)
        : "");
      if (previewBytes?.byteLength) {
        const copy = new Uint8Array(previewBytes.length);
        copy.set(previewBytes);
        setPreviewUrl(URL.createObjectURL(new Blob([copy.buffer], { type: "image/png" })));
      }
      setError("");
    }
  });
  useWorkspaceSessionData(Boolean(analysis && (workspace.state !== "saved"
    || (previewUrl && analysis.size > MAX_PERSISTED_PNG_PREVIEW_BYTES))));
  React.useEffect(() => () => {
    requestRef.current += 1;
    abortRef.current?.abort();
  }, []);
  React.useEffect(() => {
    if (active) return;
    requestRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
  }, [active]);

  React.useEffect(() => () => {
    if (previewUrl) URL.revokeObjectURL(previewUrl);
  }, [previewUrl]);

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const requestId = ++requestRef.current;
    abortRef.current?.abort();
    setDropActive(false);
    workspace.clear();
    setError("");
    setStorageNotice("");
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl("");
    setAnalysis(null);
    setLoading(false);
    if (file.size > MAX_PNG_BYTES) {
      setError(t.the_png_exceeds_the_128_mib_limit);
      return;
    }
    setLoading(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      if (!active || requestId !== requestRef.current) return;
      const workerBytes = bytes.slice();
      const next = await runWorkerTask<PngWorkerRequest, PngAnalysis>({
        createWorker: () => new Worker(new URL("../features/png/png.worker.ts", import.meta.url), { type: "module" }),
        request: { bytes: workerBytes.buffer, name: file.name },
        transfer: [workerBytes.buffer],
        signal: controller.signal,
        timeoutMs: 120_000
      });
      if (!active || requestId !== requestRef.current || controller.signal.aborted) return;
      setPreviewUrl(URL.createObjectURL(file));
      setAnalysis(next);
      setStorageNotice(file.size > MAX_PERSISTED_PNG_PREVIEW_BYTES
        ? (t.this_image_is_available_for_the_current_session_only_it_is_not_restored_automatically)
        : "");
      workspace.save({
        analysis: { ...next, trailer: new Uint8Array() },
        previewBytes: file.size <= MAX_PERSISTED_PNG_PREVIEW_BYTES ? bytes : null
      });
    } catch (caught) {
      if (requestId === requestRef.current && !(caught instanceof DOMException && caught.name === "AbortError")) {
        setAnalysis(null);
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      if (requestId === requestRef.current) setLoading(false);
    }
  };

  const clear = () => {
    requestRef.current += 1;
    abortRef.current?.abort();
    abortRef.current = null;
    workspace.clear();
    if (previewUrl) URL.revokeObjectURL(previewUrl);
    setPreviewUrl("");
    setAnalysis(null);
    setError("");
    setStorageNotice("");
    setLoading(false);
    setDropActive(false);
    if (inputRef.current) inputRef.current.value = "";
  };

  const row = (name: string) => analysis?.rows.find(([key]) => key === name)?.[1] ?? "--";
  const badCrc = analysis?.chunks.filter((chunk) => !chunk.ok) ?? [];
  const hasIend = analysis?.chunks.some((chunk) => chunk.type === "IEND") ?? false;

  const downloadTrailer = () => {
    if (!analysis?.trailer.length) return;
    const bytes = new Uint8Array(analysis.trailer.length);
    bytes.set(analysis.trailer);
    downloadBlob(`${analysis.name}.trailer.bin`, new Blob([bytes], { type: "application/octet-stream" }));
  };

  return (
    <div className={`tool-grid png-workbench ${analysis ? "has-png" : "empty-png"}`}>
      <div className="tool-panel wide-panel png-source-panel">
        <PanelTitle title="PNG" />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept="image/png,.png" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div
          className={`desktop-drop-zone ${dropActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); }
          }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void loadFile(file);
          }}
        >
          <strong>{analysis?.name || t.dropFileTitle}</strong>
          <span>{analysis ? `${formatBytes(analysis.size)} · ${analysis.chunks.length} chunks` : t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {storageNotice && <div className="tool-storage-note" role="status">{storageNotice}</div>}
        {error && <ErrorNotice message={error} />}
      </div>

      {analysis && (
        <>
          <div className="tool-panel wide-panel png-overview-panel">
            <PanelTitle title={t.summary} />
            <div className="png-core-overview">
              <div className="png-preview-surface">
                {previewUrl ? <img src={previewUrl} alt={analysis.name} /> : <div className="empty-state">--</div>}
              </div>
              <InfoTable rows={[
                [t.name, analysis.name],
                [t.dimensions, `${row("Width")} × ${row("Height")}`],
                [t.bit_depth, row("Bit depth")],
                [t.color_type, row("Color type")],
                ["Chunks", String(analysis.chunks.length)],
                ["CRC", badCrc.length ? `${badCrc.length} mismatch` : "OK"],
                ["IEND", hasIend ? (t.present) : (t.missing)],
                [t.trailer, formatBytes(analysis.trailer.length)]
              ]} />
            </div>
          </div>

          <div className="tool-panel wide-panel png-chunks-panel">
            <PanelTitle title="Chunks" />
            <div className="table-scroll png-chunk-scroll">
              <table className="data-table">
                <thead><tr><th>#</th><th>{t.componentType}</th><th>{t.stringOffset}</th><th>{t.stringLength}</th><th>CRC</th></tr></thead>
                <tbody>{analysis.chunks.map((chunk, index) => (
                  <tr className={chunk.ok ? "" : "soft-selected-row"} key={`${chunk.offset}-${chunk.type}`}>
                    <td>{index + 1}</td><td>{chunk.type}</td><td>0x{chunk.offset.toString(16).toUpperCase()}</td><td>{formatBytes(chunk.length)}</td><td>{chunk.ok ? "OK" : `${chunk.crc} / ${chunk.computed}`}</td>
                  </tr>
                ))}</tbody>
              </table>
            </div>
          </div>

          {analysis.textEntries.length > 0 && (
            <div className="tool-panel wide-panel png-text-panel">
              <PanelTitle title={t.text_metadata} />
              <div className="table-scroll compact-scroll">
                <table className="data-table">
                  <thead><tr><th>Chunk</th><th>{t.keyword}</th><th>{t.text}</th></tr></thead>
                  <tbody>{analysis.textEntries.map((entry, index) => (
                    <tr key={`${entry.offset}-${index}`}><td>{entry.chunk}</td><td>{entry.keyword || "--"}</td><td>{entry.text}</td></tr>
                  ))}</tbody>
                </table>
              </div>
            </div>
          )}

          {analysis.trailer.length > 0 && (
            <div className="tool-panel wide-panel png-trailer-panel">
              <div className="panel-heading-row">
                <PanelTitle title={t.data_after_iend} />
                <AButton variant="outlined" onClick={downloadTrailer}>{t.save_bytes}</AButton>
              </div>
              <InfoTable rows={[
                [t.fileSize, formatBytes(analysis.trailer.length)],
                [t.detected_signatures, analysis.trailerSignatures.map((item) => item.label).join(", ") || "--"]
              ]} />
              <AutoTextarea aria-label={t.png_trailing_data_preview} className="single-textarea compact-textarea" value={analysis.trailerPreview} readOnly />
            </div>
          )}
        </>
      )}
    </div>
  );
}
