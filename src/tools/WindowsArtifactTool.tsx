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
import { ErrorNotice, FindingCard } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { AButton, ALinearProgress, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import type { WindowsWorkerRequest } from "../features/windows/windows.worker";
import { copy } from "../i18n";
import { localizeRowLabel } from "../i18nRowLabels";
import type { WindowsArtifactAnalysis } from "../models";
import { downloadJsonFile, formatBytes } from "../utils/files";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { useStaleRunGuard } from "../core/runtime";
import { buildWindowsEnvelope } from "../features/windows/envelope";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";

const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_MFT_FILE_BYTES = 256 * 1024 * 1024;
const PAGE_SIZE = 50;
type ResultView = "overview" | "fields" | "timestamps" | "records" | "paths" | "text";
type WindowsWorkspace = { analysis: WindowsArtifactAnalysis };

function isWindowsWorkspace(value: unknown): value is WindowsWorkspace {
  if (!value || typeof value !== "object" || !("analysis" in value) || !value.analysis || typeof value.analysis !== "object") return false;
  const result = value.analysis as Partial<WindowsArtifactAnalysis>;
  return typeof result.name === "string" && typeof result.size === "number" && typeof result.artifactType === "string" &&
    typeof result.textPreview === "string" && Array.isArray(result.rows) && Array.isArray(result.timeline) &&
    Array.isArray(result.strings) && (result.records === undefined || Array.isArray(result.records)) &&
    (result.findings === undefined || Array.isArray(result.findings));
}


function WindowsPageControls({ page, count, onPage, t }: {
  page: number;
  count: number;
  onPage: (page: number) => void;
  t: (typeof copy)["zh"];
}) {
  if (count <= PAGE_SIZE) return null;
  const start = page * PAGE_SIZE + 1;
  const end = Math.min(count, (page + 1) * PAGE_SIZE);
  return <div className="button-row compact-buttons windows-pagination">
    <AButton disabled={page === 0} onClick={() => onPage(page - 1)}>{t.previousPage}</AButton>
    <span role="status">{start}–{end} / {count}</span>
    <AButton disabled={end === count} onClick={() => onPage(page + 1)}>{t.nextPage}</AButton>
  </div>;
}

export function WindowsArtifactTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [analysis, setAnalysis] = React.useState<WindowsArtifactAnalysis | null>(null);
  const [loading, setLoading] = React.useState(false);
  const [error, setError] = React.useState("");
  const [dropActive, setDropActive] = React.useState(false);
  const [view, setView] = React.useState<ResultView>("overview");
  const [pathFilter, setPathFilter] = React.useState("");
  const [recordFilter, setRecordFilter] = React.useState("");
  const [recordPage, setRecordPage] = React.useState(0);
  const [timelinePage, setTimelinePage] = React.useState(0);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const guard = useStaleRunGuard(active);
  const abortRef = React.useRef<AbortController | null>(null);
  const workspace = useToolWorkspace<WindowsWorkspace>({
    id: "windows-artifact",
    version: 1,
    isValid: isWindowsWorkspace,
    onRestore: ({ analysis: restored }) => {
      setAnalysis(restored);
      setView("overview");
      setPathFilter("");
      setError("");
    }
  });
  React.useEffect(() => () => {
    guard.next();
    abortRef.current?.abort();
  }, []);
  React.useEffect(() => {
    if (active) return;
    guard.next();
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
  }, [active]);

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const startedAt = new Date().toISOString();
    const requestId = guard.next();
    abortRef.current?.abort();
    abortRef.current = null;
    setLoading(false);
    setDropActive(false);
    setError("");
    workspace.clear();
    setAnalysis(null);
    clearAnalysisResult("windows");
    setView("overview");
    setPathFilter("");
    const mftLike = /(?:^|[\/])\$?mft(?:\.|$)|\.mft$/i.test(file.name);
    const fileLimit = mftLike ? MAX_MFT_FILE_BYTES : MAX_FILE_BYTES;
    if (file.size > fileLimit) {
      setError(t.windowsFileLimit.replace("{limit}", mftLike ? "256" : "64"));
      return;
    }
    setLoading(true);
    const controller = new AbortController();
    abortRef.current = controller;
    try {
      const bytes = await file.arrayBuffer();
      if (!guard.isCurrent(requestId)) return;
      const nextAnalysis = await runWorkerTask<WindowsWorkerRequest, WindowsArtifactAnalysis>({
        createWorker: () => new Worker(new URL("../features/windows/windows.worker.ts", import.meta.url), { type: "module" }),
        request: { bytes, name: file.name },
        transfer: [bytes],
        signal: controller.signal,
        timeoutMs: 120_000
      });
      if (!guard.isCurrent(requestId) || controller.signal.aborted) return;
      guard.commit(requestId, () => {
        setAnalysis(nextAnalysis);
        workspace.save({ analysis: nextAnalysis });
        publishAnalysisResult("windows", buildWindowsEnvelope(nextAnalysis, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
    } catch (caught) {
      if (guard.isCurrent(requestId) && !(caught instanceof DOMException && caught.name === "AbortError")) {
        setAnalysis(null);
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      if (guard.isCurrent(requestId)) setLoading(false);
    }
  };

  const loadFileRef = React.useRef(loadFile);
  loadFileRef.current = loadFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("windows");
      if (handoff) loadFileRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("windows", consume);
  }, [active]);

  const clear = () => {
    guard.next();
    abortRef.current?.abort();
    abortRef.current = null;
    workspace.clear();
    setAnalysis(null);
    setError("");
    setLoading(false);
    setDropActive(false);
    setView("overview");
    setPathFilter("");
    if (inputRef.current) inputRef.current.value = "";
    clearAnalysisResult("windows");
  };

  const detailRows = analysis?.rows.filter(([name]) => !["Name", "Size", "Artifact type"].includes(name)) ?? [];
  const visiblePaths = React.useMemo(() => {
    const query = pathFilter.trim().toLowerCase();
    return (analysis?.strings ?? []).filter((item) => !query || item.value.toLowerCase().includes(query));
  }, [analysis, pathFilter]);
  const deferredRecordFilter = React.useDeferredValue(recordFilter);
  const matchingRecords = React.useMemo(() => {
    const needle = deferredRecordFilter.trim().toLowerCase();
    const records = analysis?.records ?? [];
    return needle ? records.filter((record) => [record.kind, ...Object.values(record.fields)].join(" ").toLowerCase().includes(needle)) : records;
  }, [analysis?.records, deferredRecordFilter]);
  const currentRecordPage = Math.min(recordPage, Math.max(0, Math.ceil(matchingRecords.length / PAGE_SIZE) - 1));
  React.useEffect(() => {
    setRecordFilter("");
    setRecordPage(0);
    setTimelinePage(0);
  }, [analysis]);
  const exportWindowsView = () => {
    if (!analysis) return;
    const data = view === "paths" ? visiblePaths : view === "fields" ? detailRows
      : view === "timestamps" ? analysis.timeline : view === "records" ? matchingRecords
      : view === "text" ? { text: analysis.textPreview } : analysis;
    downloadJsonFile(`windows-${view}.json`, {
      name: analysis.name, type: analysis.artifactType, coverage: analysis.coverage, findings: analysis.findings, data,
    });
  };
  const textAvailable = Boolean(analysis?.textPreview && /Zone\.Identifier|Registry Export/i.test(analysis.artifactType));
  const views = React.useMemo(() => analysis ? [
    { id: "overview" as const, label: t.overview, count: 0 },
    { id: "fields" as const, label: t.fields, count: detailRows.length },
    ...(analysis.timeline.length ? [{ id: "timestamps" as const, label: t.timestamps, count: analysis.timeline.length }] : []),
    ...(analysis.records?.length ? [{ id: "records" as const, label: t.records_2, count: analysis.records.length }] : []),
    ...(analysis.strings.length ? [{ id: "paths" as const, label: t.paths_2, count: analysis.strings.length }] : []),
    ...(textAvailable ? [{ id: "text" as const, label: t.text, count: 0 }] : [])
  ] : [], [analysis, detailRows.length, t, textAvailable]);

  return (
    <div className={`tool-grid windows-artifact-workbench ${analysis ? "has-windows" : "empty-windows"}`}>
      <div className="tool-panel wide-panel windows-source-panel">
        <PanelTitle title={t.windows_file} />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".lnk,.pf,.reg,.txt,.mft,.j,*/*" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <button
          type="button"
          className={`desktop-drop-zone ${dropActive ? "active" : ""}`}
          onClick={() => inputRef.current?.click()}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => { event.preventDefault(); setDropActive(false); void loadFile(event.dataTransfer.files?.[0]); }}
        >
          <strong>{analysis?.name || t.dropFileTitle}</strong>
          <span>{analysis ? `${analysis.artifactType} · ${formatBytes(analysis.size)}` : (t.lnk_prefetch_mft_usnjrnl_zone_identifier_or_reg)}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {error && <ErrorNotice message={error} />}
      </div>

      {analysis && (
          <div className="tool-panel wide-panel windows-results-panel">
            <ToolPanelHeader title={analysis.artifactType} subtitle={`${analysis.name} · ${formatBytes(analysis.size)}`}
              actions={<AButton variant="outlined" disabled={view === "records" && recordFilter !== deferredRecordFilter}
                onClick={exportWindowsView}>{t.exportJson}</AButton>} />
            {analysis.coverage?.status === "partial" && <p className="status-note" role="status">{t.windowsPartialRead}</p>}
            <ASegmentedGroup className="windows-result-tabs" value={view} selects="single">
              {views.map((item) => <ASegmentedButton key={item.id} value={item.id} onClick={() => setView(item.id)}>{item.label}{item.count ? ` (${item.count})` : ""}</ASegmentedButton>)}
            </ASegmentedGroup>

            {view === "overview" && <>
              <InfoTable rows={[
                [t.name, analysis.name],
                [t.componentType, analysis.artifactType],
                [t.fileSize, formatBytes(analysis.size)],
                [t.parsed_fields, String(detailRows.length)],
                [t.timestamps, String(analysis.timeline.length)],
                [t.records_2, String(analysis.records?.length ?? 0)],
                [t.paths_2, String(analysis.strings.length)],
              ]} />
              {analysis.findings?.map((finding, index) => <FindingCard key={`${finding.title}-${index}`} finding={finding} english={english} />)}
            </>}

            {view === "fields" && <InfoTable rows={detailRows.length ? detailRows : [[t.result, "--"]]} />}

            {view === "timestamps" && <>
              <ResponsiveDataTable headings={["UTC", t.format, t.regexContext]}
                rows={analysis.timeline.slice(timelinePage * PAGE_SIZE, (timelinePage + 1) * PAGE_SIZE).map((event) => ({
                  key: event.id,
                  cells: [event.iso, event.format, event.context],
                }))} />
              <WindowsPageControls page={timelinePage} count={analysis.timeline.length} onPage={setTimelinePage} t={t} />
            </>}

            {view === "records" && analysis.records?.length ? <>
              <div className="windows-path-filter">
                <input className="text-input" aria-label={t.windowsFilterRecords} placeholder={t.windowsFilterRecords}
                  value={recordFilter} onChange={(event) => {
                    setRecordFilter(event.currentTarget.value);
                    setRecordPage(0);
                  }} />
                <span role="status">{matchingRecords.length} / {analysis.records.length}</span>
              </div>
              {matchingRecords.length ? <ResponsiveDataTable headings={[t.kind, t.name, t.fields]}
                rows={matchingRecords.slice(currentRecordPage * PAGE_SIZE, (currentRecordPage + 1) * PAGE_SIZE).map((record) => ({
                  key: record.id,
                  cells: [
                    record.kind,
                    <>{record.fields.Filename ?? record.fields.Name ?? "--"}
                      {record.fields.Offset && <small className="windows-record-offset">{record.fields.Offset}</small>}</>,
                    <details className="windows-record-details">
                      <summary>{t.windowsRecordDetails}</summary>
                      <dl>{Object.entries(record.fields).map(([field, value]) => <div key={field}>
                        <dt>{localizeRowLabel(field)}</dt><dd>{value}</dd>
                      </div>)}</dl>
                    </details>,
                  ],
                }))} /> : <p className="status-note">{t.no_matching_entries}</p>}
              <WindowsPageControls page={currentRecordPage} count={matchingRecords.length} onPage={setRecordPage} t={t} />
            </> : null}

            {view === "paths" && <>
              <div className="windows-path-filter">
                <input className="text-input" value={pathFilter} onChange={(event) => setPathFilter(event.currentTarget.value)}
                  placeholder={t.filter_paths} aria-label={t.filter_paths} />
                <span role="status">{visiblePaths.length} / {analysis.strings.length}</span>
              </div>
              {visiblePaths.length ? <ResponsiveDataTable headings={[t.stringOffset, t.windowsPath]}
                rows={visiblePaths.map((item) => ({
                  key: item.id,
                  cells: [`0x${item.offset.toString(16).toUpperCase()}`, <>
                    <span>{item.value}</span>
                    <AButton variant="text" size="small" onClick={() => void copyText(item.value)}>{t.copy}</AButton>
                  </>],
                }))} /> : <p className="status-note">{t.no_matching_entries}</p>}
            </>}

            {view === "text" && textAvailable && (
              <div className="windows-text-view">
                <div className="action-row"><AButton variant="text" onClick={() => void copyText(analysis.textPreview)}>{t.copy}</AButton></div>
                <AutoTextarea className="single-textarea windows-preview-textarea" value={analysis.textPreview} readOnly />
              </div>
            )}
          </div>
      )}
    </div>
  );
}
