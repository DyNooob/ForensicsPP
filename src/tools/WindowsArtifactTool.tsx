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
import { FileOpenFeedback, FindingCard } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { AutoTextarea } from "../components/AutoTextarea";
import { PagedResults } from "../components/PageJump";
import { AButton, ALinearProgress, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { hashFileInWorker } from "../features/hash/task";
import { WindowsRecordDetails, windowsRecordName } from "../features/windows/RecordDetails";
import type { WindowsWorkerRequest, WindowsWorkerResult } from "../features/windows/windows.worker";
import { copy } from "../i18n";
import type { WindowsArtifactAnalysis, WindowsArtifactRecord } from "../models";
import { downloadJsonFile, formatBytes } from "../utils/files";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { buildWindowsEnvelope } from "../features/windows/envelope";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";

const MAX_FILE_BYTES = 64 * 1024 * 1024;
const MAX_MFT_FILE_BYTES = 256 * 1024 * 1024;
const PAGE_SIZE = 50;
const resultViews = ["overview", "fields", "timestamps", "records", "paths", "text"] as const;
type ResultView = (typeof resultViews)[number];
type WindowsWorkspace = WindowsWorkerResult;
type WindowsReview = { view: ResultView; pathFilter: string; recordFilter: string; pathPage: number; recordPage: number; timelinePage: number };
const defaultReview: WindowsReview = { view: "overview", pathFilter: "", recordFilter: "", pathPage: 0, recordPage: 0, timelinePage: 0 };

function isWindowsWorkspace(value: unknown): value is WindowsWorkspace {
  if (!value || typeof value !== "object" || !("analysis" in value) || !value.analysis || typeof value.analysis !== "object") return false;
  const result = value.analysis as Partial<WindowsArtifactAnalysis>;
  return typeof result.name === "string" && typeof result.size === "number" && typeof result.artifactType === "string" &&
    typeof result.textPreview === "string" && Array.isArray(result.rows) && Array.isArray(result.timeline) &&
    Array.isArray(result.strings) && (result.records === undefined || Array.isArray(result.records)) &&
    (result.findings === undefined || Array.isArray(result.findings));
}


function isWindowsReview(value: unknown): value is WindowsReview {
  if (!value || typeof value !== "object") return false;
  const review = value as Partial<WindowsReview>;
  return review.view !== undefined && resultViews.includes(review.view)
    && typeof review.pathFilter === "string" && typeof review.recordFilter === "string"
    && [review.pathPage, review.recordPage, review.timelinePage].every(page => typeof page === "number" && Number.isSafeInteger(page) && page >= 0);
}

function pageWithin(page: number, count: number) {
  return Math.min(page, Math.max(0, Math.ceil(count / PAGE_SIZE) - 1));
}

export function WindowsArtifactTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [analysis, setAnalysis] = React.useState<WindowsArtifactAnalysis | null>(null);
  const [source, setSource] = React.useState<File | null>(null);
  const [sourceSha256, setSourceSha256] = React.useState<string>();
  const [attempt, setAttempt] = React.useState<{ name: string; file?: File; original?: boolean } | null>(null);
  const [dropActive, setDropActive] = React.useState(false);
  const [review, setReview] = React.useState(defaultReview);
  const [inspected, setInspected] = React.useState<WindowsArtifactRecord | null>(null);
  const { view, pathFilter, recordFilter } = review;
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const originalInputRef = React.useRef<HTMLInputElement | null>(null);
  const rt = useToolRuntime("windows", active, { background: true });
  const loading = rt.status === "running";
  const cancelled = rt.status === "cancelled";
  const error = rt.error?.error ?? "";
  useWorkspaceSessionData(Boolean(source || attempt?.file));
  const workspace = useAnalysisReview({
    id: "windows-artifact",
    version: 1,
    isValidAnalysis: isWindowsWorkspace,
    isValidReview: isWindowsReview,
    review: analysis ? review : null,
    onRestore: ({ analysis: restored, sourceSha256: fingerprint }, saved) => {
      setSource(null);
      setSourceSha256(typeof fingerprint === "string" && /^[a-f0-9]{64}$/.test(fingerprint) ? fingerprint : undefined);
      setAnalysis(restored);
      setReview(saved ?? defaultReview);
    }
  });
  const changeReview = (changes: Partial<WindowsReview>) => setReview(current => ({ ...current, ...changes }));

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const startedAt = new Date().toISOString();
    rt.cancel();
    setDropActive(false);
    const mftLike = /(?:^|[\/])\$?mft(?:\.|$)|\.mft$/i.test(file.name);
    const fileLimit = mftLike ? MAX_MFT_FILE_BYTES : MAX_FILE_BYTES;
    const rejection = !file.size ? t.emptyAnalysisInput : file.size > fileLimit
      ? t.windowsFileLimit.replace("{limit}", mftLike ? "256" : "64") : "";
    setAttempt({ name: file.name, file: rejection ? undefined : file });
    try {
      await rt.run(async ({ requestId, signal }) => {
        if (rejection) throw new Error(rejection);
        const result = await runWorkerTask<WindowsWorkerRequest, WindowsWorkerResult>({
          createWorker: () => new Worker(new URL("../features/windows/windows.worker.ts", import.meta.url), { type: "module" }),
          request: { file },
          signal,
          timeoutMs: 120_000,
        });
        rt.commit(requestId, () => {
          setAnalysis(result.analysis);
          setSource(file);
          setSourceSha256(result.sourceSha256);
          setAttempt(null);
          setReview(defaultReview);
          setInspected(null);
          workspace.save(result);
          publishAnalysisResult("windows", buildWindowsEnvelope(result.analysis, { startedAt, completedAt: new Date().toISOString() }), [file]);
        });
      }, { stage: "Windows artifact analysis", recovery: rejection ? "reset" : "retry" });
    } catch {
      // The active operation owns its feedback. Keep the last committed analysis.
    }
  };

  const reconnectSource = async (file?: File) => {
    if (!file || !active || !analysis || source || !sourceSha256) return;
    rt.cancel();
    setAttempt({ name: file.name, original: true });
    try {
      await rt.run(async ({ requestId, signal }) => {
        if (file.size !== analysis.size || (await hashFileInWorker(file, ["sha256"], { signal })).sha256 !== sourceSha256) {
          throw new Error(t.windowsSourceMismatch);
        }
        rt.commit(requestId, () => {
          setSource(file);
          setAttempt(null);
        });
      }, { stage: t.openOriginalFile, recovery: "reset" });
    } catch {
      // Leave the saved analysis and its review position available after a failed check.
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
  React.useEffect(() => {
    if (!active) setInspected(null);
  }, [active]);

  const clear = () => {
    rt.reset();
    workspace.clear();
    setAnalysis(null);
    setSource(null);
    setSourceSha256(undefined);
    setAttempt(null);
    setDropActive(false);
    setReview(defaultReview);
    setInspected(null);
    if (inputRef.current) inputRef.current.value = "";
    clearAnalysisResult("windows");
  };

  const detailRows = analysis?.rows.filter(([name]) => !["Name", "Size", "Artifact type"].includes(name)) ?? [];
  const visiblePaths = React.useMemo(() => {
    const query = pathFilter.trim().toLowerCase();
    return (analysis?.strings ?? []).filter((item) => !query || item.value.toLowerCase().includes(query));
  }, [analysis, pathFilter]);
  const deferredRecordFilter = React.useDeferredValue(recordFilter);
  const recordFilterPending = recordFilter !== deferredRecordFilter;
  const matchingRecords = React.useMemo(() => {
    const needle = deferredRecordFilter.trim().toLowerCase();
    const records = analysis?.records ?? [];
    return needle ? records.filter((record) => [record.kind, ...Object.values(record.fields)].join(" ").toLowerCase().includes(needle)) : records;
  }, [analysis?.records, deferredRecordFilter]);
  const recordsById = React.useMemo(() => new Map(analysis?.records?.map(record => [record.id, record])), [analysis?.records]);
  const currentRecordPage = pageWithin(review.recordPage, matchingRecords.length);
  const timelinePage = pageWithin(review.timelinePage, analysis?.timeline.length ?? 0);
  const pathPage = pageWithin(review.pathPage, visiblePaths.length);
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
  const fileFeedback = <FileOpenFeedback fileName={attempt?.name ?? ""} currentName={analysis?.name}
    loading={loading} cancelled={cancelled} error={error} onCancel={rt.cancel}
    onRetry={attempt?.file && (cancelled || rt.error?.recovery === "retry") ? () => void loadFile(attempt.file) : undefined} t={t} />;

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
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void loadFile(file);
          }}
        >
          <strong>{analysis?.name || t.dropFileTitle}</strong>
          <span>{analysis ? `${analysis.artifactType} · ${formatBytes(analysis.size)}` : (t.lnk_prefetch_mft_usnjrnl_zone_identifier_or_reg)}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !attempt} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {!(attempt?.original && inspected) && fileFeedback}
        {analysis && workspace.state === "failed" && <p className="status-note" role="status">{t.not_saved}</p>}
      </div>

      {analysis && (
          <div className="tool-panel wide-panel windows-results-panel">
            <ToolPanelHeader title={analysis.artifactType} subtitle={`${analysis.name} · ${formatBytes(analysis.size)}`}
              actions={<AButton variant="outlined" disabled={view === "records" && recordFilterPending}
                onClick={exportWindowsView}>{t.exportJson}</AButton>} />
            {analysis.coverage?.status === "partial" && <p className="status-note" role="status">{t.windowsPartialRead}</p>}
            <ASegmentedGroup className="windows-result-tabs" value={view} selects="single">
              {views.map((item) => <ASegmentedButton key={item.id} value={item.id} onClick={() => changeReview({ view: item.id })}>{item.label}{item.count ? ` (${item.count})` : ""}</ASegmentedButton>)}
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

            {view === "timestamps" && <PagedResults t={t} label={t.timestamps} page={timelinePage} pageSize={PAGE_SIZE}
              total={analysis.timeline.length} scope={analysis.timeline} onPageChange={page => changeReview({ timelinePage: page })}
              className="windows-pagination">
              <ResponsiveDataTable headings={["UTC", t.format, t.regexContext]} pagination={{ first: timelinePage * PAGE_SIZE, total: analysis.timeline.length }}
                rows={analysis.timeline.slice(timelinePage * PAGE_SIZE, (timelinePage + 1) * PAGE_SIZE).map(event => {
                  // Older workspace snapshots already use the source record ID as the event ID or its prefix.
                  const recordId = event.recordId ?? event.id.replace(/^(mft-\d+)-(?:created|modified|mft|accessed)$/, "$1");
                  const record = recordsById.get(recordId);
                  return { key: event.id, cells: [event.iso, event.format, <>
                    <span>{event.context}</span>
                    {record && <AButton variant="text" size="small" className="windows-open-timestamp-record"
                      aria-label={`${t.windowsRecordDetails} · ${event.iso} · ${windowsRecordName(record)}`}
                      onClick={() => setInspected(record)}>{t.windowsRecordDetails}</AButton>}
                  </>] };
                })} />
            </PagedResults>}

            {view === "records" && analysis.records?.length ? <>
              <div className="windows-path-filter">
                <input className="text-input" aria-label={t.windowsFilterRecords} placeholder={t.windowsFilterRecords}
                  value={recordFilter} onChange={event => changeReview({ recordFilter: event.currentTarget.value, recordPage: 0 })} />
                <span role="status">{recordFilterPending ? t.windowsFilteringRecords : `${matchingRecords.length} / ${analysis.records.length}`}</span>
              </div>
              <div className="windows-record-results" inert={recordFilterPending} aria-busy={recordFilterPending}>
                {matchingRecords.length ? <PagedResults t={t} label={t.records_2} page={currentRecordPage} pageSize={PAGE_SIZE}
                  total={matchingRecords.length} scope={matchingRecords} onPageChange={page => changeReview({ recordPage: page })}
                  className="windows-pagination">
                  <ResponsiveDataTable headings={[t.name, t.kind, t.details]}
                    pagination={{ first: currentRecordPage * PAGE_SIZE, total: matchingRecords.length }}
                    rows={matchingRecords.slice(currentRecordPage * PAGE_SIZE, (currentRecordPage + 1) * PAGE_SIZE).map((record) => ({
                      key: record.id,
                      cells: [
                        <><span className="structured-row-preview" title={windowsRecordName(record)}>{windowsRecordName(record)}</span>
                          {record.fields.Offset && <small className="windows-record-offset">{record.fields.Offset}</small>}
                          {record.fields["Expanded offset"] && <small className="windows-record-offset">{t.windowsExpandedOffset} {record.fields["Expanded offset"]}</small>}</>,
                        <>{record.kind}{record.fields.Reason && <small className="structured-row-preview windows-record-offset"
                          title={record.fields.Reason}>{record.fields.Reason}</small>}</>,
                        <AButton variant="text" size="small" className="windows-open-record"
                          aria-label={`${t.windowsRecordDetails} · ${windowsRecordName(record)} · ${record.id}`}
                          onClick={() => setInspected(record)}>{t.windowsRecordDetails}</AButton>,
                      ],
                    }))} />
                </PagedResults> : <p className="status-note">{t.no_matching_entries}</p>}
              </div>
            </> : null}

            {view === "paths" && <>
              <div className="windows-path-filter">
                <input className="text-input" value={pathFilter} onChange={event => changeReview({ pathFilter: event.currentTarget.value, pathPage: 0 })}
                  placeholder={t.filter_paths} aria-label={t.filter_paths} />
                <span role="status">{visiblePaths.length} / {analysis.strings.length}</span>
              </div>
              {visiblePaths.length ? <PagedResults t={t} label={t.paths_2} page={pathPage} pageSize={PAGE_SIZE}
                total={visiblePaths.length} scope={visiblePaths} onPageChange={page => changeReview({ pathPage: page })}
                className="windows-pagination">
                <ResponsiveDataTable headings={[t.stringOffset, t.windowsPath]}
                  pagination={{ first: pathPage * PAGE_SIZE, total: visiblePaths.length }}
                  rows={visiblePaths.slice(pathPage * PAGE_SIZE, (pathPage + 1) * PAGE_SIZE).map((item) => ({
                    key: item.id,
                    cells: [`0x${item.offset.toString(16).toUpperCase()}`, <>
                      <span>{item.value}</span>
                      <AButton variant="text" size="small" onClick={() => void copyText(item.value)}>{t.copy}</AButton>
                    </>],
                  }))} />
              </PagedResults> : <p className="status-note">{t.no_matching_entries}</p>}
            </>}

            {view === "text" && textAvailable && (
              <div className="windows-text-view">
                <div className="action-row"><AButton variant="text" onClick={() => void copyText(analysis.textPreview)}>{t.copy}</AButton></div>
                <AutoTextarea className="single-textarea windows-preview-textarea" value={analysis.textPreview} readOnly />
              </div>
            )}
          </div>
      )}
      <Modal centered className="structured-value-modal windows-record-modal" open={inspected !== null}
        title={inspected && <span className="structured-row-preview" title={windowsRecordName(inspected)}>{windowsRecordName(inspected)}</span>}
        onCancel={() => setInspected(null)} destroyOnHidden
        footer={inspected && <AButton variant="filled" onClick={() => void copyText(JSON.stringify(inspected, null, 2))}>{t.windowsCopyRecord}</AButton>}>
        <input ref={originalInputRef} className="hidden-file-input windows-original-input" type="file" aria-hidden="true" tabIndex={-1}
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void reconnectSource(file); }} />
        {inspected && <WindowsRecordDetails key={inspected.id} record={inspected} source={source} t={t}
          original={sourceSha256 && !source ? { open: () => originalInputRef.current?.click(), busy: loading,
            feedback: attempt?.original && fileFeedback } : undefined} />}
      </Modal>
    </div>
  );
}
