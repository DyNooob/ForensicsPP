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

import { ErrorNotice, FileSelectionSummary } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { fileDisplayPath } from "../utils/filePaths";
import { utcDateRange } from "../utils/utcDateRange";
import sqlWasmUrl from "sql.js/dist/sql-wasm.wasm?url";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { copy } from "../i18n";
import {
  browserArtifactRecordsToCsv,
  filterBrowserArtifactRecords,
  persistableBrowserArtifactAnalysis,
  restoreBrowserArtifactAnalysis,
  type BrowserArtifactAnalysis,
  type BrowserArtifactFileResult,
  type BrowserArtifactQueryMode,
  type BrowserArtifactRecord,
  type BrowserArtifactScope,
} from "../features/browserArtifacts/analyzer";
import { buildBrowserArtifactEnvelope } from "../features/browserArtifacts/envelope";
import type { BrowserArtifactProgress, BrowserArtifactRequest } from "../features/browserArtifacts/browser-artifacts.worker";
import { describeEvidenceFile } from "../core/evidence/identity";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { copyText } from "../utils/clipboard";
import { downloadJsonFile, downloadTextFile, formatBytes } from "../utils/files";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const MAX_FILE_BYTES = 128 * 1024 * 1024;
const MAX_TOTAL_BYTES = 256 * 1024 * 1024;
const PAGE_SIZE = 200;

const views = ["overview", "allRecords", "visits", "downloads", "cookies", "logins", "autofill", "extensions", "files"] as const;
type View = typeof views[number];
type BrowserReview = { view: View; filter: string; queryMode?: BrowserArtifactQueryMode; page: number; selectedId: string; scope?: BrowserArtifactScope };
type BrowserReviewOrigin = { review: BrowserReview; scroll: { top: number; left: number }; outerScroll: number; sourceIndex?: number };
const emptyScope: BrowserArtifactScope = { source: "", from: "", through: "" };
const queryModes: readonly BrowserArtifactQueryMode[] = ["text", "url", "path", "recordId"];

function isRecordView(view: View) {
  return view !== "overview" && view !== "files";
}

function isBrowserReview(value: unknown): value is BrowserReview {
  if (!value || typeof value !== "object") return false;
  const review = value as Partial<BrowserReview>;
  return views.some(view => view === review.view) && typeof review.filter === "string" && typeof review.selectedId === "string"
    && (review.queryMode === undefined || queryModes.includes(review.queryMode))
    && typeof review.page === "number" && Number.isSafeInteger(review.page) && review.page >= 0
    && (review.scope === undefined || Boolean(review.scope && typeof review.scope.source === "string"
      && (review.scope.sourceId === undefined || typeof review.scope.sourceId === "string")
      && typeof review.scope.from === "string" && typeof review.scope.through === "string"));
}

function viewLabel(view: View, english: boolean) {
  const labels: Record<View, [string, string]> = {
    overview: ["概览", "Overview"],
    allRecords: ["全部记录", "All records"],
    visits: ["访问", "Visits"],
    downloads: ["下载", "Downloads"],
    cookies: ["Cookie", "Cookies"],
    logins: ["登录", "Logins"],
    autofill: ["自动填充", "Autofill"],
    extensions: ["扩展", "Extensions"],
    files: ["来源文件", "Files"]
  };
  return labels[view][english ? 1 : 0];
}

function focusBrowserLocation(target: HTMLElement | null | undefined) {
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
}

export function BrowserArtifactTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [selectedFiles, setSelectedFiles] = React.useState<File[]>([]);
  const [analysis, setAnalysis] = React.useState<BrowserArtifactAnalysis | null>(null);
  const appliedFiles = React.useRef<File[] | null>(null);
  useWorkspaceSessionData(Boolean(selectedFiles.length || appliedFiles.current?.length));
  const [failedFiles, setFailedFiles] = React.useState<BrowserArtifactFileResult[]>([]);
  const [view, setView] = React.useState<View>("overview");
  const [filter, setFilter] = React.useState("");
  const [queryMode, setQueryMode] = React.useState<BrowserArtifactQueryMode>("text");
  const [scope, setScope] = React.useState(emptyScope);
  const dateRangeError = React.useId();
  const [page, setPage] = React.useState(0);
  const [selectedRecordId, setSelectedRecordId] = React.useState("");
  const [inspectedSource, setInspectedSource] = React.useState<BrowserArtifactFileResult | null>(null);
  const [reviewHistory, setReviewHistory] = React.useState<BrowserReviewOrigin[]>([]);
  const rememberedViews = React.useRef<Partial<Record<View, BrowserReview>>>({});
  const restoreLocation = React.useRef<BrowserReviewOrigin | null>(null);
  const focusAfterSourceJump = React.useRef(false);
  const focusAfterRelatedJump = React.useRef(false);
  const [progress, setProgress] = React.useState("");
  const [selectionError, setSelectionError] = React.useState("");
  const [dragActive, setDragActive] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const folderInputRef = React.useRef<HTMLInputElement | null>(null);
  const runtime = useToolRuntime("browserartifacts", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = selectionError || runtime.error?.error || "";
  const directoryProps = { webkitdirectory: "", directory: "" } as React.InputHTMLAttributes<HTMLInputElement> & Record<string, string>;
  const review = React.useMemo(() => ({ view, filter, queryMode, page, selectedId: selectedRecordId, scope }), [filter, page, queryMode, selectedRecordId, scope, view]);
  const applyReview = (location?: BrowserReview | null) => {
    setView(location?.view ?? "overview");
    setFilter(location?.filter ?? "");
    setQueryMode(location?.queryMode ?? "text");
    setScope(location?.scope ?? emptyScope);
    setPage(location?.page ?? 0);
    setSelectedRecordId(location?.selectedId ?? "");
  };
  const resetSourceNavigation = () => {
    setInspectedSource(null);
    setReviewHistory([]);
    rememberedViews.current = {};
    restoreLocation.current = null;
    focusAfterSourceJump.current = false;
    focusAfterRelatedJump.current = false;
  };
  const workspace = useAnalysisReview({
    id: "browser-artifacts",
    version: 2,
    isValidAnalysis: (value): value is BrowserArtifactAnalysis => Boolean(value && typeof value === "object" && Array.isArray((value as BrowserArtifactAnalysis).records) && Array.isArray((value as BrowserArtifactAnalysis).files)),
    isValidReview: isBrowserReview,
    review: reviewHistory[0]?.review ?? review,
    onRestore: (value, savedReview) => {
      setAnalysis(restoreBrowserArtifactAnalysis(value));
      applyReview(savedReview);
    }
  });

  const queueFiles = (files?: FileList | File[] | null) => {
    if (!active) return [];
    runtime.reset();
    setFailedFiles([]);
    const next = Array.from(files ?? []).filter((file) => {
      const name = file.name.toLowerCase();
      return file.size > 0 && (
        ["history", "cookies", "login data", "web data", "places.sqlite", "cookies.sqlite", "bookmarks", "preferences", "logins.json"].includes(name)
        || /\.(?:sqlite|sqlite3|db)$/i.test(name)
      );
    });
    if (!next.length) {
      setSelectedFiles([]);
      setSelectionError(t.no_supported_browser_data_file_was_selected);
      return [];
    }
    const tooLarge = next.find((file) => file.size > MAX_FILE_BYTES);
    const total = next.reduce((sum, file) => sum + file.size, 0);
    if (tooLarge || total > MAX_TOTAL_BYTES) {
      setSelectedFiles([]);
      setSelectionError(tooLarge
        ? (english ? `${tooLarge.name} exceeds the 128 MiB per-file limit.` : `${tooLarge.name} 超过单文件 128 MiB 限制。`)
        : (t.the_selected_files_exceed_the_256_mib_total_limit));
      return [];
    }
    setSelectedFiles(next);
    setSelectionError("");
    return next;
  };

  const analyze = async (files?: File[]) => {
    const sourceFiles = files ?? selectedFiles;
    if (!active || !sourceFiles.length || (!files && loading)) return;
    runtime.cancel();
    setProgress("");
    setSelectionError("");
    setFailedFiles([]);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        const inputs = sourceFiles.map(file => ({ file, path: fileDisplayPath(file) }));
        setProgress(t.parsing_browser_data);
        // The portable worker reuses the SQLite workspace's WASM bytes.
        const wasmBinary = import.meta.env.VITE_PORTABLE_WORKERS
          ? await (await fetch(sqlWasmUrl, { signal })).arrayBuffer()
          : undefined;
        const engine = wasmBinary ? { wasmBinary } : { wasmUrl: sqlWasmUrl };
        const result = await runWorkerTask<BrowserArtifactRequest, BrowserArtifactAnalysis, BrowserArtifactProgress>({
          createWorker: () => new Worker(new URL("../features/browserArtifacts/browser-artifacts.worker.ts", import.meta.url), { type: "module" }),
          request: { inputs, engine },
          transfer: wasmBinary ? [wasmBinary] : undefined,
          signal,
          timeoutMs: 120_000,
          onProgress: ({ index }) => setProgress(`${t.parsing_browser_data} ${index + 1}/${sourceFiles.length} · ${inputs[index]?.path ?? ""}`),
        });
        signal.throwIfAborted();
        if (!result.records.length) {
          runtime.commit(requestId, () => setFailedFiles(result.files));
          throw new Error(t.files_opened_but_no_supported_browser_records_were_found);
        }
        runtime.commit(requestId, () => {
          appliedFiles.current = sourceFiles;
          setAnalysis(result);
          applyReview();
          resetSourceNavigation();
          workspace.save(persistableBrowserArtifactAnalysis(result));
          publishAnalysisResult("browserartifacts", buildBrowserArtifactEnvelope(result, { sourceEvidence: sourceFiles.map(describeEvidenceFile) }), sourceFiles);
        });
      }, { stage: "browser artifact analysis" });
    } catch {
      // The runtime owns failure and cancellation state for this attempt.
    }
  };

  const clear = () => {
    runtime.reset();
    workspace.clear();
    clearAnalysisResult("browserartifacts");
    setSelectedFiles([]);
    appliedFiles.current = null;
    setFailedFiles([]);
    setAnalysis(null);
    applyReview();
    resetSourceNavigation();
    setSelectionError("");
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (folderInputRef.current) folderInputRef.current.value = "";
  };

  const queueFilesRef = React.useRef(queueFiles);
  queueFilesRef.current = queueFiles;
  const analyzeRef = React.useRef(analyze);
  analyzeRef.current = analyze;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("browserartifacts");
      if (!handoff) return;
      const files = queueFilesRef.current([handoff.file]);
      if (files.length) void analyzeRef.current(files);
    };
    consume();
    return subscribeToolHandoff("browserartifacts", consume);
  }, [active]);
  React.useEffect(() => {
    if (!active) {
      focusAfterSourceJump.current = false;
      focusAfterRelatedJump.current = false;
      setInspectedSource(null);
    }
  }, [active]);

  const categoryRecords = React.useMemo(() => analysis && isRecordView(view)
    ? view === "allRecords" ? analysis.records : analysis.records.filter((record) => record.category === view)
    : [], [analysis, view]);
  const sourceRows = React.useMemo(() => {
    const files = analysis?.files ?? [];
    const counts = new Map<string, number>();
    for (const file of files) counts.set(file.path, (counts.get(file.path) ?? 0) + 1);
    return files.map((file, index) => {
      const duplicate = (counts.get(file.path) ?? 0) > 1;
      return { file, index, key: file.sourceId ?? file.path, canIdentify: !duplicate || Boolean(file.sourceId),
        label: duplicate && file.sourceId ? `${file.path} · #${index + 1}` : file.path };
    });
  }, [analysis?.files]);
  const sourcesByKey = React.useMemo(() => new Map(sourceRows.filter(row => row.canIdentify).map(row => [row.key, row])), [sourceRows]);
  const sourceOptions = React.useMemo(() => Array.from(new Map(sourceRows.filter(({ file }) => file.status === "parsed")
    .map(row => [row.key, { value: row.key, label: row.label, file: row.file }])).values()), [sourceRows]);
  const query = React.useMemo(() => ({ filter, queryMode }), [filter, queryMode]);
  const deferredQuery = React.useDeferredValue(query);
  const filteredRecords = React.useMemo(() => filterBrowserArtifactRecords(categoryRecords, deferredQuery.filter, scope, deferredQuery.queryMode),
    [categoryRecords, deferredQuery, scope]);
  const invalidRange = utcDateRange(scope.from, scope.through) === null;
  const waitingForFilter = deferredQuery !== query;
  const changeScope = (changes: Partial<BrowserArtifactScope>) => {
    setScope(previous => ({ ...previous, ...changes }));
    setPage(0);
  };
  const pageCount = Math.max(1, Math.ceil(filteredRecords.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const firstVisibleRecord = currentPage * PAGE_SIZE;
  const visibleRecords = filteredRecords.slice(firstVisibleRecord, firstVisibleRecord + PAGE_SIZE);
  const selectedBytes = selectedFiles.reduce((sum, file) => sum + file.size, 0);
  const pendingFiles = selectedFiles === appliedFiles.current ? [] : selectedFiles;
  const selectedRecord = visibleRecords.find((record) => record.id === selectedRecordId) ?? null;
  const selectedSource = selectedRecord && sourcesByKey.get(selectedRecord.sourceId ?? selectedRecord.source);
  const inspectedRow = inspectedSource && sourceRows.find(row => row.file === inspectedSource);
  const { viewport: tableScrollRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: PAGE_SIZE, rows: filteredRecords, selector: ".forensic-record-link", onPageChange: setPage,
  });
  const detailRef = React.useRef<HTMLDivElement>(null);
  const selectedRecordButton = React.useRef<HTMLButtonElement>(null);
  const focusSelectedDetail = React.useRef(false);
  const filterInputRef = React.useRef<HTMLInputElement>(null);
  const origin = reviewHistory.at(-1);

  const sourceView = React.useMemo(() => {
    if (!analysis || !inspectedRow?.canIdentify) return null;
    return analysis.records.some(record => (record.sourceId ?? record.source) === inspectedRow.key) ? "allRecords" : null;
  }, [analysis, inspectedRow]);
  const canFilterToSource = sourceView && (sourceView !== view || (scope.sourceId ?? scope.source) !== inspectedRow?.key);

  const rememberReview = (sourceIndex?: number) => {
    const table = tableScrollRef.current;
    setReviewHistory(previous => [...previous, { review: { ...review, page: currentPage },
      scroll: { top: table?.scrollTop ?? 0, left: table?.scrollLeft ?? 0 },
      outerScroll: table?.closest(".tool-body")?.scrollTop ?? 0, sourceIndex }]);
  };

  const viewSourceRecords = () => {
    if (!inspectedRow || !sourceView) return;
    rememberReview(view === "files" ? inspectedRow.index : undefined);
    const keepFilters = isRecordView(view);
    applyReview({ view: sourceView, filter: keepFilters ? filter : "", queryMode: keepFilters ? queryMode : "text", page: 0, selectedId: "",
      scope: { ...(keepFilters ? scope : emptyScope), source: inspectedRow.file.path, sourceId: inspectedRow.file.sourceId } });
    focusAfterSourceJump.current = true;
    setInspectedSource(null);
  };

  const relatedMode = selectedRecord?.url ? "url" : selectedRecord?.path ? "path" : undefined;
  const relatedValue = relatedMode ? selectedRecord?.[relatedMode] : undefined;
  const canFindRelated = Boolean(relatedValue && (view !== "allRecords" || queryMode !== relatedMode || filter !== relatedValue
    || scope.source || scope.sourceId || scope.from || scope.through));
  const findRelated = () => {
    if (!relatedMode || !relatedValue) return;
    rememberReview();
    focusAfterRelatedJump.current = true;
    applyReview({ view: "allRecords", filter: relatedValue, queryMode: relatedMode, page: 0, selectedId: "", scope: emptyScope });
  };

  const returnToReview = () => {
    if (!origin) return;
    restoreLocation.current = origin;
    applyReview(origin.review);
    setReviewHistory(previous => previous.slice(0, -1));
  };

  const selectView = (item: View) => {
    if (view === item) return;
    const current = reviewHistory[0]?.review ?? { ...review, page: currentPage };
    if (isRecordView(current.view)) rememberedViews.current[current.view] = current;
    const remembered = rememberedViews.current[item];
    setReviewHistory([]);
    restoreLocation.current = null;
    focusAfterRelatedJump.current = false;
    applyReview({ view: item, filter: remembered?.filter ?? "", queryMode: remembered?.queryMode ?? "text",
      page: remembered?.page ?? 0, selectedId: remembered?.selectedId ?? "", scope });
  };

  const selectRecord = (id: string, keyboardActivation: boolean) => {
    if (keyboardActivation || window.matchMedia("(max-width: 600px)").matches) {
      if (id === selectedRecordId) detailRef.current?.focus();
      else focusSelectedDetail.current = true;
    }
    setSelectedRecordId(id);
  };

  React.useLayoutEffect(() => {
    const table = tableScrollRef.current;
    const restoring = restoreLocation.current;
    if (!restoring) {
      if (!waitingForFilter && focusAfterRelatedJump.current) {
        focusAfterRelatedJump.current = false;
        focusBrowserLocation(filterInputRef.current);
      }
      return;
    }
    if (waitingForFilter) return;
    restoreLocation.current = null;
    table?.scrollTo({ ...restoring.scroll, behavior: "instant" });
    table?.closest(".tool-body")?.scrollTo({ top: restoring.outerScroll, behavior: "instant" });
    const target = restoring.sourceIndex === undefined ? selectedRecordButton.current ?? filterInputRef.current
      : table?.querySelector<HTMLButtonElement>(`[data-browser-source-index="${restoring.sourceIndex}"]`);
    focusBrowserLocation(target);
  }, [currentPage, filteredRecords, origin, tableScrollRef, scope, view, waitingForFilter]);

  React.useEffect(() => {
    if (selectedRecord && focusSelectedDetail.current) {
      focusSelectedDetail.current = false;
      detailRef.current?.focus();
    }
  }, [selectedRecord]);

  const queryLabels: Record<BrowserArtifactQueryMode, string> = {
    text: t.browserSearchText, url: t.browserExactUrl, path: t.json_exact_path, recordId: t.browserExactRecordId,
  };

  return (
    <div className={`tool-grid browser-artifact-workbench ${analysis ? "has-browser-artifacts" : "empty-browser-artifacts"}`}>
      <section className="tool-panel wide-panel browser-artifact-source-panel">
        <ToolPanelHeader
          title={t.browser_data}
          actions={<AButton variant="text" disabled={!selectedFiles.length && !analysis && !error} onClick={clear}>{t.clear}</AButton>}
        />
        <input className="hidden-file-input" ref={fileInputRef} type="file" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => { queueFiles(event.currentTarget.files); event.currentTarget.value = ""; }} />
        <input className="hidden-file-input" ref={folderInputRef} type="file" multiple aria-hidden="true" tabIndex={-1} {...directoryProps} onChange={(event) => { queueFiles(event.currentTarget.files); event.currentTarget.value = ""; }} />
        <div
          className={`desktop-drop-zone ${dragActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); fileInputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setDragActive(true); }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(event) => {
            setDragActive(false);
            const files = takeToolDropFiles(event, true);
            if (files) queueFiles(files);
          }}
        >
          <strong>{selectedFiles.length ? (english ? `${selectedFiles.length} supported files selected` : `已选择 ${selectedFiles.length} 个文件`) : (t.select_browser_data_files)}</strong>
          <span>{selectedFiles.length ? formatBytes(selectedBytes) : "Chrome / Edge / Firefox: History, Cookies, Login Data, Web Data, Bookmarks, Preferences"}</span>
        </div>
        <div className="button-row">
          <AButton variant="outlined" onClick={() => fileInputRef.current?.click()}>{t.select_files}</AButton>
          <AButton variant="outlined" onClick={() => folderInputRef.current?.click()}>{t.select_profile_folder}</AButton>
          <AButton variant="filled" disabled={!selectedFiles.length || loading} onClick={() => void analyze()}>{loading ? (t.parsing) : (t.parse_data)}</AButton>
          {loading && <AButton variant="outlined" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}
        </div>
        {analysis && <FileSelectionSummary names={sourceRows.map(row => row.label)} label={t.currentSourceFiles} />}
        {!loading && <FileSelectionSummary names={pendingFiles.map(fileDisplayPath)} label={t.pendingSourceFiles} />}
        {loading && <><ALinearProgress /><div className="tool-loading-state file-open-feedback" role="status">{progress}</div></>}
        {cancelled && <p className="tool-storage-note file-open-feedback" role="status" data-file-state="cancelled">
          {t.workspaceTaskCancelled}{analysis && <span className="file-open-retained">{t.retainedPreviousAnalysis}</span>}
        </p>}
        {error && <ErrorNotice message={error}>{analysis && <p>{t.retainedPreviousAnalysis}</p>}</ErrorNotice>}
        {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
        {!!failedFiles.length && <details className="tool-storage-note file-open-feedback">
          <summary>{t.batchSourceDetails}</summary>
          <ul>{failedFiles.map((file, index) => <li key={`${index}:${file.path}`}>{file.path} · {file.detail}</li>)}</ul>
          <AButton variant="outlined" onClick={() => downloadJsonFile("browser-artifact-attempt-sources.json", failedFiles)}>{t.exportJson}</AButton>
        </details>}
      </section>

      {analysis && (
        <section className="tool-panel wide-panel browser-artifact-results-panel">
          <ToolPanelHeader
            title={t.parsed_browser_data}
            subtitle={`${analysis.records.length.toLocaleString()} ${t.records}`}
            actions={view === "files" ? <AButton variant="outlined" disabled={!analysis.files.length}
              onClick={() => downloadJsonFile("browser-artifact-sources.json", analysis.files)}>{t.exportJson}</AButton> : view !== "overview" ? <>
                {origin && <AButton variant="text" className="source-list-return" onClick={returnToReview}>
                  {origin.review.view === "files" ? t.backToSourceFile : t.browserBackToResults}
                </AButton>}
                <AButton variant="outlined" disabled={waitingForFilter || invalidRange || !filteredRecords.length} onClick={() => downloadTextFile(`browser-${view}-${Date.now()}.csv`, browserArtifactRecordsToCsv(filteredRecords), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              </> : undefined}
          />
          <ASegmentedGroup className="browser-artifact-tabs" value={view} selects="single">
            {views.map((item) => {
              const count = item === "files" ? analysis.files.length : item === "overview" || item === "allRecords" ? analysis.records.length : analysis.counts[item];
              return <ASegmentedButton key={item} value={item} onClick={() => selectView(item)}>{viewLabel(item, english)} ({count})</ASegmentedButton>;
            })}
          </ASegmentedGroup>
          {analysis.files.some((file) => file.truncated) && <div className="pcap-stream-notice" role="status">{t.at_least_one_source_file_reached_the_50_000_record_limit_use_the_original_database_for_a_complete_export}</div>}
          {analysis.snapshotLimited && <div className="pcap-stream-notice" role="status">{t.this_restored_workspace_keeps_a_bounded_record_snapshot_re_open_the_original_files_for_a_complete_export}</div>}
          {sourceRows.some(row => !row.canIdentify) && <p className="tool-storage-note" role="status">{t.browserLegacyDuplicateSources}</p>}

          {view === "overview" && (
            <div className="browser-artifact-overview">
              <InfoTable rows={[
                [t.browsers, analysis.browsers.join(", ") || "--"],
                [t.profiles, analysis.profiles.join(", ") || "--"],
                [t.parsed_files, `${analysis.files.filter((file) => file.status === "parsed").length}/${analysis.files.length}`],
                [t.time_range, analysis.firstTime ? `${analysis.firstTime} → ${analysis.lastTime}` : "--"],
                [t.visits_downloads, `${analysis.counts.visits} / ${analysis.counts.downloads}`],
                [t.cookies_logins, `${analysis.counts.cookies} / ${analysis.counts.logins}`],
                [t.autofill_extensions, `${analysis.counts.autofill} / ${analysis.counts.extensions}`]
              ]} />
            </div>
          )}

          {view === "files" && <ResponsiveDataTable scrollClassName="browser-artifact-table-scroll" scrollRef={tableScrollRef}
            headings={[t.sourceFile, t.data_type, t.browser, "Profile", t.fileSize, t.records_2, t.status]}
            rows={sourceRows.map(({ file, label, index }) => ({
              key: file.sourceId ?? index,
              cells: [<button type="button" className="forensic-record-link browser-artifact-source-link" title={label}
                data-browser-source-index={index}
                onClick={() => setInspectedSource(file)}>{label}</button>, file.artifact, file.browser, file.profile, formatBytes(file.size),
                `${file.records}${file.truncated ? "+" : ""}`, <span title={file.detail}>{file.truncated ? t.limited : file.status}</span>],
            }))} />}

          {isRecordView(view) && (
            <>
              <div className="browser-artifact-toolbar">
                <ASelect className="browser-artifact-query-mode" aria-label={t.browserSearchMode} value={queryMode}
                  options={queryModes.map(value => ({ value, label: queryLabels[value] }))}
                  onChange={(mode: BrowserArtifactQueryMode) => { setQueryMode(mode); setPage(0); }} />
                <input ref={filterInputRef} className="text-input" aria-label={t.filter_browser_records} value={filter}
                  onChange={(event) => { setFilter(event.currentTarget.value); setPage(0); }}
                  placeholder={queryMode === "text" ? t.filter_url_title_profile_path_or_detail : queryLabels[queryMode]} />
                <span role="status">{filteredRecords.length}/{categoryRecords.length}</span>
              </div>
              <div className="browser-artifact-scope">
                {sourceOptions.length > 1 && <div className="stack-label"><span>{t.sourceFile}</span>
                  <ASelect aria-label={t.sourceFile} value={scope.sourceId ?? scope.source} showSearch optionFilterProp="label" popupMatchSelectWidth={256}
                    options={[{ value: "", label: t.filterAllSources }, ...sourceOptions]}
                    onChange={(value: string) => {
                      const file = sourceOptions.find(option => option.value === value)?.file;
                      changeScope({ source: file?.path ?? "", sourceId: file?.sourceId });
                    }} />
                </div>}
                <label className="stack-label">{t.filterFromUtc}<input className="text-input" type="date" value={scope.from}
                  aria-invalid={invalidRange} aria-describedby={invalidRange ? dateRangeError : undefined}
                  onChange={event => changeScope({ from: event.currentTarget.value })} /></label>
                <label className="stack-label">{t.filterThroughUtc}<input className="text-input" type="date" value={scope.through}
                  aria-invalid={invalidRange} aria-describedby={invalidRange ? dateRangeError : undefined}
                  onChange={event => changeScope({ through: event.currentTarget.value })} /></label>
                {(filter || queryMode !== "text" || scope.source || scope.sourceId || scope.from || scope.through) && <AButton variant="text" onClick={() => {
                  setFilter("");
                  setQueryMode("text");
                  setScope(emptyScope);
                  setPage(0);
                }}>{t.browserClearFilters}</AButton>}
              </div>
              {!invalidRange && (scope.from || scope.through) && <p className="tool-storage-note">{t.filterExcludeUndated}</p>}
              {invalidRange ? <p className="analysis-text-warn" role="alert" id={dateRangeError}>{t.filterInvalidDateRange}</p> : visibleRecords.length ? <PagedResults
                t={t} label={viewLabel(view, english)} page={currentPage} pageSize={PAGE_SIZE} total={filteredRecords.length} scope={filteredRecords}
                onPageChange={setPage} className="browser-artifact-pagination">
                <ResponsiveDataTable
                  label={viewLabel(view, english)} className="browser-artifact-table" scrollClassName="browser-artifact-table-scroll"
                  scrollRef={tableScrollRef}
                  headings={[view === "allRecords" ? t.browserTypeAndTime : t.time, t.primary, t.secondary, t.browser_profile, t.iocSource]}
                  pagination={{ first: firstVisibleRecord, total: filteredRecords.length }}
                  rows={visibleRecords.map((record, offset) => {
                    const sourceLabel = sourcesByKey.get(record.sourceId ?? record.source)?.label ?? record.source;
                    return {
                      key: record.id,
                      selected: record.id === selectedRecordId,
                      onClick: event => selectRecord(record.id, event.detail === 0),
                      cells: [
                        view === "allRecords" ? <div className="browser-artifact-record-type"><strong>{viewLabel(record.category, english)}</strong>
                          <span>{record.time || "--"}</span></div> : record.time || "--",
                        <button type="button" className="forensic-record-link" aria-pressed={record.id === selectedRecordId}
                          ref={record.id === selectedRecordId ? selectedRecordButton : undefined}
                          aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, firstVisibleRecord + offset)}
                          title={record.primary}>{record.primary || "--"}</button>,
                        <span title={record.secondary}>{record.secondary || "--"}</span>,
                        <span>{record.browser}<br /><small>{record.profile}</small></span>,
                        <span title={sourceLabel}>{sourceLabel}</span>,
                      ],
                    };
                  })}
                />
              </PagedResults> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
              {selectedRecord && <div className="browser-artifact-detail" ref={detailRef} tabIndex={-1} onKeyDown={event => {
                if (event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
                const target = event.target;
                if (target instanceof HTMLElement && (target.isContentEditable || target.closest("input, textarea, select"))) return;
                event.preventDefault();
                event.stopPropagation();
                focusBrowserLocation(selectedRecordButton.current);
              }}><ToolPanelHeader title={selectedRecord.primary || viewLabel(view, english)} subtitle={selectedRecord.time || selectedRecord.source}
                actions={<>
                  {selectedRecord.url && <AButton variant="text" onClick={() => void copyText(selectedRecord.url)}>{t.browserCopyUrl}</AButton>}
                  {selectedRecord.path && <AButton variant="text" onClick={() => void copyText(selectedRecord.path)}>{t.json_copy_path}</AButton>}
                  {canFindRelated && <AButton variant="text" onClick={findRelated}>{relatedMode === "url" ? t.browserFindSameUrl : t.browserFindSamePath}</AButton>}
                  {selectedSource && <AButton variant="text" onClick={() => setInspectedSource(selectedSource.file)}>{t.browserViewSource}</AButton>}
                  <AButton variant="text" aria-keyshortcuts="Escape" onClick={() => focusBrowserLocation(selectedRecordButton.current)}>{t.backToResultRow}</AButton>
                </>} /><InfoTable rows={[
                [t.category, viewLabel(selectedRecord.category, english)],
                [t.secondary, selectedRecord.secondary || "--"],
                ["URL", selectedRecord.url || "--"],
                [t.jsonPath, selectedRecord.path || "--"],
                [t.browser_profile, `${selectedRecord.browser} / ${selectedRecord.profile}`],
                [t.iocSource, selectedSource?.label ?? selectedRecord.source],
                [t.browserOriginalRecordId, selectedRecord.recordId || "--"],
                [t.details, selectedRecord.detail || "--"]
              ]} /></div>}
            </>
          )}
        </section>
      )}
      <Modal centered open={Boolean(inspectedSource)} className="structured-value-modal browser-artifact-source-modal" destroyOnHidden
        title={inspectedRow && <span className="structured-row-preview" title={inspectedRow.label}>{inspectedRow.label}</span>}
        onCancel={() => setInspectedSource(null)} afterClose={() => {
          if (focusAfterSourceJump.current) {
            focusAfterSourceJump.current = false;
            filterInputRef.current?.focus();
          }
        }}
        footer={canFilterToSource && <AButton variant="filled" onClick={viewSourceRecords}>{t.browserFilterToSource}</AButton>}>
        {inspectedSource && <InfoTable rows={[
          [t.sourceFile, inspectedSource.path],
          ...(inspectedSource.sourceId ? [[t.browserSourceId, inspectedSource.sourceId] as [string, string]] : []),
          [t.data_type, inspectedSource.artifact],
          [t.browser_profile, `${inspectedSource.browser} / ${inspectedSource.profile}`],
          [t.fileSize, formatBytes(inspectedSource.size)],
          [t.records_2, `${inspectedSource.records}${inspectedSource.truncated ? "+" : ""}`],
          [t.status, inspectedSource.truncated ? t.limited : inspectedSource.status],
          [t.details, inspectedSource.detail]
        ]} />}
      </Modal>
    </div>
  );
}
