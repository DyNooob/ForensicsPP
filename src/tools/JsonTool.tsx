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

import React from "react";
import type { InputRef } from "antd";
import { useToolRuntime } from "../core/runtime";
import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { forgetWorkspaceReview, useWorkspaceReview } from "../app/useWorkspaceReview";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, ATextField, InfoTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { SampleButton } from "../components/SampleButton";
import { jsonPathValue, MAX_JSON_BYTES, type JsonBasicPath } from "../features/json/basic";
import type { JsonBasicWorkerRequest, JsonBasicWorkerResult } from "../features/json/basic.worker";
import { jsonValueTypes, MAX_JSON_PATHS, parseExactJsonPath, type JsonPathMatchMode, type JsonValueType } from "../features/json/lossless";
import type { JsonPathExportFormat } from "../features/json/pathExports";
import type { Translation } from "../i18n";
import { downloadBlob, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

const modes = ["format", "minify", "jsonl", "escape", "unescape"] as const;
type JsonMode = typeof modes[number];
const pageSize = 50;
const pathWindowSize = 1000;
const maxOutputPreview = 256 * 1024;
const maxValuePreview = 32 * 1024;
const maxPathReturnPoints = 8;
const emptyPaths: JsonBasicPath[] = [];
const rowId = (row: JsonBasicPath) => row.synthetic ? -1 : row.start;
const pathTypes = jsonValueTypes.map((type) => ({ value: type, label: type }));
const createJsonWorker = () => new Worker(new URL("../features/json/basic.worker.ts", import.meta.url), { type: "module" });

type JsonReview = { filter: string; typeFilter: JsonValueType | ""; pathPage: number;
  selectedOffset: number | null; exportScope: "all" | "page"; matchMode?: JsonPathMatchMode };
type JsonPathReturnPoint = { review: JsonReview; listTop: number; outerTop: number };
type JsonSearchRequest = Extract<JsonBasicWorkerRequest, { mode: "search" }>;
type JsonSearchRun = { request: JsonSearchRequest; result?: JsonBasicWorkerResult; error?: string };
type JsonPathReturnCache = { source: JsonPathReturnPoint; search: JsonSearchRun | null; window: JsonSearchRun | null };
const initialReview: JsonReview = { filter: "", typeFilter: "", pathPage: 0, selectedOffset: null, exportScope: "all", matchMode: "text" };

function matchesSearch(run: JsonSearchRun | null, next: JsonSearchRequest | null) {
  if (!run || !next) return false;
  const prior = run.request;
  return prior === next || (run.result?.kind === "paths" && prior.input === next.input && prior.kind === next.kind
    && prior.query === next.query && prior.type === next.type && prior.matchMode === next.matchMode
    && prior.offset === next.offset && prior.limit === next.limit);
}

function isJsonReview(value: unknown): value is JsonReview {
  if (!value || typeof value !== "object") return false;
  const { filter, typeFilter, pathPage, selectedOffset, exportScope, matchMode } = value as Partial<JsonReview>;
  return typeof filter === "string" && (typeFilter === "" || jsonValueTypes.some(type => type === typeFilter))
    && typeof pathPage === "number" && Number.isSafeInteger(pathPage) && pathPage >= 0
    && (selectedOffset === null || typeof selectedOffset === "number" && Number.isSafeInteger(selectedOffset) && selectedOffset >= -1)
    && (exportScope === "all" || exportScope === "page")
    && (matchMode === undefined || matchMode === "text" || matchMode === "exact");
}

function isJsonMode(value: unknown): value is JsonMode {
  return modes.some((mode) => mode === value);
}

async function fileText(file: File) {
  const bytes = new Uint8Array(await file.arrayBuffer());
  const encoding = bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le"
    : bytes[0] === 0xfe && bytes[1] === 0xff ? "utf-16be" : "utf-8";
  return new TextDecoder(encoding, { fatal: true }).decode(bytes);
}

export function JsonTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [input, setInput, inputReady] = useStoredState("json.input.v2", "");
  const [analyzedInput, setAnalyzedInput, analyzedInputReady] = useStoredState("json.analyzedInput.v2", "");
  const [mode, setMode] = useStoredState<JsonMode>("json.outputMode", "format", isJsonMode);
  const { status: exportStatus, error: exportError, run: runExport, commit: commitExport, reset: resetExport, cancel: cancelExport } =
    useToolRuntime("json", active, { background: true });
  const [sourceOffset, setSourceOffset] = React.useState<number | null>(null);
  const [pathReturnPoints, setPathReturnPoints] = React.useState<JsonPathReturnPoint[]>([]);
  const [error, setError] = React.useState("");
  const [finished, setFinished] = React.useState<{ request: JsonBasicWorkerRequest; result?: JsonBasicWorkerResult; error?: string } | null>(null);
  const [searchFinished, setSearchFinished] = React.useState<JsonSearchRun | null>(null);
  const [windowFinished, setWindowFinished] = React.useState<JsonSearchRun | null>(null);
  const fileInput = React.useRef<HTMLInputElement | null>(null);
  const editor = React.useRef<HTMLTextAreaElement | null>(null);
  const pathSearch = React.useRef<InputRef>(null);
  const pathPanelId = React.useId();
  const exportFeedback = React.useRef<HTMLSpanElement>(null);
  const pendingPathReturn = React.useRef<JsonPathReturnPoint | null>(null);
  const pathReturnCache = React.useRef<JsonPathReturnCache | null>(null);
  const fileRequest = React.useRef(0);
  const english = t.waiting === "Waiting";
  const textEscape = mode === "escape";
  const canProcess = Boolean(textEscape ? input.length : input.trim());
  const request = React.useMemo<JsonBasicWorkerRequest>(() => ({ input: analyzedInput, mode: textEscape ? "escape" : "document" }), [analyzedInput, textEscape]);
  const current = finished?.request === request ? finished : null;
  const analyzing = active && Boolean(analyzedInput.length) && !current;
  const document = current?.result?.kind === "document" ? current.result.document : null;
  const parsed = document?.parsed;
  const paths = document?.paths ?? emptyPaths;
  const signature = current?.result?.kind === "document" ? current.result.reviewSignature : null;
  const [{ filter, typeFilter, pathPage, selectedOffset, exportScope, matchMode = "text" }, patchReview] =
    useWorkspaceReview("json", signature, initialReview, isJsonReview);

  const resetPathSelection = (filterChange: Partial<Pick<JsonReview, "filter" | "typeFilter" | "matchMode">> = {}) => {
    pendingPathReturn.current = null;
    patchReview({ ...filterChange, pathPage: 0, selectedOffset: null });
    setSourceOffset(null);
    setWindowFinished(null);
  };
  const resetPaths = () => {
    forgetWorkspaceReview("json");
    patchReview(initialReview);
    setSourceOffset(null);
    setPathReturnPoints([]);
    pendingPathReturn.current = null;
    pathReturnCache.current = null;
    setWindowFinished(null);
    setSearchFinished(null);
  };
  const start = (source: string) => {
    fileRequest.current += 1;
    if (source.length > MAX_JSON_BYTES) {
      setError(t.json_input_exceeds_the_16_mib_processing_limit);
      return;
    }
    setAnalyzedInput(source);
    setFinished(null);
    setError("");
    resetPaths();
  };

  useHomeToolDraft("json", active, {
    ready: inputReady && analyzedInputReady,
    hasExistingWork: Boolean(input || analyzedInput),
    apply: (draft, action) => {
      fileRequest.current += 1;
      setInput(draft);
      setAnalyzedInput("");
      setError("");
      resetPaths();
      if (action === "processJson") start(draft);
    },
  });

  React.useEffect(() => {
    if (!active) {
      fileRequest.current += 1;
      return;
    }
    if (!analyzing) return;
    const controller = new AbortController();
    void runWorkerTask<JsonBasicWorkerRequest, JsonBasicWorkerResult>({
      createWorker: createJsonWorker,
      request,
      signal: controller.signal,
      timeoutMs: 60_000
    }).then((result) => {
      if (!controller.signal.aborted) setFinished({ request, result });
    }).catch((caught) => {
      if (!controller.signal.aborted) setFinished({ request, error: caught instanceof Error ? caught.message : String(caught) });
    });
    return () => controller.abort();
  }, [active, analyzing, request]);

  const query = matchMode === "exact" ? filter.trim() : filter.trim().toLowerCase();
  const invalidExactPath = matchMode === "exact" && query !== "" && parseExactJsonPath(query) === null;
  const pathQuery = React.useMemo(() => parsed?.ok && !invalidExactPath
    ? { kind: parsed.kind, input: analyzedInput, query, type: typeFilter, matchMode } : null,
  [analyzedInput, invalidExactPath, matchMode, parsed, query, typeFilter]);
  const searchRequest = React.useMemo<JsonSearchRequest | null>(() => pathQuery && (pathQuery.query || pathQuery.type)
    ? { ...pathQuery, mode: "search" } : null, [pathQuery]);
  const currentSearch = matchesSearch(searchFinished, searchRequest) ? searchFinished : null;
  const searchResult = currentSearch?.result?.kind === "paths" ? currentSearch.result.paths : null;
  const searching = active && Boolean(searchRequest) && !currentSearch;
  const searchError = currentSearch?.error ?? (currentSearch?.result?.kind === "too-large" ? t.json_input_exceeds_the_16_mib_processing_limit : "");

  React.useEffect(() => {
    if (!searching || !searchRequest) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void runWorkerTask<JsonBasicWorkerRequest, JsonBasicWorkerResult>({
        createWorker: createJsonWorker,
        request: searchRequest,
        signal: controller.signal,
        timeoutMs: 60_000,
      }).then((result) => {
        if (!controller.signal.aborted) setSearchFinished({ request: searchRequest, result });
      }).catch((caught) => {
        if (!controller.signal.aborted) setSearchFinished({ request: searchRequest, error: caught instanceof Error ? caught.message : String(caught) });
      });
    }, 160);
    return () => {
      window.clearTimeout(timer);
      controller.abort();
    };
  }, [searchRequest, searching]);

  const pathCount = invalidExactPath ? 0 : searchRequest ? searchResult?.totalMatches ?? 0 : document?.totalPaths ?? 0;
  const pageCount = Math.max(1, Math.ceil(pathCount / pageSize));
  const page = Math.min(pathPage, pageCount - 1);
  const pageStart = page * pageSize;
  const pageEnd = Math.min(pageStart + pageSize, pathCount);
  const windowStart = pageStart < MAX_JSON_PATHS ? 0
    : MAX_JSON_PATHS + Math.floor((pageStart - MAX_JSON_PATHS) / pathWindowSize) * pathWindowSize;
  const windowRequest = React.useMemo<JsonSearchRequest | null>(() => windowStart && pathQuery
    ? { ...pathQuery, mode: "search", offset: windowStart, limit: pathWindowSize } : null, [pathQuery, windowStart]);
  const currentWindow = matchesSearch(windowFinished, windowRequest) ? windowFinished : null;
  const loadingWindow = active && Boolean(windowRequest) && !currentWindow;
  const windowPaths = currentWindow?.result?.kind === "paths" ? currentWindow.result.paths.paths : emptyPaths;
  const visiblePaths = windowStart ? windowPaths : searchRequest ? searchResult?.paths ?? emptyPaths : paths;
  const pagePaths = visiblePaths.slice(pageStart - windowStart, pageEnd - windowStart);
  const { viewport: pathList, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page, pageSize, rows: pagePaths, total: pathCount, rowOrder: pathQuery,
    selector: ".json-path-select", onPageChange: goToPage,
  });
  const selected = selectedOffset == null ? undefined : pagePaths.find((row) => rowId(row) === selectedOffset);
  const pageExport = pageCount > 1 && exportScope === "page";
  const exporting = exportStatus === "running";

  React.useEffect(() => {
    if (!windowRequest || !loadingWindow) return;
    const controller = new AbortController();
    void runWorkerTask<JsonBasicWorkerRequest, JsonBasicWorkerResult>({
      createWorker: createJsonWorker, request: windowRequest, signal: controller.signal, timeoutMs: 60_000,
    }).then((result) => {
      if (!controller.signal.aborted) setWindowFinished({ request: windowRequest, result });
    }).catch((caught) => {
      if (!controller.signal.aborted) setWindowFinished({ request: windowRequest, error: caught instanceof Error ? caught.message : String(caught) });
    });
    return () => controller.abort();
  }, [loadingWindow, windowRequest]);

  React.useLayoutEffect(() => {
    resetExport();
  }, [pathQuery, resetExport]);
  React.useLayoutEffect(() => {
    const point = pendingPathReturn.current;
    if (!active || !point || searching || loadingWindow) return;
    pendingPathReturn.current = null;
    const list = pathList.current;
    const row = list?.querySelector(`button[data-json-source-offset="${point.review.selectedOffset}"]`);
    const button = row?.closest("li")?.querySelector<HTMLButtonElement>(".json-find-this-path");
    if (list) list.scrollTop = point.listTop;
    list?.closest(".tool-body")?.scrollTo({ top: point.outerTop, behavior: "instant" });
    const target = button ?? pathSearch.current?.input;
    target?.scrollIntoView({ block: "nearest", inline: "nearest" });
    target?.focus({ preventScroll: true });
  }, [active, loadingWindow, page, pathList, pathReturnPoints, searching, visiblePaths]);

  const canUnescape = parsed?.ok && parsed.kind === "JSON";
  const output = current?.result?.kind === "escape" ? current.result.output : !parsed?.ok ? ""
    : mode === "minify" ? parsed.minified
      : mode === "jsonl" ? parsed.jsonl
        : mode === "unescape" ? (canUnescape ? parsed.stringValue ?? parsed.normalized : "")
          : parsed.normalized;
  const outputReady = Boolean(output) || !!(mode === "jsonl" && parsed?.ok && parsed.jsonl === "")
    || !!(mode === "unescape" && canUnescape && parsed.stringValue === "");
  const displayError = error || current?.error || (current?.result?.kind === "too-large" ? t.json_input_exceeds_the_16_mib_processing_limit
    : mode === "unescape" && parsed?.ok && !canUnescape ? t.json_unescape_single_document
      : parsed && !parsed.ok ? parsed.error : "");
  const prettyUnavailable = !!document?.prettyTruncated && (mode === "format" || (mode === "unescape" && canUnescape && parsed.stringValue == null));

  const openFile = async (file?: File) => {
    if (!file || !active) return;
    const loadId = ++fileRequest.current;
    if (file.size > MAX_JSON_BYTES) {
      setError(t.json_file_exceeds_the_16_mib_processing_limit);
      return;
    }
    try {
      const source = await fileText(file);
      if (fileRequest.current !== loadId) return;
      setInput(source);
      start(source);
    } catch (caught) {
      if (fileRequest.current === loadId) setError(caught instanceof Error ? caught.message : String(caught));
    }
  };

  const changeInput = (source: string) => {
    fileRequest.current += 1;
    setInput(source);
    setAnalyzedInput("");
    setFinished(null);
    setError("");
    resetPaths();
  };

  const locate = (row: JsonBasicPath) => {
    if (!editor.current) return;
    setSourceOffset(rowId(row));
    const fromEditorOffset = (offset: number) => analyzedInput.length === editor.current?.value.length
      ? offset : offset - (analyzedInput.slice(0, offset).match(/\r\n/g)?.length ?? 0);
    const start = fromEditorOffset(row.start);
    const end = fromEditorOffset(row.end);
    if (analyzedInput.length <= maxOutputPreview) revealTextareaSelection(editor.current, start, end);
    else {
      editor.current.focus();
      editor.current.setSelectionRange(start, end);
    }
  };

  const focusPathBrowser = () => {
    pathSearch.current?.input?.scrollIntoView({ block: "center", inline: "nearest" });
    pathSearch.current?.focus({ preventScroll: true });
  };

  const findThisPath = (row: JsonBasicPath) => {
    const list = pathList.current;
    const source: JsonPathReturnPoint = {
      review: { filter, typeFilter, pathPage: page, selectedOffset: rowId(row), exportScope, matchMode },
      listTop: list?.scrollTop ?? 0,
      outerTop: list?.closest(".tool-body")?.scrollTop ?? 0,
    };
    // Keep one completed source page hot without keeping a full result set for every return point.
    pathReturnCache.current = { source, search: currentSearch, window: currentWindow };
    setPathReturnPoints(points => [...points.slice(1 - maxPathReturnPoints), source]);
    resetPathSelection({ matchMode: "exact", filter: row.path });
    focusPathBrowser();
  };

  const returnToPathResults = () => {
    const source = pathReturnPoints.at(-1);
    if (!source) return;
    const cache = pathReturnCache.current;
    pathReturnCache.current = null;
    pendingPathReturn.current = source;
    setPathReturnPoints(points => points.slice(0, -1));
    patchReview(source.review);
    setSourceOffset(null);
    if (cache?.source === source) {
      setSearchFinished(cache.search);
      setWindowFinished(cache.window);
    } else setWindowFinished(null);
  };

  const returnToPath = () => {
    const button = pathList.current?.querySelector<HTMLButtonElement>(`[data-json-source-offset="${sourceOffset}"]`);
    if (button) {
      button.scrollIntoView({ block: "center", inline: "nearest" });
      button.focus({ preventScroll: true });
    } else focusPathBrowser();
    setSourceOffset(null);
  };

  const pathSummary = invalidExactPath ? undefined : !searchRequest ? t.json_path_count.replace("{total}", String(pathCount))
    : searchResult ? t.json_matches_total.replace("{total}", String(pathCount)) : undefined;
  const windowError = currentWindow?.error ?? (currentWindow?.result?.kind === "too-large" ? t.json_input_exceeds_the_16_mib_processing_limit : "");
  function goToPage(next: number) {
    if (!Number.isInteger(next) || next < 0 || next >= pageCount) return;
    if (next === page) return;
    pendingPathReturn.current = null;
    if (pageExport) resetExport();
    patchReview({ pathPage: next, selectedOffset: null });
    setSourceOffset(null);
  }
  const navigatePathSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && pathCount === 1;
    if ((!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const button = pathList.current?.querySelector<HTMLButtonElement>(".json-path-select");
    if (!button) return;
    event.preventDefault();
    button.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    button.focus({ preventScroll: true });
    const row = pagePaths[0];
    if (inspect && row && rowId(row) !== selectedOffset) patchReview({ selectedOffset: rowId(row) });
  };
  const savePaths = async (format: JsonPathExportFormat) => {
    if (!pathQuery || !active || !pathCount || exporting) return;
    let requestId = 0;
    try {
      const blob = await runExport(async ({ requestId: id, signal }) => {
        requestId = id;
        const result = await runWorkerTask<JsonBasicWorkerRequest, JsonBasicWorkerResult>({
          createWorker: createJsonWorker,
          request: { ...pathQuery, mode: "export", format, ...(pageExport ? { offset: pageStart, limit: pageEnd - pageStart } : {}) },
          signal, timeoutMs: 60_000,
        });
        if (result.kind === "size-limit") throw new Error(t.json_export_limit);
        if (result.kind !== "file" || result.count !== (pageExport ? pageEnd - pageStart : pathCount)) throw new Error(t.json_export_error);
        return result.blob;
      });
      const suffix = pageExport ? `-page-${page + 1}` : "";
      commitExport(requestId, () => downloadBlob(`json-paths${suffix}-${Date.now()}.${format}`, blob));
    } catch {
      // The runtime reports failures and cancellations.
    }
  };

  const exportDisabled = exporting || !pathCount || (pageExport && !pagePaths.length);
  const raw = (row: JsonBasicPath) => row.synthetic ? analyzedInput : analyzedInput.slice(row.start, row.end);
  const copyValue = (row: JsonBasicPath) => void copyText(jsonPathValue(analyzedInput, row, parsed?.ok ? parsed.minified : undefined));
  const downloadValue = (row: JsonBasicPath) => downloadTextFile(`json-value-${row.start}.json`,
    row.synthetic && parsed?.ok ? parsed.minified : raw(row), "application/json;charset=utf-8");
  const download = () => {
    const extension = mode === "jsonl" ? "jsonl" : mode === "escape" || mode === "unescape" ? "txt" : "json";
    const mime = extension === "json" ? "application/json" : extension === "jsonl" ? "application/x-ndjson" : "text/plain";
    downloadTextFile(`json-output-${Date.now()}.${extension}`, output, mime + ";charset=utf-8");
  };

  return (
    <div className={`tool-grid json-workbench json-simple-workbench ${analyzedInput ? "has-json" : "empty-json"}`}>
      <div className="tool-panel wide-panel json-simple-editor-panel">
        <ToolPanelHeader title={t.json} actions={<>
          <AButton variant="outlined" onClick={() => fileInput.current?.click()}>{t.jsonOpenFile}</AButton>
          <AButton variant="filled" disabled={!canProcess} onClick={() => start(input)}>{t.process_json}</AButton>
          {analyzing && <AButton variant="text" onClick={() => { setAnalyzedInput(""); setFinished(null); }}>{t.json_cancel_processing}</AButton>}
          <AButton variant="text" disabled={!input && !analyzedInput} onClick={() => changeInput("")}>{t.clear}</AButton>
        </>} />
        <input ref={fileInput} type="file" aria-hidden="true" tabIndex={-1} accept=".json,.jsonl,.ndjson,text/*,application/json"
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void openFile(file); }} />
        <ASegmentedGroup className="json-simple-modes" value={mode} selects="single" aria-label={t.json_operation}>
          <ASegmentedButton value="format" onClick={() => setMode("format")}>{t.formatJson}</ASegmentedButton>
          <ASegmentedButton value="minify" onClick={() => setMode("minify")}>{t.minifyJson}</ASegmentedButton>
          <ASegmentedButton value="jsonl" onClick={() => setMode("jsonl")}>JSONL</ASegmentedButton>
          <ASegmentedButton value="escape" onClick={() => setMode("escape")}>{t.escapeString}</ASegmentedButton>
          <ASegmentedButton value="unescape" onClick={() => setMode("unescape")}>{t.unescapeString}</ASegmentedButton>
        </ASegmentedGroup>
        {analyzing && <p className="inline-note json-editor-status" role="status">{t.processing_json}</p>}
        {displayError && <ErrorNotice message={displayError} />}
        {document && document.duplicateCount > 0 && <p className="inline-note json-duplicate-warning" role="status">
          {t.json_duplicate_keys.replace("{count}", String(document.duplicateCount))}
        </p>}
        {prettyUnavailable && <ErrorNotice message={t.json_pretty_too_large} />}
        <div className="json-editor-panes">
          <div className="text-panel json-simple-text-panel">
            <div className="text-panel-title">
              <span className="editor-shortcut-label"><strong>{t.inputText}</strong><kbd aria-hidden="true">Ctrl / ⌘ + Enter</kbd></span>
              <div className="mini-actions">
                <SampleButton toolId="json" english={english} onLoad={text => { setInput(text); start(text); }} />
                <AButton variant="text" disabled={!input} onClick={() => void copyText(input)}>{t.copyInput}</AButton>
                {sourceOffset != null && <AButton variant="text" onClick={returnToPath}>{t.json_back_to_path}</AButton>}
              </div>
            </div>
            <AutoTextarea ref={editor} className="json-simple-textarea" aria-label={t.json_input} value={input}
              aria-keyshortcuts={sourceOffset === null ? undefined : "Escape"}
              onRun={() => { if (canProcess && !analyzing) start(input); }}
              onKeyDown={event => {
                if (event.key !== "Escape" || sourceOffset === null || event.defaultPrevented || event.nativeEvent.isComposing
                  || event.nativeEvent.keyCode === 229 || event.altKey || event.shiftKey || event.ctrlKey || event.metaKey) return;
                event.preventDefault();
                event.stopPropagation();
                returnToPath();
              }}
              onChange={event => changeInput(event.currentTarget.value)} placeholder={t.textPlaceholder} />
          </div>
          <div className="text-panel json-simple-text-panel">
            <div className="text-panel-title">
              <strong>{t.outputText}</strong>
              <div className="mini-actions">
                {parsed?.ok && mode !== "unescape" && <span className="status-pill">{parsed.kind}</span>}
                <AButton variant="text" disabled={!output} onClick={() => void copyText(output)}>{t.copyOutput}</AButton>
                <AButton variant="text" disabled={!outputReady} onClick={download}>{t.download}</AButton>
                {parsed?.ok && <AButton variant="text" aria-controls={pathPanelId} onClick={focusPathBrowser}>{t.jsonPaths}</AButton>}
              </div>
            </div>
            <div className="json-editor-output-content">
              <AutoTextarea className="json-simple-textarea" aria-label={t.json_output} value={output.slice(0, maxOutputPreview)} readOnly />
              {output.length > maxOutputPreview && <p className="inline-note json-editor-status" role="status">{t.json_output_preview}</p>}
            </div>
          </div>
        </div>
      </div>

      {parsed?.ok && document && <div id={pathPanelId} className="tool-panel wide-panel json-simple-path-panel">
        <ToolPanelHeader title={t.jsonPaths}
          subtitle={pathSummary}
          actions={<>
            {pathReturnPoints.length > 0 && <AButton variant="text" onClick={returnToPathResults}>{t.json_back_to_path_results}</AButton>}
            {pageCount > 1 && <ASelect className="json-export-scope" aria-label={t.json_export_scope}
              value={exportScope} disabled={exporting} popupMatchSelectWidth={180} onChange={(value: "all" | "page") => {
                patchReview({ exportScope: value });
                resetExport();
              }} options={[{ value: "all", label: t.json_export_all }, { value: "page", label: t.json_export_page }]} />}
            <AButton variant="outlined" disabled={exportDisabled} onClick={() => void savePaths("csv")}>{t.exportPathsCsv}</AButton>
            <AButton variant="text" disabled={exportDisabled} onClick={() => void savePaths("json")}>{t.exportJson}</AButton>
          </>} />
        {(exporting || exportStatus === "cancelled") && <div className="action-row json-export-feedback">
          <span ref={exportFeedback} role="status" tabIndex={-1}>{exporting ? t.json_preparing_export : t.results_export_stopped}</span>
          {exporting && <AButton variant="text" onClick={() => {
            cancelExport();
            exportFeedback.current?.focus({ preventScroll: true });
          }}>{t.json_cancel_export}</AButton>}
        </div>}
        {exportError && <ErrorNotice message={exportError.error} />}
        <div className="json-simple-filter-row">
          <ATextField ref={pathSearch} type="search" clearable className="app-filter-input json-path-search"
            aria-label={matchMode === "exact" ? t.json_exact_path : t.filter_json_paths_or_values}
            aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigatePathSearch}
            aria-invalid={invalidExactPath} value={filter} onChange={(event) => resetPathSelection({ filter: event.currentTarget.value })}
            placeholder={matchMode === "exact" ? '$.items[0].name' : t.filter_path_or_value} />
          <ASelect className="json-path-match-mode" aria-label={t.json_path_search_mode}
            value={matchMode} popupMatchSelectWidth onChange={(value: JsonPathMatchMode) => resetPathSelection({ matchMode: value })}
            options={[{ value: "text", label: t.json_path_text_search }, { value: "exact", label: t.json_exact_path }]} />
          <ASelect className="json-path-value-type" aria-label={t.json_value_type} value={typeFilter} popupMatchSelectWidth
            onChange={(value: JsonValueType | "") => resetPathSelection({ typeFilter: value })}
            options={[{ value: "", label: t.jsonTypeAll }, ...pathTypes]} />
        </div>
        {invalidExactPath && <ErrorNotice message={t.json_path_syntax} />}
        {searching && <p className="inline-note" role="status">{t.json_searching_document}</p>}
        {searchError && <ErrorNotice message={searchError} />}
        <PagedResults t={t} label={t.jsonPaths} page={page} pageSize={pageSize} total={pathCount} scope={pathQuery}
          onPageChange={goToPage} className="json-path-pagination">
          {loadingWindow && <div className="empty-state json-window-status" role="status">{t.json_loading_page}</div>}
          {windowError && <ErrorNotice message={windowError}>
            <AButton variant="outlined" onClick={() => setWindowFinished(null)}>{t.json_retry_page}</AButton>
          </ErrorNotice>}
          {pagePaths.length ? <ul ref={pathList} className="json-simple-path-scroll json-path-list" role="list" data-report-output>
            {pagePaths.map((row, index) => {
              const isSelected = selected === row;
              const rawValue = isSelected ? raw(row) : "";
              return <li key={rowId(row)}>
                <button type="button" className="json-path-select" data-json-source-offset={rowId(row)} aria-expanded={isSelected}
                  aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, pageStart + index)}
                  onClick={() => patchReview({ selectedOffset: isSelected ? null : rowId(row) })}>
                  <code>{row.path}</code>
                  <span className="json-path-meta">{row.type}{row.occurrence != null && <> · {t.json_key_occurrence.replace("{index}", String(row.occurrence))}</>}</span>
                  <code className="json-path-value">{row.value || '""'}</code>
                </button>
                {isSelected && <div className="json-simple-selected">
                  <InfoTable rows={[[t.jsonPath, row.path], [t.jsonType, row.type], [t.json_source_span, `[${row.start}, ${row.end})`]]} />
                  <div className="action-row">
                    <AButton variant="text" onClick={() => locate(row)}>{t.json_locate_source}</AButton>
                    {!row.pathTruncated && <AButton variant="text" onClick={() => void copyText(row.path)}>{t.json_copy_path}</AButton>}
                    {!row.pathTruncated && (matchMode !== "exact" || query !== row.path) && <AButton variant="text" className="json-find-this-path"
                      onClick={() => findThisPath(row)}>{t.json_find_this_path}</AButton>}
                    <AButton variant="text" disabled={rawValue === '""'} onClick={() => copyValue(row)}>{t.json_copy_value}</AButton>
                    <AButton variant="text" onClick={() => void copyText(rawValue)}>{row.synthetic ? t.json_copy_raw_records : t.json_copy_raw}</AButton>
                    <AButton variant="text" onClick={() => downloadValue(row)}>{t.json_download_value}</AButton>
                  </div>
                  {row.pathTruncated && <p className="inline-note">{t.json_path_truncated}</p>}
                  <pre>{rawValue.slice(0, maxValuePreview)}</pre>
                  {rawValue.length > maxValuePreview && <p className="inline-note">{t.json_value_preview}</p>}
                </div>}
              </li>;
            })}
          </ul> : !pathCount && !searching && !searchError && !invalidExactPath && <div className="empty-state">{t.no_matching_entries}</div>}
        </PagedResults>
      </div>}
    </div>
  );
}
