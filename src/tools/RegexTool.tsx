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
import { ErrorNotice } from "../components/AnalysisNotice";
import { forgetWorkspaceReview, useWorkspaceReview } from "../app/useWorkspaceReview";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { SampleButton } from "../components/SampleButton";
import { AButton, ASelect, ATextField, InfoTable, ToolPanelHeader } from "../components/ui";
import { MAX_REGEX_RESULTS, MAX_REGEX_SOURCE_CHARS, regexFailure, regexMatchValue, type RegexAnalysis, type RegexExportFormat, type RegexExportResult, type RegexMatch, type RegexMatchLocation } from "../features/regex/analyzer";
import type { RegexSource, RegexWorkerRequest } from "../features/regex/regex.worker";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { decodeTextWithBom } from "../utils/textEncoding";
import { downloadBlob, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

const presets = [
  { label: "Email", pattern: "\\b[A-Z0-9._%+-]+@[A-Z0-9.-]+\\.[A-Z]{2,}\\b", flags: "gi" },
  { label: "URL", pattern: "\\bhttps?:\\/\\/[^\\s\"'<>]+", flags: "gi" },
  { label: "IPv4", pattern: "\\b(?:(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\.){3}(?:25[0-5]|2[0-4]\\d|1?\\d?\\d)\\b", flags: "g" },
  { label: "Domain", pattern: "\\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]{2,}\\b", flags: "gi" },
  { label: "Hash", pattern: "\\b(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})\\b", flags: "gi" },
  { label: "CVE", pattern: "\\bCVE-\\d{4}-\\d{4,7}\\b", flags: "gi" },
  { label: "Key=Value", pattern: "(?:^|[&\\s])([^=&\\s]+)=([^&\\s]+)", flags: "g" },
  { label: "Header", pattern: "^([A-Za-z0-9-]+):\\s*(.+)$", flags: "gim" }
];


const maxFileBytes = 16 * 1024 * 1024;
const pageSize = 50;
const outputPreviewLimit = 256 * 1024;
const captureRowsLimit = 100;
const noMatches: RegexMatch[] = [];
const createRegexWorker = () => new Worker(new URL("../features/regex/regex.worker.ts", import.meta.url), { type: "module" });
type RegexWindow = Pick<RegexAnalysis, "matches" | "error">;
type MatchCopy = { kind: "copied" } | { kind: "copy-ready"; text: string; reason: "background" | "denied" };
type MatchJumpStatus = { kind: "running" | "range" | "error" } | { kind: "filtered"; order: number };
type RegexReview = { filter: string; page: number; selectedOrder: number | null; exportScope: "all" | "page" };
const initialReview: RegexReview = { filter: "", page: 0, selectedOrder: null, exportScope: "all" };

function isRegexReview(value: unknown): value is RegexReview {
  if (!value || typeof value !== "object") return false;
  const { filter, page, selectedOrder, exportScope } = value as Partial<RegexReview>;
  return typeof filter === "string" && typeof page === "number" && Number.isSafeInteger(page) && page >= 0
    && (selectedOrder === null || typeof selectedOrder === "number" && Number.isSafeInteger(selectedOrder) && selectedOrder > 0)
    && (exportScope === "all" || exportScope === "page");
}

function printable(text: string | null, t: Translation) {
  if (text === null) return t.regex_capture_unmatched;
  return text.trim() ? text : JSON.stringify(text);
}

function RegexMatchDetails({ match, source, t, locate }: {
  match: RegexMatch; source: string; t: Translation; locate: (start: number, end: number) => void;
}) {
  const captures = [
    ...match.groups.map((value, index) => ({ name: "$" + (index + 1), value, range: match.groupRanges?.[index] })),
    ...Object.entries(match.namedGroups).map(([name, value]) => ({ name: "$<" + name + ">", value, range: match.namedGroupRanges?.[name] }))
  ];
  const value = regexMatchValue(match, source);
  const before = source.slice(Math.max(0, match.index - 80), match.index);
  const after = source.slice(match.end, match.end + 80);
  return <div className="regex-inline-detail">
    <InfoTable rows={[
      [t.iocLine, String(match.line)], [t.regex_column, String(match.column)], [t.range, `[${match.index}, ${match.end})`],
      [t.stringLength, String(match.length)]
    ]} />
    <div className="action-row">
      <AButton variant="outlined" disabled={!value} onClick={() => void copyText(value)}>{t.copy}</AButton>
      <AButton variant="text" onClick={() => locate(match.index, match.end)}>{t.regexShowSource}</AButton>
    </div>
    <div className="regex-simple-context">
      <strong>{t.regexContext}</strong>
      <pre>{before}<mark aria-label={!match.length ? t.regex_empty_match : undefined}>{match.length ? match.value : "│"}</mark>{after}</pre>
    </div>
    {captures.length > 0 && <>
      <strong>{t.groups}</strong>
      {captures.length > captureRowsLimit && <p className="inline-note">{t.regex_capture_rows_limit}</p>}
      {match.capturesTruncated && <p className="inline-note">{t.regex_capture_preview}</p>}
      <ul className="regex-captures" role="list">
        {captures.slice(0, captureRowsLimit).map((capture) => {
          const range = capture.range;
          return <li key={capture.name}>
            <code>{capture.name}</code>
            <code>{printable(capture.value, t)}</code>
            {range && <div className="action-row">
              <AButton variant="text" aria-label={t.regex_locate_capture.replace("{name}", capture.name)}
                onClick={() => locate(range[0], range[1])}>{t.regex_locate}</AButton>
              <AButton variant="text" aria-label={t.regex_copy_capture.replace("{name}", capture.name)} disabled={range[0] === range[1]}
                onClick={() => void copyText(source.slice(range[0], range[1]))}>{t.copy}</AButton>
            </div>}
          </li>;
        })}
      </ul>
    </>}
  </div>;
}

export function RegexTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [pattern, setPattern] = useStoredState("regex.pattern.v3", "");
  const [flags, setFlags] = useStoredState("regex.flags.v3", "gi");
  const [source, setSource] = useStoredState("regex.source.v3", "");
  const [replacement, setReplacement] = useStoredState("regex.replacement", "[REDACTED]");
  const [sourceOrder, setSourceOrder] = React.useState<number | null>(null);
  const [matchNumber, setMatchNumber] = React.useState("");
  const [matchJumpStatus, setMatchJumpStatus] = React.useState<MatchJumpStatus | null>(null);
  const [matchToReveal, setMatchToReveal] = React.useState<number | null>(null);
  const { status: exportStatus, error: exportError, run: runExport, commit: commitExport, reset: resetExport, cancel: cancelExport } =
    useToolRuntime("regex", active, { background: true });
  const [matchCopy, setMatchCopy] = React.useState<MatchCopy | null>(null);
  const activeRef = React.useRef(active);
  activeRef.current = active;
  const matchJumpRun = React.useRef<AbortController | null>(null);
  const matchJumpStatusId = React.useId();
  const [preset, setPreset] = React.useState("");
  const [fileError, setFileError] = React.useState("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sourceRef = React.useRef<HTMLTextAreaElement | null>(null);
  const filterInput = React.useRef<InputRef>(null);
  const exportFeedback = React.useRef<HTMLSpanElement>(null);
  const fileRequest = React.useRef(0);
  const sourceTooLarge = source.length > MAX_REGEX_SOURCE_CHARS;
  const scope = React.useMemo<RegexSource>(() => ({ pattern, flags, source }), [pattern, flags, source]);
  const request = React.useMemo<Extract<RegexWorkerRequest, { replacement: string }>>(() => ({ ...scope, mode: "analyze", replacement }), [scope, replacement]);
  const [paused, setPaused] = React.useState<RegexWorkerRequest | null>(null);
  const [completed, setCompleted] = React.useState<{
    scope: RegexSource; request: RegexWorkerRequest; matches: RegexAnalysis; output: RegexAnalysis;
  } | null>(null);
  const matchResult = completed?.scope === scope ? completed.matches : null;
  const [{ filter, page, selectedOrder, exportScope }, patchReview] =
    useWorkspaceReview("regex", matchResult?.reviewSignature ?? null, initialReview, isRegexReview);
  const replacementResult = completed?.request === request ? completed.output : null;
  const analyzing = active && Boolean(pattern) && !sourceTooLarge && !replacementResult && paused !== request;
  const scanning = analyzing && !matchResult;

  React.useEffect(() => {
    if (!active) fileRequest.current += 1;
    if (!analyzing) return;
    const controller = new AbortController();
    const finish = (result: RegexAnalysis) => {
      if (!controller.signal.aborted) setCompleted({ scope, request, matches: matchResult ?? result, output: result });
    };
    const timer = window.setTimeout(() => {
      void runWorkerTask<RegexWorkerRequest, RegexAnalysis>({
        createWorker: createRegexWorker,
        request: matchResult ? { ...request, mode: "replace" } : request,
        signal: controller.signal, timeoutMs: 5_000
      }).then(finish).catch((error) => finish(regexFailure(error instanceof Error ? error.message : String(error))));
    }, 90);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [active, analyzing, matchResult, request, scope]);

  const query = filter.trim().toLowerCase();
  const filterRequest = React.useMemo<RegexWorkerRequest | null>(() => matchResult && !matchResult.error && query
    ? { ...scope, mode: "filter", query } : null, [matchResult, query, scope]);
  const [filterPaused, setFilterPaused] = React.useState<RegexWorkerRequest | null>(null);
  const [filterCompleted, setFilterCompleted] = React.useState<{ request: RegexWorkerRequest; result: RegexAnalysis } | null>(null);
  const filterResult = filterCompleted?.request === filterRequest ? filterCompleted.result : null;
  const isFilterPaused = filterRequest !== null && filterPaused === filterRequest;
  const filtering = active && Boolean(filterRequest) && !filterResult && !isFilterPaused;
  React.useEffect(() => {
    if (!filtering || !filterRequest) return;
    const controller = new AbortController();
    const finish = (result: RegexAnalysis) => {
      if (!controller.signal.aborted) setFilterCompleted({ request: filterRequest, result });
    };
    const timer = window.setTimeout(() => {
      void runWorkerTask<RegexWorkerRequest, RegexAnalysis>({
        createWorker: createRegexWorker, request: filterRequest, signal: controller.signal, timeoutMs: 5_000
      }).then(finish).catch((error) => finish(regexFailure(error instanceof Error ? error.message : String(error))));
    }, 120);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [filtering, filterRequest]);

  const error = sourceTooLarge ? t.source_text_is_limited_to_16_mib : matchResult?.error;
  const hasInput = Boolean(pattern || source);
  const activeResult = query ? filterResult : matchResult;
  const matchCount = activeResult?.matchingCount ?? 0;
  const pageCount = Math.max(1, Math.ceil(matchCount / pageSize));
  const currentPage = Math.min(page, pageCount - 1);
  const pageStart = currentPage * pageSize;
  const pageEnd = Math.min(pageStart + pageSize, matchCount);
  const windowStart = Math.floor(pageStart / MAX_REGEX_RESULTS) * MAX_REGEX_RESULTS;
  const [cachedWindow, setCachedWindow] = React.useState<{ scope: RegexSource; query: string; start: number; result: RegexWindow } | null>(null);
  const windowResult = cachedWindow?.scope === scope && cachedWindow.query === query && cachedWindow.start === windowStart
    ? cachedWindow.result : null;
  const loadingWindow = active && windowStart > 0 && !windowResult;
  const windowRows = (windowStart ? windowResult?.matches : activeResult?.matches) ?? noMatches;
  const pageRows = windowRows.slice(pageStart - windowStart, pageEnd - windowStart);
  const { viewport: resultList, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page: currentPage, pageSize, rows: pageRows, total: matchCount, rowOrder: activeResult,
    selector: ".regex-match-select", onPageChange: goToPage,
  });
  const pageScopedExport = exportScope === "page" && pageCount > 1;
  const exporting = exportStatus === "running";
  const canSaveOutput = !!replacementResult && !replacementResult.error && !replacementResult.replacementLimited;
  const replacementText = canSaveOutput ? replacementResult.replaced : "";
  const matchesStatus = activeResult && !activeResult.error
    ? (query ? t.regex_filtered_count : t.regex_result_count)
      .replace("{matches}", String(matchCount)).replace("{total}", String(activeResult.totalMatches))
    : undefined;

  React.useEffect(() => {
    if (!loadingWindow) return;
    const controller = new AbortController();
    const finish = (result: RegexWindow) => {
      if (!controller.signal.aborted) setCachedWindow({ scope, query, start: windowStart, result });
    };
    void runWorkerTask<RegexWorkerRequest, RegexWindow>({
      createWorker: createRegexWorker, request: { ...scope, mode: "window", query, offset: windowStart },
      signal: controller.signal, timeoutMs: 5_000,
    }).then(finish).catch((failure) => finish(regexFailure(failure instanceof Error ? failure.message : String(failure))));
    return () => controller.abort();
  }, [loadingWindow, query, scope, windowStart]);

  const clearExport = React.useCallback(() => {
    resetExport();
    setMatchCopy(null);
  }, [resetExport]);
  React.useLayoutEffect(() => {
    clearExport();
  }, [scope, query, clearExport]);

  const cancelMatchJump = React.useCallback(() => {
    matchJumpRun.current?.abort();
    matchJumpRun.current = null;
  }, []);
  React.useLayoutEffect(() => {
    setMatchJumpStatus(null);
    return cancelMatchJump;
  }, [active, cancelMatchJump, query, scope]);
  React.useLayoutEffect(() => {
    if (!active || matchToReveal === null) return;
    const row = resultList.current?.querySelector<HTMLButtonElement>(`[data-regex-match-order="${matchToReveal}"]`);
    if (!row) return;
    row.scrollIntoView({ block: "center", inline: "nearest" });
    row.focus({ preventScroll: true });
    setMatchToReveal(null);
  }, [active, currentPage, matchToReveal, resultList, windowRows]);

  const resetList = (filterChange: Partial<Pick<RegexReview, "filter" | "exportScope">> = {}) => {
    cancelMatchJump();
    setMatchJumpStatus(null);
    setMatchToReveal(null);
    patchReview({ ...filterChange, page: 0, selectedOrder: null });
    setSourceOrder(null);
    setCachedWindow(null);
  };
  const setSourceText = (value: string, clearFilter = false) => {
    forgetWorkspaceReview("regex");
    fileRequest.current += 1;
    setSource(value);
    setFileError("");
    resetList(clearFilter ? { filter: "" } : {});
  };
  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const loadId = ++fileRequest.current;
    if (file.size > maxFileBytes) {
      setFileError(t.the_file_exceeds_the_16_mib_limit);
      return;
    }
    try {
      const value = decodeTextWithBom(new Uint8Array(await file.arrayBuffer()));
      if (fileRequest.current !== loadId) return;
      setSourceText(value, true);
    } catch (error) {
      if (fileRequest.current === loadId) setFileError(error instanceof Error ? error.message : String(error));
    }
  };
  const applyPreset = (value: string) => {
    setPreset(value);
    const item = presets.find((candidate) => candidate.label === value);
    if (!item) return;
    forgetWorkspaceReview("regex");
    setPattern(item.pattern);
    setFlags(item.flags);
    resetList();
  };
  const clear = () => {
    setSourceText("", true);
    setPattern("");
    setPreset("");
    patchReview({ exportScope: "all" });
    setPaused(null);
    setCompleted(null);
    setFilterPaused(null);
    setFilterCompleted(null);
  };
  const locate = (order: number, start: number, end: number) => {
    const editor = sourceRef.current;
    if (!editor) return;
    setSourceOrder(order);
    const displayOffset = (offset: number) => source.length === editor.value.length
      ? offset : offset - (source.slice(0, offset).match(/\r\n/g)?.length ?? 0);
    if (source.length <= outputPreviewLimit) revealTextareaSelection(editor, displayOffset(start), displayOffset(end));
    else {
      editor.focus();
      editor.setSelectionRange(displayOffset(start), displayOffset(end));
    }
  };
  const focusMatches = () => {
    filterInput.current?.input?.scrollIntoView({ block: "center", inline: "nearest" });
    filterInput.current?.focus({ preventScroll: true });
  };
  const returnToMatch = () => {
    const button = resultList.current?.querySelector<HTMLButtonElement>(`[data-regex-match-order="${sourceOrder}"]`);
    if (button) {
      button.scrollIntoView({ block: "center", inline: "nearest" });
      button.focus({ preventScroll: true });
    } else focusMatches();
    setSourceOrder(null);
  };
  function goToPage(next: number) {
    if (!Number.isInteger(next) || next < 0 || next >= pageCount) return;
    if (next === currentPage) return;
    cancelMatchJump();
    setMatchJumpStatus(null);
    setMatchToReveal(null);
    if (pageScopedExport) clearExport();
    patchReview({ page: next, selectedOrder: null });
    setSourceOrder(null);
  }
  const selectMatch = (order: number | null) => {
    cancelMatchJump();
    setMatchJumpStatus(null);
    setMatchToReveal(null);
    patchReview({ selectedOrder: order });
  };
  const navigateMatchSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && matchCount === 1;
    if ((!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const row = resultList.current?.querySelector<HTMLButtonElement>(".regex-match-select");
    if (!row) return;
    event.preventDefault();
    row.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    row.focus({ preventScroll: true });
    const match = pageRows[0];
    if (inspect && match && match.order !== selectedOrder) selectMatch(match.order);
  };
  const showMatch = (order: number, position: number, clearFilter = false) => {
    const targetPage = Math.floor(position / pageSize);
    if (pageScopedExport && targetPage !== currentPage) clearExport();
    patchReview({ ...(clearFilter ? { filter: "" } : {}), page: targetPage, selectedOrder: order });
    setSourceOrder(null);
    setMatchJumpStatus(null);
    setMatchToReveal(order);
  };
  const jumpToMatch = async (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    if (!matchResult || !activeResult || activeResult.error || matchJumpRun.current) return;
    const number = /^#?(\d+)$/.exec(matchNumber.normalize("NFKC").trim())?.[1];
    const order = Number(number);
    if (!Number.isSafeInteger(order) || order < 1 || order > matchResult.totalMatches) {
      setMatchJumpStatus({ kind: "range" });
      return;
    }
    const cached = windowRows.findIndex(match => match.order === order);
    const initial = cached >= 0 ? windowStart + cached : activeResult.matches.findIndex(match => match.order === order);
    if (!query || initial >= 0) {
      showMatch(order, query ? initial : order - 1);
      return;
    }
    if (activeResult.matches.length === matchCount) {
      setMatchJumpStatus({ kind: "filtered", order });
      return;
    }
    const controller = new AbortController();
    matchJumpRun.current = controller;
    setMatchJumpStatus({ kind: "running" });
    try {
      const result = await runWorkerTask<RegexWorkerRequest, RegexMatchLocation>({
        createWorker: createRegexWorker, request: { ...scope, mode: "locate", query, order },
        signal: controller.signal, timeoutMs: 5_000,
      });
      if (controller.signal.aborted) return;
      if (result.error) setMatchJumpStatus({ kind: "error" });
      else if (result.position === null) setMatchJumpStatus({ kind: "filtered", order });
      else showMatch(order, result.position);
    } catch {
      if (!controller.signal.aborted) setMatchJumpStatus({ kind: "error" });
    } finally {
      if (matchJumpRun.current === controller) matchJumpRun.current = null;
    }
  };
  const exportMatches = async (format: RegexExportFormat) => {
    if (!active || exporting || !matchCount) return;
    setMatchCopy(null);
    let requestId = 0;
    try {
      const result = await runExport<MatchCopy | { kind: "file"; blob: Blob }>(async ({ requestId: id, signal }) => {
        requestId = id;
        const result = await runWorkerTask<RegexWorkerRequest, RegexExportResult>({
          createWorker: createRegexWorker,
          request: { ...scope, mode: "export", query, format,
            ...(pageScopedExport ? { offset: pageStart, limit: pageEnd - pageStart } : {}) },
          signal, timeoutMs: 30_000,
        });
        signal.throwIfAborted();
        if (result.error) throw new Error(result.error === "REGEX_EXPORT_LIMIT" ? t.regex_export_limit : result.error);
        if (result.count !== (pageScopedExport ? pageEnd - pageStart : matchCount)) throw new Error(t.regex_export_error);
        if (format === "text") {
          const text = result.text ?? "";
          if (!activeRef.current) return { kind: "copy-ready", text, reason: "background" };
          const copied = await copyText(text, { feedback: false });
          return copied ? { kind: "copied" } : { kind: "copy-ready", text, reason: "denied" };
        }
        if (!result.blob) throw new Error(t.regex_export_error);
        return { kind: "file", blob: result.blob };
      });
      commitExport(requestId, () => {
        if (result.kind === "file") {
          const suffix = pageScopedExport ? `-page-${currentPage + 1}` : "";
          downloadBlob(`regex-matches${suffix}-${Date.now()}.${format}`, result.blob);
        } else setMatchCopy(result);
      });
    } catch {
      // The runtime reports failures and cancellations.
    }
  };
  const exportDisabled = exporting || !matchCount || (pageScopedExport && !pageRows.length);
  const copyHasText = pageScopedExport
    ? pageRows.length > 1 || Boolean(pageRows[0]?.length)
    : matchCount > 1 || Boolean(activeResult?.matches[0]?.length);

  return (
    <div className={`tool-grid regex-workbench regex-simple-workbench ${hasInput ? "has-regex" : "empty-regex"}`}>
      <div className="tool-panel wide-panel regex-simple-source-panel">
        <ToolPanelHeader title={t.regex} actions={<>
          <SampleButton toolId="regex" english={t.waiting === "Waiting"} onLoad={(text) => { setSourceText(text); applyPreset("URL"); }} />
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.uploadRegexText}</AButton>
          {sourceOrder != null ? <AButton variant="outlined" onClick={returnToMatch}>{t.regex_back_to_match}</AButton>
            : matchResult && !matchResult.error && <AButton variant="text" onClick={focusMatches}>{t.matches}</AButton>}
          {analyzing && <AButton variant="text" onClick={() => setPaused(request)}>{t.regex_cancel_match}</AButton>}
          {paused === request && <AButton variant="outlined" onClick={() => setPaused(null)}>{t.regex_resume_match}</AButton>}
          <AButton variant="text" disabled={!hasInput} onClick={clear}>{t.clear}</AButton>
        </>} />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".log,.txt,.csv,.json,.xml,.html,text/*,application/json"
          onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div className="regex-simple-controls">
          <label className="stack-label regex-pattern-field">{t.pattern}<input className="text-input full-input" value={pattern}
            onChange={(event) => { forgetWorkspaceReview("regex"); setPattern(event.currentTarget.value); setPreset(""); resetList(); }} placeholder={t.regular_expression} /></label>
          <label className="stack-label regex-flags-field">{t.flags}<input className="text-input full-input" value={flags}
            onChange={(event) => { forgetWorkspaceReview("regex"); setFlags(event.currentTarget.value); setPreset(""); resetList(); }} placeholder="gim" /></label>
          <label className="stack-label">{t.regexExamples}<ASelect aria-label={t.regexExamples} value={preset} popupMatchSelectWidth
            onChange={(value) => applyPreset(String(value))}
            options={[{ value: "", label: t.choose_preset }, ...presets.map((item) => ({ value: item.label, label: item.label }))]} /></label>
        </div>
        <label className="stack-label">{t.source_text}<AutoTextarea ref={sourceRef} className="single-textarea regex-simple-source" value={source}
          aria-keyshortcuts={sourceOrder === null ? undefined : "Escape"} onKeyDown={event => {
            if (sourceOrder === null || event.key !== "Escape" || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
              || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
            event.preventDefault();
            event.stopPropagation();
            returnToMatch();
          }}
          onChange={(event) => setSourceText(event.currentTarget.value)} placeholder={t.textPlaceholder} /></label>
        {fileError && <ErrorNotice message={fileError} />}
        {error && <ErrorNotice message={error} />}
        {scanning && <div className="empty-state" role="status">{t.matching}</div>}
      </div>

      {hasInput && <div className="tool-panel wide-panel regex-simple-results-panel">
        <ToolPanelHeader title={t.matches}
          subtitle={matchesStatus && <span role="status">{matchesStatus}</span>}
          actions={<>
            {pageCount > 1 && <ASelect className="regex-export-scope" aria-label={t.regex_export_scope}
              value={exportScope} disabled={exporting} popupMatchSelectWidth={180} onChange={(value: RegexReview["exportScope"]) => {
                patchReview({ exportScope: value });
                clearExport();
              }} options={[{ value: "all", label: t.regex_export_all }, { value: "page", label: t.regex_export_page }]} />}
            <AButton variant="outlined" disabled={exportDisabled || !copyHasText}
              onClick={() => void exportMatches("text")}>{t.copy_matches}</AButton>
            <AButton variant="outlined" disabled={exportDisabled}
              onClick={() => void exportMatches("csv")}>{t.exportMatchesCsv}</AButton>
            <AButton variant="text" disabled={exportDisabled}
              onClick={() => void exportMatches("json")}>{t.exportJson}</AButton>
          </>} />
        {(exporting || exportStatus === "cancelled") && <div className="action-row regex-export-feedback">
          <span ref={exportFeedback} role="status" tabIndex={-1}>{exporting ? t.regex_preparing_export : t.results_export_stopped}</span>
          {exporting && <AButton variant="text" onClick={() => {
            cancelExport();
            exportFeedback.current?.focus({ preventScroll: true });
          }}>{t.regex_cancel_export}</AButton>}
        </div>}
        {exportError && <ErrorNotice message={exportError.error} />}
        {matchCopy?.kind === "copied" && <p className="inline-note" role="status">{t.regex_matches_copied}</p>}
        {matchCopy?.kind === "copy-ready" && <div className="action-row regex-export-feedback">
          <span role="status">{matchCopy.reason === "background" ? t.regex_copy_prepared : t.regex_clipboard_retry_hint}</span>
          <AButton variant="outlined" onClick={() => {
            void copyText(matchCopy.text).then((copied) => {
              setMatchCopy(state => state !== matchCopy ? state : copied ? { kind: "copied" } : { ...matchCopy, reason: "denied" });
            });
          }}>{matchCopy.reason === "background" ? t.copy : t.regex_retry_copy}</AButton>
          <AButton variant="text" onClick={() => downloadTextFile("regex-matches.txt", matchCopy.text, "text/plain;charset=utf-8")}>{t.download}</AButton>
        </div>}
        <div className="regex-query-toolbar">
          <ATextField ref={filterInput} type="search" clearable className="app-filter-input regex-filter-field"
            classNames={{ input: "regex-simple-filter" }} aria-label={t.filter_regex_matches} value={filter}
            aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateMatchSearch}
            onChange={event => resetList({ filter: event.currentTarget.value })} placeholder={t.filter_matches} />
          {!!matchResult?.totalMatches && !error && <div className="regex-match-jump">
            <form className="button-row compact-buttons" onSubmit={event => void jumpToMatch(event)}>
              <input className="text-input" inputMode="numeric" autoComplete="off" maxLength={20} value={matchNumber}
                aria-label={t.regex_match_number} aria-invalid={matchJumpStatus?.kind === "range"}
                aria-describedby={matchJumpStatus ? matchJumpStatusId : undefined} placeholder={t.regex_match_number}
                onChange={event => { setMatchNumber(event.currentTarget.value); cancelMatchJump(); setMatchJumpStatus(null); }} />
              <AButton variant="outlined" htmlType="submit" disabled={!activeResult || Boolean(activeResult.error) || matchJumpStatus?.kind === "running" || !matchNumber.trim()}>
                {t.regex_go_to_match}
              </AButton>
            </form>
            {matchJumpStatus?.kind === "range" && <p className="analysis-text-warn" id={matchJumpStatusId} role="alert">
              {t.regex_match_number_range.replace("{count}", matchResult.totalMatches.toLocaleString())}
            </p>}
            {matchJumpStatus?.kind === "error" && <p className="analysis-text-warn" id={matchJumpStatusId} role="alert">{t.regex_match_jump_error}</p>}
            {matchJumpStatus?.kind === "running" && <div className="button-row compact-buttons">
              <span id={matchJumpStatusId} role="status">{t.regex_match_jump_working}</span>
              <AButton variant="text" onClick={() => { cancelMatchJump(); setMatchJumpStatus(null); }}>{t.cancelEdit}</AButton>
            </div>}
            {matchJumpStatus?.kind === "filtered" && <div className="button-row compact-buttons">
              <span id={matchJumpStatusId} role="status">{t.regex_match_filtered_out.replace("{order}", String(matchJumpStatus.order))}</span>
              <AButton variant="text" onClick={() => showMatch(matchJumpStatus.order, matchJumpStatus.order - 1, true)}>{t.regex_match_clear_and_jump}</AButton>
            </div>}
          </div>}
        </div>
        {filtering && <div className="button-row compact-buttons">
          <span role="status">{t.regex_filtering}</span>
          <AButton variant="text" onClick={() => setFilterPaused(filterRequest)}>{t.regex_cancel_filter}</AButton>
        </div>}
        {isFilterPaused && <div className="button-row compact-buttons">
          <span role="status">{t.regex_filter_paused}</span>
          <AButton variant="text" onClick={() => setFilterPaused(null)}>{t.regex_resume_filter}</AButton>
        </div>}
        {filterResult?.error && <ErrorNotice message={filterResult.error} />}
        <PagedResults t={t} label={t.matches} page={currentPage} pageSize={pageSize} total={matchCount}
          scope={activeResult} onPageChange={goToPage} className="regex-pagination">
          {loadingWindow && <div className="empty-state regex-window-status" role="status">{t.regex_loading_page}</div>}
          {windowResult?.error && <ErrorNotice message={windowResult.error}>
            <AButton variant="outlined" onClick={() => setCachedWindow(null)}>{t.regex_retry_page}</AButton>
          </ErrorNotice>}
          {pageRows.length ? <ul ref={resultList} className="regex-match-list" role="list" data-report-output
            style={{ "--regex-order-width": `${Math.max(4, String(activeResult?.totalMatches ?? 0).length)}ch` } as React.CSSProperties}>
            {pageRows.map((match, index) => {
              const opened = selectedOrder === match.order;
              return <li key={match.order}>
                <button type="button" className="regex-match-select" data-regex-match-order={match.order} aria-expanded={opened}
                  aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, pageStart + index)}
                  onClick={() => selectMatch(opened ? null : match.order)}>
                  <span className="regex-match-order">{match.order}</span>
                  <code>{printable(match.value, t)}</code>
                  <span className="regex-match-position">{t.iocLine} {match.line}:{match.column} · [{match.index}, {match.end})</span>
                </button>
                {opened && <RegexMatchDetails match={match} source={source} t={t} locate={(start, end) => locate(match.order, start, end)} />}
              </li>;
            })}
          </ul> : !matchCount && !scanning && !filtering && !isFilterPaused && !filterResult?.error && <div className="empty-state">
            {!matchResult && paused === request ? t.regex_match_paused : t.no_matches}
          </div>}
        </PagedResults>
      </div>}

      {hasInput && <div className="tool-panel wide-panel regex-simple-replace-panel">
        <ToolPanelHeader title={t.regexReplaceOutput} actions={<>
          <AButton variant="outlined" disabled={!replacementText} onClick={() => void copyText(replacementText)}>{t.copyOutput}</AButton>
          <AButton variant="text" disabled={!canSaveOutput} onClick={() => downloadTextFile("regex-replaced.txt", replacementText, "text/plain;charset=utf-8")}>{t.download}</AButton>
        </>} />
        <label className="stack-label">{t.regexReplacement}<input className="text-input full-input" value={replacement}
          onChange={(event) => setReplacement(event.currentTarget.value)} /></label>
        {analyzing && matchResult && <p className="inline-note" role="status">{t.regex_updating_replacement}</p>}
        {paused === request && matchResult && <p className="inline-note" role="status">{t.regex_replacement_paused}</p>}
        {matchResult && !matchResult.error && !matchResult.flags.includes("g") && <p className="inline-note">{t.regex_first_match_only}</p>}
        {replacementResult?.error && replacementResult.error !== matchResult?.error && <ErrorNotice message={replacementResult.error} />}
        {replacementResult?.replacementLimited && <ErrorNotice message={t.regex_output_limit} />}
        {replacementText.length > outputPreviewLimit && <p className="inline-note" role="status">{t.regex_output_preview}</p>}
        <AutoTextarea aria-label={t.replacement_result} className="single-textarea regex-simple-output"
          value={replacementText.slice(0, outputPreviewLimit)} readOnly />
      </div>}
    </div>
  );
}
