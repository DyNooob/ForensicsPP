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
import { copyText } from "../utils/clipboard";
import React from "react";
import { Modal } from "antd";
import { CopyOutlined } from "@ant-design/icons";
import { AutoTextarea } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { SampleButton } from "../components/SampleButton";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, ATextField, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import {
  dateRows,
  MAX_SINGLE_VALUE_CHARS,
  MAX_TIMESTAMP_BATCH_CHARS,
  parseTimestampRows,
  timestampCandidateKey,
  timestampCandidateRows,
  timestampRowsToCsv,
  timestampSourceExcerpt,
  timelineToCsv
} from "../features/timestamp/analyzer";
import { analyzeCivilTimestamp, normalizeTimeOffset, type AssumedTimeZone, type CivilClock } from "../features/timestamp/civilTime";
import { useToolRuntime } from "../core/runtime";
import { copy } from "../i18n";
import { downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { decodeTextWithBom } from "../utils/textEncoding";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import type { TimestampWorkerRequest, TimestampWorkerResult } from "../features/timestamp/timestamp.worker";

type TimestampPage = "single" | "batch";
type BatchSnapshot = { input: string; zone: AssumedTimeZone; fold: "earlier" | "later"; fileName?: string };
type Candidate = [string, string];
type PinnedConversion = { input: string; candidate: Candidate; clock: CivilClock; origin?: "preset" };
type BatchEvent = TimestampWorkerResult["events"][number];

const batchPageSize = 20;
const batchSummarySelector = "li > details > summary";
const emptyBatchEvents: TimestampWorkerResult["events"] = [];
const currentTimeFormats = [
  "Unix seconds", "Unix milliseconds", "Windows FILETIME", "Chrome/WebKit", ".NET ticks",
  "OLE Automation days", "Cocoa / CoreData seconds", "Mac HFS+ seconds", "GPS seconds",
  "LDAP / AD GeneralizedTime", "ISO"
];
const isAssumedZone = (value: unknown): value is AssumedTimeZone => typeof value === "string"
  && (value === "system" || value === "Z" || normalizeTimeOffset(value) === value);
const isFold = (value: unknown): value is BatchSnapshot["fold"] => value === "earlier" || value === "later";

function isBatchSnapshot(value: unknown): value is BatchSnapshot {
  if (!value || typeof value !== "object") return false;
  const { input, zone, fold, fileName } = value as Partial<BatchSnapshot>;
  return typeof input === "string" && input.length <= MAX_TIMESTAMP_BATCH_CHARS && Boolean(input.trim())
    && isAssumedZone(zone) && isFold(fold) && (fileName === undefined || typeof fileName === "string");
}

function isPinnedConversion(value: unknown): value is PinnedConversion | null {
  if (value === null) return true;
  if (!value || typeof value !== "object") return false;
  const { input, candidate, clock, origin } = value as Partial<PinnedConversion>;
  return typeof input === "string" && Boolean(input) && input.length <= MAX_SINGLE_VALUE_CHARS
    && Array.isArray(candidate) && candidate.length === 2 && candidate.every(item => typeof item === "string")
    && (origin === undefined || origin === "preset") && Number.isFinite(Date.parse(candidate[1])) && Boolean(clock && isAssumedZone(clock.assumedZone)
      && typeof clock.systemZone === "string" && isFold(clock.fold));
}

function zoneLabel(zone: AssumedTimeZone, systemZone: string) {
  return zone === "system" ? systemZone : zone === "Z" ? "UTC" : `UTC${zone}`;
}

function TimestampSourceOptions({ t, zone, fold, systemZone, onZoneChange, onFoldChange }: {
  t: (typeof copy)["zh"]; zone: AssumedTimeZone; systemZone: string; fold: BatchSnapshot["fold"];
  onZoneChange: (zone: AssumedTimeZone) => void; onFoldChange: (fold: BatchSnapshot["fold"]) => void;
}) {
  const [offsetDraft, setOffsetDraft] = React.useState<string | null>(null);
  const [invalid, setInvalid] = React.useState(false);
  const standard = zone === "system" || zone === "Z" || zone === "+08:00";
  const choice = offsetDraft !== null || !standard ? "custom" : zone;
  return <details className="timestamp-source-options timeline-settings">
    <summary>{t.timestampSourceZone} <span>{zoneLabel(zone, systemZone)}</span></summary>
    <p className="inline-note">{t.timestampSourceZoneHint}</p>
    <div className="timeline-settings-fields">
      <label className="stack-label">{t.timestampSourceZone}
        <select className="text-input" value={choice} onChange={event => {
          const value = event.currentTarget.value;
          setInvalid(false);
          if (value === "custom") setOffsetDraft(standard ? "" : zone);
          else if (isAssumedZone(value)) {
            setOffsetDraft(null);
            onZoneChange(value);
          }
        }}>
          <option value="system">{t.timeline_zone_system} ({systemZone})</option>
          <option value="Z">UTC</option>
          <option value="+08:00">UTC+08:00</option>
          <option value="custom">{t.timeline_zone_custom}</option>
        </select>
      </label>
      {zone === "system" && choice !== "custom" && <label className="stack-label">{t.timestampRepeatedTime}
        <select className="text-input" value={fold} onChange={event => {
          const value = event.currentTarget.value;
          if (isFold(value)) onFoldChange(value);
        }}>
          <option value="earlier">{t.timestampEarlierOccurrence}</option>
          <option value="later">{t.timestampLaterOccurrence}</option>
        </select>
      </label>}
    </div>
    {choice === "custom" && <form className="timeline-settings-fields" onSubmit={event => {
      event.preventDefault();
      const next = normalizeTimeOffset(offsetDraft ?? zone);
      setInvalid(next === null);
      if (next) {
        onZoneChange(next);
        setOffsetDraft(null);
      }
    }}>
      <label className="stack-label">{t.timeline_zone_custom}
        <input className="text-input" value={offsetDraft ?? zone} placeholder="+05:30" autoComplete="off" aria-invalid={invalid}
          onChange={event => { setInvalid(false); setOffsetDraft(event.currentTarget.value); }} />
      </label>
      <AButton variant="outlined" htmlType="submit">{t.timeline_apply}</AButton>
    </form>}
    {invalid && <p className="inline-note" role="alert">{t.timeline_zone_invalid}</p>}
  </details>;
}

export function TimestampTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [input, setInput, inputReady] = useStoredState("timestamp.input.v3", "");
  const [batchInput, setBatchInput, batchInputReady] = useStoredState("timestamp.batchInput.v3", "");
  const [submittedInput, setSubmittedInput, submittedInputReady] = useStoredState("timestamp.submittedInput.v3", "");
  const [legacyBatch, setLegacyBatch, legacyBatchReady] = useStoredState("timestamp.submittedBatchInput.v3", "");
  const [chosenPage, setPage] = useStoredState<TimestampPage | null>("timestamp.page.v1", null,
    (value): value is TimestampPage | null => value === null || value === "single" || value === "batch");
  const [zone, setZone] = useStoredState<AssumedTimeZone>("timestamp.sourceZone.v1", "system", isAssumedZone);
  const [fold, setFold] = useStoredState<BatchSnapshot["fold"]>("timestamp.fold.v1", "earlier", isFold);
  const [savedBatch, setSavedBatch] = React.useState<BatchSnapshot>();
  const [report, setReport] = React.useState<{ snapshot: BatchSnapshot; result: TimestampWorkerResult }>();
  const page = chosenPage ?? (input.trim() ? "single" : batchInput.trim() || report ? "batch" : "single");
  const [storedPin, setPinned] = useStoredState<PinnedConversion | null>("timestamp.pinned.v1", null, isPinnedConversion);
  const pinned = storedPin?.input === submittedInput ? storedPin : null;
  const [draftFileName, setDraftFileName] = React.useState<string>();
  const [fileStatus, setFileStatus] = React.useState<"reading" | "too-large" | "invalid" | undefined>();
  const fileInput = React.useRef<HTMLInputElement>(null);
  const fileRequest = React.useRef(0);
  React.useEffect(() => () => { fileRequest.current++; }, []);
  const updateBatchDraft = (text: string) => {
    fileRequest.current++;
    setFileStatus(undefined);
    setDraftFileName(undefined);
    setBatchInput(text);
  };
  const loadBatchFile = async (file: File) => {
    const request = ++fileRequest.current;
    if (file.size > MAX_TIMESTAMP_BATCH_CHARS) {
      setFileStatus("too-large");
      return;
    }
    setFileStatus("reading");
    try {
      const bytes = await file.arrayBuffer();
      if (request !== fileRequest.current) return;
      const text = decodeTextWithBom(new Uint8Array(bytes), false, true);
      if (text.includes("\0") || !text.trim()) {
        setFileStatus("invalid");
        return;
      }
      setBatchInput(text);
      setDraftFileName(file.name);
      setFileStatus(undefined);
    } catch {
      if (request === fileRequest.current) setFileStatus("invalid");
    }
  };
  const isBatchDraft = (draft: string) => /[\r\n]/.test(draft.trim());
  useHomeToolDraft("timestamp", active, {
    ready: inputReady && batchInputReady && submittedInputReady,
    hasExistingWork: (draft) => isBatchDraft(draft) ? Boolean(batchInput || fileStatus === "reading") : Boolean(input || submittedInput),
    apply: (draft) => {
      if (isBatchDraft(draft)) {
        updateBatchDraft(draft);
        setPage("batch");
      } else {
        setInput(draft);
        setSubmittedInput("");
        setPinned(null);
        setPage("single");
      }
    },
  });
  const [selectedCandidateKey, setSelectedCandidateKey] = React.useState("");
  const [batchFilter, setBatchFilter] = React.useState("");
  const [batchFormat, setBatchFormat] = React.useState("");
  const batchResult = report?.result;
  const batchEvents = batchResult?.events ?? emptyBatchEvents;
  const [batchPage, setBatchPage] = React.useState(0);
  const [batchOrigin, setBatchOrigin] = React.useState<BatchEvent>();
  const [sourceView, setSourceView] = React.useState<{ excerpt: NonNullable<ReturnType<typeof timestampSourceExcerpt>>; line: number; column: number }>();
  const restoreBatchEvent = React.useRef<BatchEvent | undefined>(undefined);
  const singleInput = React.useRef<HTMLInputElement>(null);
  const batchSourceId = React.useId();
  const restoreStarted = React.useRef(false);
  const batchRuntime = useToolRuntime("timestamp", active, { background: true });
  const { run, commit } = batchRuntime;
  const batchParsing = batchRuntime.status === "running";
  const { hydrated, save, clear: clearSavedBatch, state: workspaceState } = useToolWorkspace({
    id: "timestamp-batch", version: 1, isValid: isBatchSnapshot, onRestore: setSavedBatch,
  });
  const [outputScope, setOutputScope] = React.useState<"common" | "all">("common");
  const english = t.waiting === "Waiting";
  const hasInput = Boolean(submittedInput.trim());
  const systemZone = React.useMemo(() => Intl.DateTimeFormat().resolvedOptions().timeZone, []);
  const clock = React.useMemo<CivilClock>(() => ({ assumedZone: zone, systemZone, fold }), [zone, systemZone, fold]);
  const conversionClock = pinned?.clock ?? clock;

  const rows = React.useMemo(() => hasInput ? parseTimestampRows(submittedInput, conversionClock) : [], [conversionClock, hasInput, submittedInput]);
  const candidates = React.useMemo(() => {
    const interpreted = timestampCandidateRows(rows);
    return pinned ? [pinned.candidate, ...interpreted.filter(([label, iso]) => label !== pinned.candidate[0] || iso !== pinned.candidate[1])]
      : interpreted;
  }, [pinned, rows]);
  const selectedCandidate = React.useMemo(() => {
    if (!candidates.length) return null;
    return candidates.find((candidate, index) => timestampCandidateKey(candidate, index) === selectedCandidateKey) ?? candidates[0];
  }, [candidates, selectedCandidateKey]);
  const conversions = React.useMemo(() => selectedCandidate ? dateRows(new Date(selectedCandidate[1])) : [], [selectedCandidate]);
  const commonConversionLabels = React.useMemo(() => new Set(["ISO", "Local", "UTC", "Unix seconds", "Unix milliseconds", selectedCandidate?.[0] ?? ""]), [selectedCandidate]);
  const visibleConversions = React.useMemo(() => outputScope === "all" ? conversions : conversions.filter(([label]) => commonConversionLabels.has(label)), [commonConversionLabels, conversions, outputScope]);
  const conversionMap = React.useMemo(() => new Map(conversions), [conversions]);
  const civil = React.useMemo(() => hasInput && submittedInput.length <= MAX_SINGLE_VALUE_CHARS
    ? analyzeCivilTimestamp(submittedInput.trim(), conversionClock) : null,
    [hasInput, submittedInput, conversionClock]);
  const inLocalGap = !pinned && civil === "local-gap";
  const earlierOccurrence = civil && civil !== "local-gap" && civil.alternateMs !== undefined
    ? Math.min(civil.ms, civil.alternateMs) : null;

  const batchFormats = React.useMemo(() => Array.from(new Set(batchEvents.map((event) => event.format))).sort(), [batchEvents]);
  const batchInputTooLarge = batchInput.length > MAX_TIMESTAMP_BATCH_CHARS;
  const visibleBatchEvents = React.useMemo(() => {
    const query = batchFilter.trim().toLowerCase();
    return batchEvents.filter((event) => {
      if (batchFormat && event.format !== batchFormat) return false;
      return !query || [event.iso, event.local, event.raw, event.format, event.context].join(" ").toLowerCase().includes(query);
    });
  }, [batchEvents, batchFilter, batchFormat]);
  const batchStart = batchPage * batchPageSize;
  const displayedBatch = visibleBatchEvents.slice(batchStart, batchStart + batchPageSize);
  const batchFileName = draftFileName ?? (report?.snapshot.input === batchInput ? report.snapshot.fileName : undefined);
  const batchHasChanges = Boolean(report && (report.snapshot.input !== batchInput || report.snapshot.zone !== zone
    || report.snapshot.fold !== fold || report.snapshot.fileName !== batchFileName));
  const { viewport: batchList, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page: batchPage, pageSize: batchPageSize, rows: visibleBatchEvents, selector: batchSummarySelector, onPageChange: setBatchPage,
  });
  React.useLayoutEffect(() => {
    const event = restoreBatchEvent.current;
    if (!active || page !== "batch" || !event) return;
    restoreBatchEvent.current = undefined;
    const index = visibleBatchEvents.indexOf(event) - batchStart;
    const summary = index >= 0 ? batchList.current?.querySelectorAll<HTMLElement>(batchSummarySelector)[index] : undefined;
    if (summary?.parentElement instanceof HTMLDetailsElement) summary.parentElement.open = true;
    summary?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    summary?.focus({ preventScroll: true });
  }, [active, batchList, batchStart, page, visibleBatchEvents]);
  React.useLayoutEffect(() => {
    if (page === "single" && batchOrigin) singleInput.current?.focus();
  }, [batchOrigin, page]);
  const resetBatchReview = React.useCallback(() => {
    setBatchFilter("");
    setBatchFormat("");
    setBatchPage(0);
    setBatchOrigin(undefined);
    restoreBatchEvent.current = undefined;
    setSourceView(undefined);
  }, []);

  const extractBatch = React.useCallback(async (snapshot: BatchSnapshot, persist: boolean) => {
    restoreStarted.current = true;
    setSavedBatch(undefined);
    try {
      await run(async ({ signal, requestId }) => {
        const result = await runWorkerTask<TimestampWorkerRequest, TimestampWorkerResult>({
          createWorker: () => new Worker(new URL("../features/timestamp/timestamp.worker.ts", import.meta.url), { type: "module" }),
          request: { source: snapshot.input, name: snapshot.fileName ?? "timestamp batch", options: { assumedZone: snapshot.zone, fold: snapshot.fold } },
          signal,
          timeoutMs: 120_000,
        });
        commit(requestId, () => {
          setReport({ snapshot, result });
          resetBatchReview();
          if (persist) save(snapshot);
        });
      });
    } catch {
      // The runtime displays any error or cancellation without replacing the previous report.
    }
  }, [run, commit, resetBatchReview, save]);

  React.useEffect(() => {
    if (!active || !hydrated || restoreStarted.current) return;
    if (savedBatch) void extractBatch(savedBatch, false);
    else if (legacyBatchReady) {
      restoreStarted.current = true;
      const legacy: BatchSnapshot = { input: legacyBatch, zone: "system", fold: "earlier" };
      if (isBatchSnapshot(legacy)) void extractBatch(legacy, true);
    }
  }, [active, hydrated, savedBatch, legacyBatch, legacyBatchReady, extractBatch]);

  React.useEffect(() => {
    if (workspaceState === "saved" && report && legacyBatchReady && legacyBatch) setLegacyBatch("");
  }, [workspaceState, report, legacyBatch, legacyBatchReady, setLegacyBatch]);

  const clearBatch = () => {
    restoreStarted.current = true;
    batchRuntime.reset();
    clearSavedBatch();
    setSavedBatch(undefined);
    setLegacyBatch("");
    updateBatchDraft("");
    setReport(undefined);
    resetBatchReview();
  };

  const setSingleValue = (value: string) => {
    setInput(value);
    setSubmittedInput(value);
    setSelectedCandidateKey("");
    setPinned(null);
    setPage("single");
  };
  const convertBatchEvent = (event: BatchEvent) => {
    if (!report) return;
    setBatchOrigin(event);
    setSingleValue(event.raw);
    setPinned({ input: event.raw, candidate: [event.format, event.iso], clock: {
      assumedZone: report.snapshot.zone, fold: report.snapshot.fold, systemZone,
    } });
  };
  const showBatch = () => {
    if (batchOrigin) {
      const index = visibleBatchEvents.indexOf(batchOrigin);
      if (index >= 0) {
        restoreBatchEvent.current = batchOrigin;
        setBatchPage(Math.floor(index / batchPageSize));
      }
      setBatchOrigin(undefined);
    }
    setPage("batch");
  };
  const navigateBatchSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && visibleBatchEvents.length === 1;
    if ((!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const summary = batchList.current?.querySelector<HTMLElement>(batchSummarySelector);
    if (!summary) return;
    event.preventDefault();
    summary.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    summary.focus({ preventScroll: true });
    if (inspect && summary.parentElement instanceof HTMLDetailsElement) summary.parentElement.open = true;
  };
  const [preset, setPreset] = React.useState(currentTimeFormats[0]);
  const applyPreset = () => {
    const current = new Date();
    const value = dateRows(current).find(([label]) => label === preset)?.[1] ?? current.toISOString();
    setSingleValue(value);
    const presetCandidates = timestampCandidateRows(parseTimestampRows(value, clock));
    const candidate = presetCandidates.find(([label]) => label === preset || (preset === "ISO" && label === "ISO / RFC3339"));
    if (candidate) setPinned({ input: value, candidate, clock, origin: "preset" });
  };
  const clearSingle = () => {
    setInput("");
    setSubmittedInput("");
    setSelectedCandidateKey("");
    setPinned(null);
  };
  const sourceOptions = <TimestampSourceOptions t={t} zone={zone} fold={fold} systemZone={systemZone}
    onZoneChange={setZone} onFoldChange={setFold} />;

  return (
    <div className={`tool-grid timestamp-workbench timestamp-simple-workbench ${hasInput || report ? "has-timestamp" : "empty-timestamp"}`}>
      <ASegmentedGroup className="timestamp-page-tabs wide-panel" value={page} selects="single" aria-label={t.timestamp_workspace}>
        <ASegmentedButton value="single" onClick={() => setPage("single")}>{t.single_value}</ASegmentedButton>
        <ASegmentedButton value="batch" onClick={showBatch}>{t.batch_extract}{batchEvents.length ? ` (${batchEvents.length})` : ""}</ASegmentedButton>
      </ASegmentedGroup>

      {page === "single" && <>
        <div className="tool-panel wide-panel timestamp-simple-input-panel">
          <ToolPanelHeader title={t.timestamp_input} actions={<><SampleButton toolId="timestamp" english={english} onLoad={(value) => {
            setInput(value);
            setSubmittedInput("");
            setPinned(null);
            setSelectedCandidateKey("");
          }} />{batchOrigin && <AButton variant="outlined" onClick={showBatch}>{t.timestampBackToBatch}</AButton>}
            <AButton variant="text" disabled={!input && !hasInput} onClick={clearSingle}>{t.clear}</AButton></>} />
          <input ref={singleInput} className="text-input full-input" aria-label={t.timestamp_value} value={input}
            aria-keyshortcuts={batchOrigin ? "Enter Escape" : "Enter"} onKeyDown={event => {
              if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
              if (event.key === "Escape" && batchOrigin && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey) {
                event.preventDefault();
                event.stopPropagation();
                showBatch();
              } else if (event.key === "Enter" && input.trim()) setSingleValue(input);
          }} onChange={(event) => { setInput(event.currentTarget.value); setSubmittedInput(""); setPinned(null); setSelectedCandidateKey(""); }} placeholder="1719705600 / 133638048000000000 / 20260706083045Z" />
          <div className="timestamp-preset-row">
            <ASelect aria-label={t.timestamp_format} value={preset} onChange={(value) => setPreset(String(value))} options={currentTimeFormats.map((label) => ({ value: label, label }))} />
            <AButton variant="outlined" onClick={applyPreset}>{t.use_current_time}</AButton>
            <AButton variant="filled" disabled={!input.trim()} onClick={() => setSingleValue(input)}>{t.convert}</AButton>
          </div>
          {sourceOptions}
        </div>

        {hasInput && <div className="tool-panel wide-panel timestamp-simple-result-panel">
          <ToolPanelHeader
            title={t.conversion_result}
            subtitle={selectedCandidate ? `${selectedCandidate[0]} · ${t.timestamp_output_precision}` : t.no_supported_format}
            actions={<>
              <ASegmentedGroup value={outputScope} selects="single" aria-label={t.conversion_output_scope}>
                <ASegmentedButton value="common" onClick={() => setOutputScope("common")}>{t.common}</ASegmentedButton>
                <ASegmentedButton value="all" onClick={() => setOutputScope("all")}>{t.all}</ASegmentedButton>
              </ASegmentedGroup>
              <AButton variant="outlined" disabled={!selectedCandidate} onClick={() => selectedCandidate && void copyText(selectedCandidate[1])}>{t.copy_iso}</AButton>
              <AButton variant="outlined" disabled={!conversionMap.get("Unix milliseconds")} onClick={() => void copyText(conversionMap.get("Unix milliseconds") ?? "")}>{t.copy_unix_ms}</AButton>
              <AButton variant="text" disabled={!selectedCandidate} onClick={() => selectedCandidate && downloadTextFile(`timestamp-${Date.now()}.csv`, timestampRowsToCsv(submittedInput, selectedCandidate, conversions, candidates), "text/csv;charset=utf-8")}>{t.exportTimestampCsv}</AButton>
            </>}
          />
          {pinned && pinned.origin !== "preset" && selectedCandidate === pinned.candidate && <p className="tool-storage-note">{t.timestampPinnedConversion}</p>}
          {earlierOccurrence !== null && <p className="inline-note" role="status">{t.timestampFoldHint}</p>}
          {selectedCandidate ? <ResponsiveDataTable className="timestamp-conversion-table" label={t.conversion_result}
            headings={[t.format, t.httpHeaderValue, t.copy]} rows={visibleConversions.map(([label, value]) => ({
              key: label,
              cells: [label === "Local" ? `${t.localTime} (${systemZone})` : label, <code>{value}</code>,
                <AButton variant="text" aria-label={`${t.copy} ${label}`} disabled={!value || value === "--"} onClick={() => void copyText(value)}>{t.copy}</AButton>],
            }))} /> : <ErrorNotice message={inLocalGap ? t.timestampLocalGap : t.unsupported_timestamp} english={english} />}
        </div>}

        {candidates.length > 1 && <details className="tool-panel wide-panel timestamp-simple-candidates-panel">
          <summary><span>{t.timestampCandidates}</span><small>{english ? `${candidates.length} possible interpretations` : `${candidates.length} 个可能解释`}</small></summary>
          <ResponsiveDataTable label={t.timestampCandidates} headings={[t.format, "ISO", t.copy]} rows={candidates.map((candidate, index) => {
            const key = timestampCandidateKey(candidate, index);
            const current = selectedCandidate?.[0] === candidate[0] && selectedCandidate?.[1] === candidate[1];
            const label = earlierOccurrence !== null && civil && civil !== "local-gap" && candidate[0] === civil.format
              ? `${candidate[0]} · ${Date.parse(candidate[1]) === earlierOccurrence ? t.timestampEarlierOccurrence : t.timestampLaterOccurrence}`
              : candidate[0];
            return { key, selected: current, cells: [
              <AButton variant="text" aria-pressed={current} onClick={() => setSelectedCandidateKey(key)}>{label}</AButton>,
              <code>{candidate[1]}</code>,
              <AButton variant="text" aria-label={`${t.copy} ${candidate[1]}`} onClick={() => void copyText(candidate[1])}>{t.copy}</AButton>,
            ] };
          })} />
        </details>}
      </>}

      {page === "batch" && <div className="tool-panel wide-panel timestamp-simple-batch-panel">
        <ToolPanelHeader
          title={t.extract_timestamps_from_text}
          subtitle={`${visibleBatchEvents.length}/${batchEvents.length}`}
          actions={<>
            <AButton variant="outlined" onClick={() => fileInput.current?.click()}>{t.open_file}</AButton>
            <AButton variant="outlined" disabled={!visibleBatchEvents.length} onClick={() => downloadTextFile(`timestamp-batch-${Date.now()}.csv`, timelineToCsv(visibleBatchEvents), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
            <AButton variant="filled" disabled={!batchInput.trim() || batchInputTooLarge || batchParsing || fileStatus === "reading"}
              onClick={() => void extractBatch({ input: batchInput, zone, fold, fileName: batchFileName }, true)}>{t.extract}</AButton>
            {batchParsing && <AButton variant="outlined" onClick={batchRuntime.cancel}>{t.timestamp_cancel_extraction}</AButton>}
            <AButton variant="text" disabled={!batchInput && !report && !batchParsing && !fileStatus} onClick={clearBatch}>{t.clear}</AButton>
          </>}
        />
        <input ref={fileInput} type="file" accept=".log,.txt,.csv,.tsv,.json,.jsonl,.xml,text/*,application/json" hidden aria-hidden="true" tabIndex={-1}
          onChange={event => {
            const file = event.currentTarget.files?.[0];
            event.currentTarget.value = "";
            if (file) void loadBatchFile(file);
          }} />
        <AutoTextarea className="single-textarea timestamp-simple-batch-input" aria-label={t.extract_timestamps_from_text} value={batchInput}
          onChange={event => updateBatchDraft(event.currentTarget.value)} placeholder={t.textPlaceholder} spellCheck={false} />
        {(batchFileName || fileStatus === "reading") && <p className="tool-storage-note timestamp-file-status" role="status">
          {fileStatus === "reading" ? t.timestampReadingFile : batchFileName}
        </p>}
        {fileStatus === "invalid" && <ErrorNotice message={t.timestampInvalidFile} english={english} />}
        {fileStatus === "too-large" && <ErrorNotice message={t.timestampFileTooLarge} english={english} />}
        {sourceOptions}
        {batchInputTooLarge && <ErrorNotice message={t.the_batch_input_exceeds_the_32_mib_limit} english={english} />}
        {batchParsing && <ALinearProgress />}
        {batchRuntime.status === "cancelled" && <p className="tool-storage-note" role="status">{t.timestampExtractionCancelled}</p>}
        {batchRuntime.error && <ErrorNotice message={batchRuntime.error.error} english={english} />}
        {batchHasChanges && <p className="tool-storage-note timestamp-previous-batch" role="status">{t.timestampPreviousBatch}</p>}
        {workspaceState === "failed" && <p className="tool-storage-note" role="status">{t.automatic_restore_unavailable}</p>}
        {batchResult && batchResult.total > batchEvents.length && <p className="muted" role="status">
          {t.timestamp_batch_limit.replace("{shown}", String(batchEvents.length)).replace("{total}", String(batchResult.total))}
        </p>}
        {batchEvents.length > 0 && <div className="timestamp-simple-batch-filter">
          <ATextField className="app-filter-input" type="search" clearable aria-label={t.filter_extracted_timestamps} value={batchFilter}
            aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateBatchSearch}
            onChange={event => { setBatchFilter(event.currentTarget.value); setBatchPage(0); }} placeholder={t.filter_raw_value_iso_or_context} />
          <ASelect aria-label={t.batch_result_format} value={batchFormat}
            onChange={(value) => { setBatchFormat(String(value)); setBatchPage(0); }}
            options={[{ value: "", label: t.all_formats }, ...batchFormats.map((format) => ({ value: format, label: format }))]} />
        </div>}
        {displayedBatch.length > 0 ? <PagedResults t={t} label={t.extract_timestamps_from_text} page={batchPage} pageSize={batchPageSize}
          total={visibleBatchEvents.length} scope={visibleBatchEvents} onPageChange={setBatchPage}>
          <ul className="timestamp-batch-results" ref={batchList}>
            {displayedBatch.map((event, index) => <li key={event.id}>
              <div className="timestamp-batch-heading">
                <time dateTime={event.iso}>{event.iso}</time>
                <AButton variant="text" icon={<CopyOutlined aria-hidden="true" />} aria-label={t.copy_iso} title={t.copy_iso}
                  onClick={() => void copyText(event.iso)} />
              </div>
              <div className="timestamp-batch-source" id={`${batchSourceId}-${batchStart + index}`}>
                {event.raw !== event.iso && <span className="timestamp-batch-raw">{t.raw_value} <code>{event.raw}</code></span>}
                <span>{event.format} · {t.timestampSourcePosition
                  .replace("{line}", String(event.line)).replace("{column}", String(event.column ?? 1))}</span>
              </div>
              {event.timeBasis?.kind === "assumed" && event.timeBasis.alternateIso && <div className="tool-storage-note">
                {t.timestampOtherOccurrence} <time dateTime={event.timeBasis.alternateIso}>{event.timeBasis.alternateIso}</time>
              </div>}
              <details>
                <summary aria-describedby={`${batchSourceId}-${batchStart + index}`} aria-keyshortcuts={pagedRowShortcuts}
                  onKeyDown={key => moveRowFocus(key, batchStart + index)}>{t.regexContext}</summary>
                <div className="timestamp-batch-context">{event.context}</div>
                {event.contextTruncated && <p className="inline-note">{t.timeline_context_excerpt}</p>}
                <div>{t.localTime} · {event.local}</div>
                <div className="button-row compact-buttons">
                  <AButton variant="text" onClick={() => {
                    if (!report) return;
                    const excerpt = timestampSourceExcerpt(report.snapshot.input, event);
                    if (excerpt) setSourceView({ excerpt, line: event.line, column: event.column ?? 1 });
                  }}>{t.timestampSourceExcerpt}</AButton>
                  <AButton variant="text" onClick={() => convertBatchEvent(event)}>{t.timestamp_convert_raw}</AButton>
                </div>
              </details>
            </li>)}
          </ul>
        </PagedResults> : batchResult && <div className="empty-state">
          {batchEvents.length > 0 ? <>
            <span>{t.no_matching_entries}</span>
            <AButton variant="text" onClick={resetBatchReview}>{t.timestampClearFilters}</AButton>
          </> : t.no_timestamp_found}
        </div>}
      </div>}
      <Modal title={t.timestampSourceExcerpt} open={active && Boolean(sourceView)} onCancel={() => setSourceView(undefined)}
        footer={sourceView ? <AButton variant="outlined" onClick={() => void copyText(sourceView.excerpt.match)}>{t.copy}</AButton> : null}
        centered destroyOnHidden className="structured-value-modal timestamp-source-excerpt">
        {sourceView && <>
          <p className="tool-storage-note">{t.timestampSourcePosition.replace("{line}", String(sourceView.line))
            .replace("{column}", String(sourceView.column))}</p>
          <pre>{sourceView.excerpt.truncatedBefore && "…"}{sourceView.excerpt.before}<mark>{sourceView.excerpt.match}</mark>
            {sourceView.excerpt.after}{sourceView.excerpt.truncatedAfter && "…"}</pre>
        </>}
      </Modal>
    </div>
  );
}
