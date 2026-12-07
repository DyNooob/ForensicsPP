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
import { AutoTextarea } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { evtxEventsToCsv, filterEvtxEventIndices, persistableEvtxResults, type EvtxEvent, type EvtxFileAnalysis } from "../features/evtx/analyzer";
import { EvtxEventSource } from "../features/evtx/EventSource";
import { EvtxRecordLookup } from "../features/evtx/RecordLookup";
import type { EvtxWorkerRequest } from "../features/evtx/evtx.worker";
import { parseSigmaRules, type runSigmaRules, type SigmaEvent, type SigmaRule } from "../features/evtx/sigma";
import { copy } from "../i18n";
import { downloadTextFile, formatBytes } from "../utils/files";
import { fileDisplayPath } from "../utils/filePaths";
import { utcDateRange } from "../utils/utcDateRange";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildEvtxEnvelope } from "../features/evtx/envelope";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";

const MAX_FILE_BYTES = 256 * 1024 * 1024;
const MAX_TOTAL_BYTES = 512 * 1024 * 1024;
const MAX_SIGMA_FILE_BYTES = 2 * 1024 * 1024;
const MAX_RECORDS_PER_FILE = 50_000;
const PAGE_SIZE = 250;
const SIGMA_PAGE_SIZE = 100;

type View = "overview" | "events" | "sigma" | "files";
type EventScope = { source: string; channel: string; from: string; through: string };
const emptyScope: EventScope = { source: "", channel: "", from: "", through: "" };
type EventReview = { view: Exclude<View, "sigma">; filter: string; eventIds: string; level: string; page: number; selectedIndex: number | null; scope?: EventScope };
type EventPosition = Omit<EventReview, "view">;
type ScrollPosition = { top: number; left: number; outer: number };
type SigmaInspection = { matchIndex: number; sigmaScroll: ScrollPosition; eventPosition: EventPosition; filtersAdjusted: boolean };
type RecordInspection = { trigger: HTMLButtonElement; eventScroll: ScrollPosition; eventPosition: EventPosition; filtersAdjusted: boolean };
type EventFilterOptions = Parameters<typeof filterEvtxEventIndices>[1];
const noEventFilters = { query: "", eventIds: "", level: "all", channel: "" };
type FailedFile = { source: string; size: number; error: string };
type ParsedFile = EvtxFileAnalysis | FailedFile;

function isAnalysis(file: ParsedFile): file is EvtxFileAnalysis {
  return "events" in file;
}

function scrollPosition(element: HTMLElement | null): ScrollPosition {
  return { top: element?.scrollTop ?? 0, left: element?.scrollLeft ?? 0, outer: element?.closest(".tool-body")?.scrollTop ?? 0 };
}

function restoreScroll(element: HTMLElement | null, { top, left, outer }: ScrollPosition) {
  element?.scrollTo({ top, left, behavior: "instant" });
  element?.closest(".tool-body")?.scrollTo({ top: outer, behavior: "instant" });
}

function focusEventLocation(target: HTMLElement | null | undefined) {
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
}

function isEventReview(value: unknown): value is EventReview {
  if (!value || typeof value !== "object") return false;
  const review = value as Partial<EventReview>;
  return (review.view === "overview" || review.view === "events" || review.view === "files")
    && typeof review.filter === "string" && typeof review.eventIds === "string"
    && ["all", "1", "2", "3", "4", "5"].some(level => level === review.level)
    && (review.scope === undefined || Boolean(review.scope && typeof review.scope === "object"
      && typeof review.scope.source === "string" && /^\d*$/.test(review.scope.source)
      && typeof review.scope.channel === "string" && typeof review.scope.from === "string" && typeof review.scope.through === "string"))
    && typeof review.page === "number" && Number.isSafeInteger(review.page) && review.page >= 0
    && (review.selectedIndex === null || typeof review.selectedIndex === "number" && Number.isSafeInteger(review.selectedIndex) && review.selectedIndex >= 0);
}

export function EvtxTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [selectedFiles, setSelectedFiles] = React.useState<File[]>([]);
  const appliedFiles = React.useRef<File[] | null>(null);
  const [parsedFiles, setParsedFiles] = React.useState<ParsedFile[]>([]);
  const [attachedFiles, setAttachedFiles] = React.useState(() => new Map<EvtxFileAnalysis, File>());
  useWorkspaceSessionData(Boolean(selectedFiles.length || attachedFiles.size));
  const [failedFiles, setFailedFiles] = React.useState<FailedFile[]>([]);
  const [view, setView] = React.useState<View>("overview");
  const [progress, setProgress] = React.useState("");
  const [selectionError, setSelectionError] = React.useState("");
  const [filter, setFilter] = React.useState("");
  const [eventIdFilter, setEventIdFilter] = React.useState("");
  const [levelFilter, setLevelFilter] = React.useState("all");
  const [scope, setScope] = React.useState(emptyScope);
  const [sourceOrigin, setSourceOrigin] = React.useState<number | null>(null);
  const dateRangeError = React.useId();
  const eventFilterInput = React.useRef<HTMLInputElement>(null);
  const focusEventFilter = React.useRef(false);
  const sourceButton = React.useRef<HTMLButtonElement>(null);
  const focusSourceButton = React.useRef(false);
  const [page, setPage] = React.useState(0);
  const [selectedEventIndex, setSelectedEventIndex] = React.useState<number | null>(null);
  const [recordInspection, setRecordInspection] = React.useState<RecordInspection | null>(null);
  const [sigmaText, setSigmaText] = React.useState("");
  const [sigmaRules, setSigmaRules] = React.useState<SigmaRule[]>([]);
  const [sigmaResult, setSigmaResult] = React.useState<ReturnType<typeof runSigmaRules> | null>(null);
  const [sigmaPage, setSigmaPage] = React.useState(0);
  const [sigmaInspection, setSigmaInspection] = React.useState<SigmaInspection | null>(null);
  const [sigmaErrors, setSigmaErrors] = React.useState<string[]>([]);
  const [sigmaLoading, setSigmaLoading] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const sigmaInputRef = React.useRef<HTMLInputElement | null>(null);
  const sigmaAbortRef = React.useRef<AbortController | null>(null);
  const sigmaFileRef = React.useRef(0);
  const runtime = useToolRuntime("evtx", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = selectionError || runtime.error?.error || "";
  const eventPosition = React.useMemo(() => ({ filter, eventIds: eventIdFilter, level: levelFilter, scope, page, selectedIndex: selectedEventIndex }),
    [eventIdFilter, filter, levelFilter, scope, page, selectedEventIndex]);
  const review = React.useMemo(() => view === "sigma" || sigmaInspection || recordInspection ? null : ({ view, ...eventPosition }),
    [view, sigmaInspection, recordInspection, eventPosition]);
  const workspace = useAnalysisReview({
    id: "evtx",
    version: 2,
    isValidAnalysis: (value): value is ParsedFile[] => Array.isArray(value) && value.every((file) => Boolean(file && typeof file === "object" && typeof (file as ParsedFile).source === "string")),
    isValidReview: isEventReview,
    review,
    onRestore: (value, savedReview) => {
      setParsedFiles(value);
      setAttachedFiles(new Map());
      setView(savedReview?.view ?? (value.some(isAnalysis) ? "overview" : "files"));
      applyEventPosition(savedReview);
    }
  });

  const analyses = React.useMemo(() => parsedFiles.filter(isAnalysis), [parsedFiles]);
  const { events, eventSources } = React.useMemo(() => {
    const eventSources = new WeakMap<EvtxEvent, { log: EvtxFileAnalysis; index: number }>();
    const events = parsedFiles.flatMap((log, index) => {
      if (!isAnalysis(log)) return [];
      const source = { log, index };
      for (const event of log.events) eventSources.set(event, source);
      return log.events;
    });
    events.sort((left, right) => left.timestamp.localeCompare(right.timestamp));
    return { events, eventSources };
  }, [parsedFiles]);
  const deferredFilter = React.useDeferredValue(filter);
  const sourceLabels = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const file of parsedFiles) counts.set(file.source, (counts.get(file.source) ?? 0) + 1);
    return parsedFiles.map((file, index) => (counts.get(file.source) ?? 0) > 1 ? `${file.source} · #${index + 1}` : file.source);
  }, [parsedFiles]);
  const sourceOptions = React.useMemo(() => parsedFiles.flatMap((file, index) => isAnalysis(file) ? [{
      value: String(index),
      label: sourceLabels[index],
    }] : []), [parsedFiles, sourceLabels]);
  const sourceLabel = (event: EvtxEvent) => sourceLabels[eventSources.get(event)?.index ?? -1] ?? event.source;
  const sourceEvents = React.useMemo(() => {
    if (!scope.source) return undefined;
    const file = parsedFiles[Number(scope.source)];
    return new Set(file && isAnalysis(file) ? file.events : []);
  }, [parsedFiles, scope.source]);
  const range = React.useMemo(() => scope.from || scope.through ? utcDateRange(scope.from, scope.through) : undefined,
    [scope.from, scope.through]);
  const appliedFilters = React.useMemo(() => ({
    query: deferredFilter, eventIds: eventIdFilter, level: levelFilter, channel: scope.channel, range, sourceEvents,
  }), [deferredFilter, eventIdFilter, levelFilter, scope.channel, range, sourceEvents]);
  const filteredEventIndices = React.useMemo(() => filterEvtxEventIndices(events, appliedFilters), [events, appliedFilters]);
  const pageCount = Math.max(1, Math.ceil(filteredEventIndices.length / PAGE_SIZE));
  const eventPage = Math.min(page, pageCount - 1);
  const firstVisibleEvent = eventPage * PAGE_SIZE;
  const visibleEventIndices = filteredEventIndices.slice(firstVisibleEvent, firstVisibleEvent + PAGE_SIZE);
  const selectedEvent = selectedEventIndex !== null && visibleEventIndices.includes(selectedEventIndex) ? events[selectedEventIndex] : null;
  const selectedSource = selectedEvent ? eventSources.get(selectedEvent) : undefined;
  const sigmaMatches = React.useMemo(() => sigmaResult?.matches ?? [], [sigmaResult]);
  const sigmaCount = sigmaMatches.length;
  const firstVisibleMatch = sigmaPage * SIGMA_PAGE_SIZE;
  const { viewport: eventTableScroll, moveRowFocus: moveEventFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: eventPage, pageSize: PAGE_SIZE, rows: filteredEventIndices, selector: ".forensic-record-link", onPageChange: setPage,
  });
  const { viewport: sigmaTableScroll, moveRowFocus: moveMatchFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: sigmaPage, pageSize: SIGMA_PAGE_SIZE, rows: sigmaMatches, selector: ".forensic-record-link", onPageChange: setSigmaPage,
  });
  const detailRef = React.useRef<HTMLDivElement>(null);
  const selectedEventButton = React.useRef<HTMLButtonElement>(null);
  const focusDetail = React.useRef(false);
  const pendingSigmaReturn = React.useRef<SigmaInspection | null>(null);
  const eventScrollBeforeSigma = React.useRef<ScrollPosition | null>(null);
  const pendingEventReturn = React.useRef<{ scroll: ScrollPosition; trigger?: HTMLButtonElement } | null>(null);

  React.useLayoutEffect(() => {
    if (view !== "events") return;
    const origin = pendingEventReturn.current;
    if (origin && !sigmaInspection && !recordInspection) {
      if (filter !== deferredFilter) return;
      pendingEventReturn.current = null;
      restoreScroll(eventTableScroll.current, origin.scroll);
      focusEventLocation(origin.trigger?.isConnected ? origin.trigger : selectedEventButton.current ?? eventFilterInput.current);
    }
  }, [view, eventPage, eventTableScroll, filteredEventIndices, sigmaInspection, recordInspection, filter, deferredFilter]);

  React.useLayoutEffect(() => {
    if (view !== "sigma") return;
    const table = sigmaTableScroll.current;
    const origin = pendingSigmaReturn.current;
    pendingSigmaReturn.current = null;
    if (origin) {
      restoreScroll(table, origin.sigmaScroll);
      focusEventLocation(table?.querySelector<HTMLButtonElement>(`[data-sigma-match-index="${origin.matchIndex}"]`));
    }
  }, [view, sigmaPage, sigmaResult, sigmaTableScroll]);

  React.useLayoutEffect(() => {
    if (view === "files" && focusSourceButton.current) {
      focusSourceButton.current = false;
      sourceButton.current?.focus();
    }
  }, [view]);

  React.useEffect(() => {
    if (view === "events" && focusEventFilter.current) {
      focusEventFilter.current = false;
      eventFilterInput.current?.focus();
    }
    if (view === "events" && filter === deferredFilter && selectedEvent && focusDetail.current) {
      focusDetail.current = false;
      detailRef.current?.focus();
    }
  }, [view, selectedEvent, filter, deferredFilter, recordInspection]);
  const summary = React.useMemo(() => {
    const providers = new Set<string>();
    const channels = new Set<string>();
    for (const event of events) {
      if (event.provider) providers.add(event.provider);
      if (event.channel) channels.add(event.channel);
    }
    return { providers: providers.size, channels: [...channels].sort((left, right) => left.localeCompare(right)) };
  }, [events]);
  const firstEvent = events[0];
  const lastEvent = events[events.length - 1];

  React.useEffect(() => () => { sigmaAbortRef.current?.abort(); }, []);

  function applyEventPosition(position?: EventPosition | null) {
    setFilter(position?.filter ?? "");
    setEventIdFilter(position?.eventIds ?? "");
    setLevelFilter(position?.level ?? "all");
    setScope(position?.scope ?? emptyScope);
    setPage(position?.page ?? 0);
    setSelectedEventIndex(position?.selectedIndex ?? null);
  }

  function resetEventFilters(nextScope = emptyScope) {
    setFilter("");
    setEventIdFilter("");
    setLevelFilter("all");
    setScope(nextScope);
    setPage(0);
  }

  function changeEventScope(update: Partial<EventScope>) {
    setScope(current => ({ ...current, ...update }));
    setPage(0);
  }

  function openSourceEvents(index: number) {
    pendingEventReturn.current = null;
    eventScrollBeforeSigma.current = null;
    resetEventFilters({ ...emptyScope, source: String(index) });
    setSourceOrigin(index);
    setSelectedEventIndex(null);
    focusEventFilter.current = true;
    setView("events");
  }

  function resetSigmaResults() {
    setSigmaResult(null);
    setSigmaPage(0);
    setSigmaInspection(null);
    pendingSigmaReturn.current = null;
    focusDetail.current = false;
  }

  function selectEvent(index: number, keyboardActivation: boolean) {
    if (keyboardActivation || window.matchMedia("(max-width: 600px)").matches) {
      if (index === selectedEventIndex) detailRef.current?.focus();
      else focusDetail.current = true;
    }
    setSelectedEventIndex(index);
  }

  function positionForEvent(eventIndex: number) {
    const event = events[eventIndex];
    if (!event) return null;
    const options = { ...appliedFilters, query: filter };
    const currentIndices = filter === deferredFilter ? filteredEventIndices : filterEvtxEventIndices(events, options);
    let position = currentIndices.indexOf(eventIndex);
    const filtersAdjusted = position < 0;
    let next = eventPosition;
    if (filtersAdjusted) {
      const matches = (filter: Partial<EventFilterOptions>) => filterEvtxEventIndices([event], { ...noEventFilters, ...filter }).length > 0;
      const nextOptions = {
        query: matches({ query: filter }) ? filter : "",
        eventIds: matches({ eventIds: eventIdFilter }) ? eventIdFilter : "",
        level: matches({ level: levelFilter }) ? levelFilter : "all",
        channel: matches({ channel: scope.channel }) ? scope.channel : "",
        range: matches({ range }) ? range : undefined,
        sourceEvents: matches({ sourceEvents }) ? sourceEvents : undefined,
      };
      position = filterEvtxEventIndices(events, nextOptions).indexOf(eventIndex);
      next = { ...eventPosition, filter: nextOptions.query, eventIds: nextOptions.eventIds, level: nextOptions.level,
        scope: { source: nextOptions.sourceEvents ? scope.source : "", channel: nextOptions.channel,
          from: nextOptions.range ? scope.from : "", through: nextOptions.range ? scope.through : "" } };
    }
    return { filtersAdjusted, position: { ...next, page: Math.floor(position / PAGE_SIZE), selectedIndex: eventIndex } };
  }

  function openSigmaEvent(eventIndex: number, matchIndex: number) {
    const target = positionForEvent(eventIndex);
    if (!target) return;
    sigmaFileRef.current += 1;
    setSigmaInspection({ matchIndex, sigmaScroll: scrollPosition(sigmaTableScroll.current), eventPosition, filtersAdjusted: target.filtersAdjusted });
    applyEventPosition(target.position);
    focusDetail.current = true;
    setView("events");
  }

  function restoreEventReview(nextView: View) {
    if (!sigmaInspection) return;
    applyEventPosition(sigmaInspection.eventPosition);
    pendingEventReturn.current = { scroll: eventScrollBeforeSigma.current ?? { top: 0, left: 0, outer: 0 } };
    setSigmaInspection(null);
    focusDetail.current = false;
    setView(nextView);
  }

  function returnToSigma() {
    if (!sigmaInspection) return;
    pendingSigmaReturn.current = sigmaInspection;
    setSigmaPage(Math.floor(sigmaInspection.matchIndex / SIGMA_PAGE_SIZE));
    restoreEventReview("sigma");
  }

  function openRecordEvent(eventIndex: number, trigger: HTMLButtonElement) {
    const target = positionForEvent(eventIndex);
    if (!target) return;
    pendingEventReturn.current = null;
    setRecordInspection({ trigger, eventScroll: scrollPosition(eventTableScroll.current),
      eventPosition, filtersAdjusted: target.filtersAdjusted });
    focusDetail.current = true;
    applyEventPosition(target.position);
  }

  function restoreRecordReview(nextView: View) {
    if (!recordInspection) return;
    applyEventPosition(recordInspection.eventPosition);
    pendingEventReturn.current = { scroll: recordInspection.eventScroll, trigger: nextView === "events" ? recordInspection.trigger : undefined };
    if (nextView === "sigma") eventScrollBeforeSigma.current = recordInspection.eventScroll;
    setRecordInspection(null);
    focusDetail.current = false;
    setView(nextView);
  }

  function selectView(nextView: View) {
    if (recordInspection) {
      restoreRecordReview(nextView);
      return;
    }
    if (sigmaInspection) {
      if (nextView === "sigma") returnToSigma();
      else restoreEventReview(nextView);
      return;
    }
    if (nextView === "sigma" && view !== "sigma" && !pendingEventReturn.current) {
      eventScrollBeforeSigma.current = view === "events" ? scrollPosition(eventTableScroll.current) : null;
    }
    setView(nextView);
  }

  const queueFiles = (files?: FileList | File[] | null, fromHandoff = false) => {
    if (!active) return [];
    runtime.reset();
    setSelectedFiles([]);
    setFailedFiles([]);
    const next = Array.from(files ?? []).filter((file) => file.size > 0 && (fromHandoff || /\.evtx$/i.test(file.name)));
    if (!next.length) {
      setSelectionError(t.select_one_or_more_evtx_files);
      return [];
    }
    const tooLarge = next.find((file) => file.size > MAX_FILE_BYTES);
    const total = next.reduce((sum, file) => sum + file.size, 0);
    if (tooLarge || total > MAX_TOTAL_BYTES) {
      setSelectionError(tooLarge
        ? (english ? `${tooLarge.name} exceeds 256 MiB.` : `${tooLarge.name} 超过 256 MiB。`)
        : (t.selected_files_exceed_512_mib_in_total));
      return [];
    }
    setSelectedFiles(next);
    setSelectionError("");
    return next;
  };

  const analyze = async (explicitFiles?: File[]) => {
    const files = explicitFiles ?? selectedFiles;
    if (!active || !files.length || (!explicitFiles && loading)) return;
    runtime.cancel();
    const startedAt = new Date().toISOString();
    setSelectionError("");
    setFailedFiles([]);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        const results: ParsedFile[] = [];
        for (const [index, file] of files.entries()) {
          signal.throwIfAborted();
          const source = fileDisplayPath(file);
          setProgress(english ? `Parsing ${index + 1}/${files.length}: ${source}` : `正在解析 ${index + 1}/${files.length}：${source}`);
          try {
            results.push(await runWorkerTask<EvtxWorkerRequest, EvtxFileAnalysis>({
              createWorker: () => new Worker(new URL("../features/evtx/evtx.worker.ts", import.meta.url), { type: "module" }),
              request: { action: "parse", source, file, maxRecords: MAX_RECORDS_PER_FILE },
              signal,
              timeoutMs: 180_000
            }));
          } catch (caught) {
            signal.throwIfAborted();
            results.push({ source, size: file.size, error: caught instanceof Error ? caught.message : String(caught) });
          }
        }
        signal.throwIfAborted();
        if (!results.some(isAnalysis)) {
          runtime.commit(requestId, () => setFailedFiles(results.filter((file): file is FailedFile => !isAnalysis(file))));
          throw new Error(t.noEventLogWasParsed);
        }
        runtime.commit(requestId, () => {
          stopSigmaRun();
          resetSigmaResults();
          eventScrollBeforeSigma.current = null;
          pendingEventReturn.current = null;
          setSigmaErrors([]);
          resetEventFilters();
          setRecordInspection(null);
          setSourceOrigin(null);
          setSelectedEventIndex(null);
          setParsedFiles(results);
          setAttachedFiles(new Map(results.flatMap((result, index) => isAnalysis(result) ? [[result, files[index]] as const] : [])));
          appliedFiles.current = files;
          setView("overview");
          workspace.save(persistableEvtxResults(results));
          const completedAt = new Date().toISOString();
          for (const [index, result] of results.entries()) {
            if (isAnalysis(result)) publishAnalysisResult("evtx", buildEvtxEnvelope(result, { startedAt, completedAt }), [files[index]]);
          }
        });
      }, { stage: "event log parsing" });
    } catch {
      // The runtime owns failure and cancellation state for this attempt.
    }
  };

  function stopSigmaRun() {
    sigmaAbortRef.current?.abort();
    sigmaAbortRef.current = null;
    setSigmaLoading(false);
  }

  const cancelSigma = () => {
    sigmaFileRef.current += 1;
    stopSigmaRun();
  };

  React.useEffect(() => {
    if (active) return;
    cancelSigma();
  }, [active]);

  const queueFilesRef = React.useRef(queueFiles);
  queueFilesRef.current = queueFiles;
  const analyzeRef = React.useRef(analyze);
  analyzeRef.current = analyze;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("evtx");
      if (handoff) {
        const files = queueFilesRef.current([handoff.file], true);
        if (files.length) void analyzeRef.current(files);
      }
    };
    consume();
    return subscribeToolHandoff("evtx", consume);
  }, [active]);

  const clear = () => {
    workspace.clear();
    clearAnalysisResult("evtx");
    runtime.reset();
    cancelSigma();
    setSelectedFiles([]);
    appliedFiles.current = null;
    setFailedFiles([]);
    setParsedFiles([]);
    setAttachedFiles(new Map());
    setSelectedEventIndex(null);
    resetSigmaResults();
    setRecordInspection(null);
    eventScrollBeforeSigma.current = null;
    pendingEventReturn.current = null;
    setSigmaErrors([]);
    resetEventFilters();
    setSelectionError("");
    if (inputRef.current) inputRef.current.value = "";
  };

  const loadSigma = () => {
    sigmaFileRef.current += 1;
    resetSigmaResults();
    const parsed = parseSigmaRules(sigmaText);
    setSigmaRules(parsed.rules);
    setSigmaErrors(parsed.errors);
  };

  function updateSigmaText(value: string) {
    sigmaFileRef.current += 1;
    stopSigmaRun();
    resetSigmaResults();
    setSigmaText(value);
    setSigmaRules([]);
    setSigmaErrors([]);
  }

  const openSigmaFile = async (file: File | undefined) => {
    if (!file || !active) return;
    const requestId = ++sigmaFileRef.current;
    if (file.size > MAX_SIGMA_FILE_BYTES) {
      setSigmaErrors([t.sigma_rule_file_exceeds_2_mib]);
      return;
    }
    try {
      const value = await file.text();
      if (!active || requestId !== sigmaFileRef.current) return;
      updateSigmaText(value);
    } catch (caught) {
      if (active && requestId === sigmaFileRef.current) setSigmaErrors([caught instanceof Error ? caught.message : String(caught)]);
    }
  };

  const runSigma = async () => {
    if (loading || !events.length) return;
    sigmaFileRef.current += 1;
    resetSigmaResults();
    const parsed = parseSigmaRules(sigmaText);
    setSigmaRules(parsed.rules);
    setSigmaErrors(parsed.errors);
    if (!parsed.rules.length) return;
    sigmaAbortRef.current?.abort();
    const controller = new AbortController();
    sigmaAbortRef.current = controller;
    setSigmaLoading(true);
    try {
      const sigmaEvents: SigmaEvent[] = events.map(({ eventId, recordId, provider, channel, computer, level, levelName, userId, processId, threadId, data }) =>
        ({ eventId, recordId, provider, channel, computer, level, levelName, userId, processId, threadId, data }));
      const result = await runWorkerTask<{ events: SigmaEvent[]; rules: SigmaRule[] }, ReturnType<typeof runSigmaRules>>({
        createWorker: () => new Worker(new URL("../features/evtx/sigma.worker.ts", import.meta.url), { type: "module" }),
        request: { events: sigmaEvents, rules: parsed.rules },
        signal: controller.signal,
        timeoutMs: 60_000
      });
      if (!active || sigmaAbortRef.current !== controller) return;
      setSigmaResult(result);
      setSigmaErrors([...parsed.errors, ...result.errors]);
    } catch (caught) {
      if (sigmaAbortRef.current === controller && !(caught instanceof DOMException && caught.name === "AbortError")) {
        setSigmaErrors([...parsed.errors, caught instanceof Error ? caught.message : String(caught)]);
      }
    } finally {
      if (sigmaAbortRef.current === controller) {
        sigmaAbortRef.current = null;
        setSigmaLoading(false);
      }
    }
  };

  const views: View[] = ["overview", "events", "sigma", "files"];
  const labels: Record<View, [string, string]> = {
    overview: ["概览", "Overview"], events: ["事件", "Events"], sigma: ["Sigma", "Sigma"], files: ["来源文件", "Files"]
  };
  const sigmaNavigation = sigmaInspection && <>
    <AButton variant="text" onClick={returnToSigma}>{t.evtxBackToSigma}</AButton>
    <AButton variant="text" onClick={() => restoreEventReview("events")}>{t.evtxResumeEventReview}</AButton>
  </>;
  const recordNavigation = recordInspection && <AButton variant="text" onClick={() => restoreRecordReview("events")}>{t.evtxBackToRecordMatches}</AButton>;
  const exportEvents = () => {
    const csv = evtxEventsToCsv(filteredEventIndices.map(index => events[index]), event => {
      const index = eventSources.get(event)?.index;
      return index === undefined ? undefined : index + 1;
    });
    downloadTextFile(`evtx-events-${Date.now()}.csv`, csv, "text/csv;charset=utf-8");
  };

  return (
    <div className={`tool-grid evtx-workbench ${parsedFiles.length ? "has-evtx" : "empty-evtx"}`}>
      <section className="tool-panel wide-panel">
        <ToolPanelHeader title={t.windows_event_logs} actions={<AButton variant="text" disabled={!selectedFiles.length && !parsedFiles.length && !error} onClick={clear}>{t.clear}</AButton>} />
        <input className="hidden-file-input" ref={inputRef} type="file" accept=".evtx" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => { queueFiles(event.currentTarget.files); event.currentTarget.value = ""; }} />
        <div className="desktop-drop-zone" role="button" tabIndex={0} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") inputRef.current?.click(); }} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
          const files = takeToolDropFiles(event, true);
          if (files) queueFiles(files);
        }}>
          <strong>{selectedFiles.length ? (english ? `${selectedFiles.length} EVTX file(s)` : `已选择 ${selectedFiles.length} 个 EVTX 文件`) : (t.select_evtx_files)}</strong>
          <span>{selectedFiles.length ? formatBytes(selectedFiles.reduce((sum, file) => sum + file.size, 0)) : ".evtx"}</span>
        </div>
        <div className="button-row">
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.select_files}</AButton>
          <AButton variant="filled" disabled={!selectedFiles.length || loading} onClick={() => void analyze()}>{t.parse_logs}</AButton>
          {loading && <AButton variant="outlined" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}
        </div>
        <FileSelectionSummary names={parsedFiles.map(file => file.source)} label={t.currentSourceFiles} />
        {!loading && selectedFiles !== appliedFiles.current && <FileSelectionSummary names={selectedFiles.map(fileDisplayPath)} label={t.pendingSourceFiles} />}
        {loading && <><ALinearProgress /><div className="tool-loading-state file-open-feedback" role="status">{progress}</div></>}
        {cancelled && <p className="tool-storage-note file-open-feedback" role="status" data-file-state="cancelled">
          {t.workspaceTaskCancelled}{analyses.length > 0 && <span className="file-open-retained">{t.retainedPreviousAnalysis}</span>}
        </p>}
        {error && <ErrorNotice message={error}>{analyses.length > 0 && <p>{t.retainedPreviousAnalysis}</p>}</ErrorNotice>}
        {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
        {!!failedFiles.length && <details className="tool-storage-note file-open-feedback">
          <summary>{t.batchSourceDetails}</summary>
          <ul>{failedFiles.map((file, index) => <li key={`${index}:${file.source}`}>{file.source} · {file.error}</li>)}</ul>
        </details>}
      </section>

      {parsedFiles.length > 0 && <section className="tool-panel wide-panel evtx-results-panel">
        <ToolPanelHeader title={t.event_log_results} subtitle={`${events.length.toLocaleString()} ${t.events}`} actions={view === "events" ? <>
          {!selectedEvent && sigmaNavigation}
          {!selectedEvent && recordNavigation}
          {sourceOrigin !== null && scope.source === String(sourceOrigin) && <AButton variant="text" className="source-list-return" onClick={() => {
            focusSourceButton.current = true;
            selectView("files");
          }}>{t.backToSourceFile}</AButton>}
          <AButton variant="outlined" disabled={!filteredEventIndices.length || filter !== deferredFilter} onClick={exportEvents}>{t.exportCsv}</AButton>
        </> : undefined} />
        <ASegmentedGroup className="evtx-tabs" value={view} selects="single">{views.map((item) => <ASegmentedButton key={item} value={item} onClick={() => selectView(item)}>{labels[item][english ? 1 : 0]}{item === "events" ? ` (${events.length})` : item === "sigma" && sigmaCount ? ` (${sigmaCount})` : ""}</ASegmentedButton>)}</ASegmentedGroup>

        {view === "overview" && <InfoTable rows={[
          [t.parsed_files, `${analyses.length}/${parsedFiles.length}`],
          [t.events_2, events.length.toLocaleString()],
          [t.time_range, firstEvent ? `${firstEvent.timestamp} → ${lastEvent.timestamp}` : "--"],
          [t.providers, summary.providers.toLocaleString()],
          [t.channels_2, summary.channels.length.toLocaleString()],
          [t.skipped_records, String(analyses.reduce((sum, file) => sum + file.skippedRecords, 0))],
          [t.record_limit, analyses.some((file) => file.truncated) ? (english ? `${MAX_RECORDS_PER_FILE.toLocaleString()} per file (reached)` : `每文件 ${MAX_RECORDS_PER_FILE.toLocaleString()}（已达到）`) : (english ? `${MAX_RECORDS_PER_FILE.toLocaleString()} per file` : `每文件 ${MAX_RECORDS_PER_FILE.toLocaleString()}`)]
        ]} />}

        {view === "files" && <ResponsiveDataTable
          scrollClassName="evtx-event-table-scroll"
          headings={[t.sourceFile, t.fileSize, t.version, t.chunks, t.events_2, t.status]}
          rows={parsedFiles.map((file, index) => ({
            key: `${index}:${file.source}`,
            cells: [isAnalysis(file) && file.events.length
              ? <button type="button" className="forensic-record-link evtx-source-link" title={file.source}
                ref={index === sourceOrigin ? sourceButton : undefined}
                aria-label={t.evtxViewSourceEvents.replace("{source}", sourceLabels[index])} onClick={() => openSourceEvents(index)}>{sourceLabels[index]}</button>
              : sourceLabels[index], formatBytes(file.size), ...(isAnalysis(file)
              ? [file.version, file.chunkCount, `${file.parsedRecords}${file.truncated ? "+" : ""}`, file.dirty ? t.dirty_log : t.parsed]
              : ["--", "--", 0, file.error])],
          }))} />}

        {view === "events" && <>
          {sigmaInspection?.filtersAdjusted && <p className="tool-storage-note" role="status">{t.evtxSigmaFiltersAdjusted}</p>}
          {recordInspection?.filtersAdjusted && <p className="tool-storage-note" role="status">{t.evtxRecordFiltersAdjusted}</p>}
          {events.length > 0 && <div hidden={Boolean(sigmaInspection || recordInspection)}>
            <EvtxRecordLookup events={events} sourceLabel={sourceLabel} onOpen={openRecordEvent} t={t} />
          </div>}
          <div className="evtx-filter-row">
            <input ref={eventFilterInput} className="text-input" value={filter} onChange={(event) => { setFilter(event.currentTarget.value); setPage(0); }} placeholder={t.filter_provider_message_computer_or_event_data} aria-label={t.filter_events} />
            <input className="text-input evtx-event-id-filter" title="4624, 4625" value={eventIdFilter} onChange={(event) => { setEventIdFilter(event.currentTarget.value.replace(/[^\d,\s]/g, "")); setPage(0); }} placeholder="Event ID" aria-label="Event ID" />
            <ASelect aria-label={t.level} value={levelFilter} onChange={(value) => { setLevelFilter(String(value)); setPage(0); }} options={[{ value: "all", label: t.all_levels }, ...[1, 2, 3, 4, 5].map((level) => ({ value: String(level), label: `${level} · ${["", "Critical", "Error", "Warning", "Information", "Verbose"][level]}` }))]} />
            {(filter || eventIdFilter || levelFilter !== "all" || scope.source || scope.channel || scope.from || scope.through)
              && <AButton variant="text" onClick={() => resetEventFilters()}>{t.evtxClearFilters}</AButton>}
            <span className="evtx-filter-count" role="status">{filteredEventIndices.length.toLocaleString()}/{events.length.toLocaleString()}</span>
          </div>
          <div className="evtx-event-scope">
            <div className="stack-label"><span>{t.sourceFile}</span>
              <ASelect aria-label={t.sourceFile} className="evtx-source-filter" value={scope.source}
                showSearch optionFilterProp="label" options={[{ value: "", label: t.filterAllSources }, ...sourceOptions]}
                onChange={(source: string) => changeEventScope({ source })} />
            </div>
            <div className="stack-label"><span>{t.channel}</span>
              <ASelect aria-label={t.channel} className="evtx-channel-filter" value={scope.channel}
                showSearch optionFilterProp="label"
                options={[{ value: "", label: t.evtxAllChannels }, ...summary.channels.map(channel => ({ value: channel, label: channel }))]}
                onChange={(channel: string) => changeEventScope({ channel })} />
            </div>
            <label className="stack-label">{t.filterFromUtc}<input className="text-input" type="date" value={scope.from}
              aria-invalid={range === null} aria-describedby={range === null ? dateRangeError : undefined}
              onChange={event => changeEventScope({ from: event.currentTarget.value })} /></label>
            <label className="stack-label">{t.filterThroughUtc}<input className="text-input" type="date" value={scope.through}
              aria-invalid={range === null} aria-describedby={range === null ? dateRangeError : undefined}
              onChange={event => changeEventScope({ through: event.currentTarget.value })} /></label>
          </div>
          {range && <p className="tool-storage-note">{t.filterExcludeUndated}</p>}
          {range === null ? <p className="analysis-text-warn" id={dateRangeError} role="alert">{t.filterInvalidDateRange}</p> : visibleEventIndices.length ? <PagedResults
            t={t} label={t.events} page={eventPage} pageSize={PAGE_SIZE} total={filteredEventIndices.length} scope={filteredEventIndices}
            className="evtx-pagination" onPageChange={setPage}>
            <ResponsiveDataTable
              label={t.events} className="evtx-event-table" scrollClassName="evtx-event-table-scroll"
              scrollRef={eventTableScroll}
              headings={[t.time, "Event ID", t.provider, t.level, t.computer, t.summary]}
              pagination={{ first: firstVisibleEvent, total: filteredEventIndices.length }}
              rows={visibleEventIndices.map((index, offset) => {
                const event = events[index];
                const selected = index === selectedEventIndex;
                return {
                  key: index,
                  selected,
                  onClick: event => selectEvent(index, event.detail === 0),
                  cells: [
                    event.timestamp || "--",
                    <button type="button" className="forensic-record-link" aria-pressed={selected} ref={selected ? selectedEventButton : undefined}
                      aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveEventFocus(event, firstVisibleEvent + offset)}>
                      {event.eventId ?? "--"}
                    </button>,
                    <span title={event.provider}>{event.provider || "--"}</span>,
                    event.levelName, event.computer || "--", <span title={event.message}>{event.message || "--"}</span>,
                  ],
                };
              })}
            />
          </PagedResults> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
          {selectedEvent && <div className="evtx-event-detail" ref={detailRef} tabIndex={-1} onKeyDown={event => {
            if (event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            const target = event.target;
            if (target instanceof HTMLElement && (target.isContentEditable || target.closest("input, textarea, select"))) return;
            event.preventDefault();
            event.stopPropagation();
            focusEventLocation(selectedEventButton.current);
          }}>
            <ToolPanelHeader title={`${selectedEvent.provider || "Event"} · ${selectedEvent.eventId ?? "--"}`}
              subtitle={`#${selectedEvent.recordId} · ${sourceLabel(selectedEvent)}`} actions={<>
                {sigmaNavigation}
                {recordNavigation}
                <AButton variant="text" aria-keyshortcuts="Escape" onClick={() => focusEventLocation(selectedEventButton.current)}>{t.backToResultRow}</AButton>
              </>} />
            <InfoTable rows={[[t.time, selectedEvent.timestamp || "--"], [t.channel, selectedEvent.channel || "--"],
              [t.computer, selectedEvent.computer || "--"], ["User / Process / Thread",
                `${selectedEvent.userId || "--"} / ${selectedEvent.processId || "--"} / ${selectedEvent.threadId || "--"}`]]} />
            {Object.keys(selectedEvent.data).length > 0 && <ResponsiveDataTable scrollClassName="evtx-data-table"
              headings={[t.field, t.httpHeaderValue]} rows={Object.entries(selectedEvent.data).map(([key, value]) => ({ key, cells: [key, value] }))} />}
            <EvtxEventSource key={selectedEventIndex} event={selectedEvent} log={selectedSource?.log}
              file={selectedSource && attachedFiles.get(selectedSource.log)} onAttach={file => {
                if (selectedSource) setAttachedFiles(current => new Map(current).set(selectedSource.log, file));
              }} t={t} />
          </div>}
        </>}

        {view === "sigma" && <div className="evtx-sigma-workspace">
          <input className="hidden-file-input" ref={sigmaInputRef} type="file" accept=".yml,.yaml,text/yaml" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void openSigmaFile(file); }} />
          <ToolPanelHeader title={t.local_sigma_matcher} subtitle={sigmaRules.length ? `${sigmaRules.length} ${t.rule_s_loaded}` : undefined}
            actions={<>
              <AButton variant="outlined" onClick={() => sigmaInputRef.current?.click()}>{t.open_rules}</AButton>
              <AButton variant="outlined" disabled={!sigmaText.trim() || sigmaLoading} onClick={loadSigma}>{t.validate}</AButton>
              <AButton variant="filled" disabled={!sigmaText.trim() || !events.length || loading || sigmaLoading}
                onClick={runSigma}>{sigmaLoading ? t.running : t.run_rules}</AButton>
              {sigmaLoading && <AButton variant="text" onClick={stopSigmaRun}>{t.cancelEdit}</AButton>}
            </>} />
          {sigmaLoading && <ALinearProgress />}
          <AutoTextarea className="single-textarea mono-textarea evtx-sigma-editor" aria-label={t.local_sigma_matcher}
            value={sigmaText} onChange={(event) => updateSigmaText(event.currentTarget.value)} placeholder={t.paste_one_or_more_sigma_yaml_rules} />
          {sigmaErrors.length > 0 && <ErrorNotice message={sigmaErrors.join("\n")} />}
          {sigmaResult?.limitReached && <div className="pcap-stream-notice" role="status">{t.evtxSigmaLimit.replace("{limit}", sigmaCount.toLocaleString())}</div>}
          {sigmaResult && sigmaCount > 0 && <>
            {sigmaCount <= SIGMA_PAGE_SIZE && <p className="paged-results-range" role="status">1–{sigmaCount} / {sigmaCount}</p>}
            <PagedResults t={t} label={t.evtxSigmaMatches} page={sigmaPage} pageSize={SIGMA_PAGE_SIZE} total={sigmaCount} scope={sigmaMatches}
              className="evtx-pagination" onPageChange={setSigmaPage}>
              <ResponsiveDataTable label={t.evtxSigmaMatches} scrollClassName="evtx-sigma-matches" scrollRef={sigmaTableScroll}
                headings={[t.rule, t.level, t.time, t.evtxSourceEvent, t.provider, t.summary]}
                pagination={{ first: firstVisibleMatch, total: sigmaCount }}
                rows={sigmaMatches.slice(firstVisibleMatch, firstVisibleMatch + SIGMA_PAGE_SIZE).map((match, offset) => {
                  const event = events[match.eventIndex];
                  const matchIndex = firstVisibleMatch + offset;
                  return {
                    key: matchIndex,
                    cells: [match.ruleTitle, match.level || "--", event.timestamp || "--",
                      <button type="button" className="forensic-record-link" data-sigma-match-index={matchIndex}
                        aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveMatchFocus(event, matchIndex)}
                        onClick={() => openSigmaEvent(match.eventIndex, matchIndex)}>{event.eventId ?? "--"} · #{event.recordId}</button>,
                      event.provider || "--", event.message || "--"],
                  };
                })} />
            </PagedResults>
          </>}
          {sigmaResult && !sigmaCount && !sigmaErrors.length && <div className="empty-state" role="status">{t.no_rule_matches}</div>}
        </div>}
      </section>}
    </div>
  );
}
