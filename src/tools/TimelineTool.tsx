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
import { fileDisplayPath } from "../utils/filePaths";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AutoTextarea } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { evidenceIdForFile } from "../core/evidence/identity";
import { setCurrentEvidenceFiles } from "../features/reporter/evidence";
import { rememberTimelineEvents, timelineTimeBasisLabel } from "../features/reporter/timeline";
import { MAX_TIMELINE_TEXT_BYTES, TIMELINE_PASTED_SOURCE as PASTED_SOURCE, timelineJson, timelineUtcDayRange, type TimelineAnalysis, type TimelineFilters, type TimelineSource } from "../features/timeline/analysis";
import { TimelineRangeOptions, TimelineZoneOptions, type TimelineZoneControls } from "../features/timeline/TimelineOptions";
import { TimelineSourceInspector, type TimelineSourceView } from "../features/timeline/SourceInspector";
import { formatTimelineDuration, timelineToCsv, type TimelineEventOrder, type TimestampBatchRange } from "../features/timestamp/analyzer";
import { normalizeTimeOffset, type AssumedTimeZone } from "../features/timestamp/civilTime";
import type { TimelineWorkerRequest } from "../features/timestamp/timestamp.worker";
import { copy } from "../i18n";
import type { TimelineEvent } from "../models";
import { downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const PAGE_SIZE = 50;
const EMPTY_EVENTS: TimelineEvent[] = [];
const MAX_TIMELINE_FILE_BYTES = 16 * 1024 * 1024;
const MAX_TIMELINE_TOTAL_BYTES = 64 * 1024 * 1024;
const SEARCH_DELAY_MS = 200;
const PARSE_TIMEOUT_PER_SOURCE_MS = 120_000;

type CompletedTimeline = { sourceList: TimelineSource[]; range?: TimestampBatchRange; filters?: TimelineFilters;
  order: TimelineEventOrder; analysis: TimelineAnalysis };

function isAssumedTimeZone(value: unknown): value is AssumedTimeZone {
  return value === "system" || value === "Z" || (typeof value === "string" && normalizeTimeOffset(value) === value);
}

export function TimelineTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [input, setInput] = useStoredState("timeline.input.v3", "");
  const [source, setSource] = useStoredState("timeline.source.v3", t.pasted_text);
  const [defaultZone, setDefaultZone] = useStoredState<AssumedTimeZone>("timeline.assumedZone.v1", "system", isAssumedTimeZone);
  const [sourceZones, setSourceZones] = React.useState<Record<string, AssumedTimeZone | undefined>>({});
  const [defaultSyslogYear, setDefaultSyslogYear] = React.useState<number>();
  const [sourceSyslogYears, setSourceSyslogYears] = React.useState<Record<string, number | undefined>>({});
  const [range, setRange] = React.useState<TimestampBatchRange>();
  const [sourceView, setSourceView] = React.useState<TimelineSourceView | null>(null);
  const [{ files, intakeError }, setIntake] = React.useState<{ files: File[]; intakeError: string }>({ files: [], intakeError: "" });
  useWorkspaceSessionData(files.length > 0);
  const [query, setQuery] = React.useState("");
  const [format, setFormat] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState("");
  const [sortMode, setSortMode] = React.useState<TimelineEventOrder>("time");
  const { status: taskStatus, error: taskError, run: runTask, commit: commitTask, reset: resetTask, cancel: cancelTask } =
    useToolRuntime("timeline", active, { background: true });
  const [retryCount, setRetryCount] = React.useState(0);
  const [page, setPage] = React.useState(0);
  const [dragActive, setDragActive] = React.useState(false);
  const [textError, setTextError] = React.useState("");
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const workbenchRef = React.useRef<HTMLDivElement | null>(null);
  const scanStatusRef = React.useRef<HTMLSpanElement>(null);
  const zoneControls = React.useRef<TimelineZoneControls>(null);
  const rangeSummary = React.useRef<HTMLElement>(null);
  const sourceViewTrigger = React.useRef<HTMLElement | null>(null);
  const deferredInput = React.useDeferredValue(input);
  const waitingForInput = input !== deferredInput;
  const hasInput = Boolean(input.trim() || files.length);
  const pastedLabel = /^(?:pasted text|粘贴文本)?$/i.test(source) ? t.pasted_text : source;
  const fileSources = React.useMemo(() => files.map((file) => {
    const id = evidenceIdForFile(file);
    return { id, name: fileDisplayPath(file), content: file,
      size: file.size, lastModified: file.lastModified, assumedZone: sourceZones[id] ?? defaultZone,
      syslogYear: sourceSyslogYears[id] ?? defaultSyslogYear };
  }), [files, sourceZones, defaultZone, sourceSyslogYears, defaultSyslogYear]);
  const parsedSources = React.useMemo<TimelineSource[]>(() => deferredInput.trim()
    ? [...fileSources, { name: pastedLabel, content: deferredInput, size: new TextEncoder().encode(deferredInput).byteLength,
      lastModified: 0, assumedZone: defaultZone, syslogYear: defaultSyslogYear }]
    : fileSources, [deferredInput, fileSources, pastedLabel, defaultZone, defaultSyslogYear]);
  const sourceLabel = parsedSources.length === 1 ? parsedSources[0].name
    : parsedSources.length > 1 ? t.timeline_source_count.replace("{count}", String(parsedSources.length)) : undefined;
  const sourcesById = React.useMemo(() => {
    const occurrences = new Map<string, number>();
    const totals = new Map<string, number>();
    for (const item of parsedSources) totals.set(item.name, (totals.get(item.name) ?? 0) + 1);
    return new Map(parsedSources.map((item) => {
      const occurrence = (occurrences.get(item.name) ?? 0) + 1;
      occurrences.set(item.name, occurrence);
      const label = (totals.get(item.name) ?? 0) > 1 ? `${item.name} (${occurrence})` : item.name;
      return [item.id ?? PASTED_SOURCE, label];
    }));
  }, [parsedSources]);
  const sourceOrder = React.useMemo(() => new Map(parsedSources.map((item, index) => [item.id ?? PASTED_SOURCE, index])), [parsedSources]);
  const safeSourceFilter = sourcesById.has(sourceFilter) ? sourceFilter : "";
  const searchText = query.trim();
  const filters = React.useMemo<TimelineFilters | undefined>(() => searchText || format || safeSourceFilter
    ? { query: searchText || undefined, format: format || undefined, source: safeSourceFilter || undefined }
    : undefined, [searchText, format, safeSourceFilter]);
  const [completed, setCompleted] = React.useState<CompletedTimeline | null>(null);
  const sameSources = !waitingForInput && completed?.sourceList === parsedSources ? completed : null;
  const previous = sameSources?.range === range ? sameSources : null;
  const candidate = previous?.filters === filters ? previous : null;
  const retainedAll = candidate && candidate.analysis.matchingTotal <= candidate.analysis.events.length;
  const orderForWorker = retainedAll ? candidate.order : sortMode;
  const result = candidate?.order === orderForWorker ? candidate : null;
  const analysis = result?.analysis;
  const plan = React.useMemo(() => ({
    request: !waitingForInput && parsedSources.length
      ? { action: "timeline", sources: parsedSources, range, filters, order: orderForWorker } satisfies TimelineWorkerRequest
      : null,
    retryCount,
  }), [waitingForInput, parsedSources, range, filters, orderForWorker, retryCount]);
  const launched = React.useRef<typeof plan | null>(null);
  const cancelled = !result && launched.current === plan && taskStatus === "cancelled";
  const failed = !result && launched.current === plan && taskStatus === "error";
  const parsing = active && hasInput && !result && !cancelled && !failed;
  const preview = cancelled || failed ? sameSources : null;
  const displayedAnalysis = analysis ?? preview?.analysis;
  const events = displayedAnalysis?.events ?? EMPTY_EVENTS;
  const availableFormats = previous?.analysis?.formats ?? [];
  const formats = format && !availableFormats.includes(format) ? [...availableFormats, format] : availableFormats;
  const sortedEvents = React.useMemo(() => {
    if (!analysis || sortMode === analysis.order) return events;
    if (sortMode === "time") return [...events].sort((a, b) => (a.epochMs ?? 0) - (b.epochMs ?? 0));
    const order = (event: TimelineEvent) => sourceOrder.get(event.sourceId ?? PASTED_SOURCE) ?? 0;
    return [...events].sort((a, b) => order(a) - order(b) || a.line - b.line || (a.column ?? 0) - (b.column ?? 0));
  }, [analysis, events, sortMode, sourceOrder]);
  const pageCount = Math.max(1, Math.ceil(sortedEvents.length / PAGE_SIZE));
  const visibleEvents = React.useMemo(() => sortedEvents.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE), [sortedEvents, page]);
  const { viewport: eventListRef, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page, pageSize: PAGE_SIZE, rows: sortedEvents, selector: ".timeline-event > summary", onPageChange: setPage,
  });
  const bounds = displayedAnalysis?.bounds;
  const span = bounds ? formatTimelineDuration((bounds.last - bounds.first) / 1000) : "--";

  React.useLayoutEffect(() => {
    const workbench = workbenchRef.current;
    const retainedView = workbench?.closest(".tool-retained-view");
    rememberTimelineEvents(retainedView, analysis?.events ?? EMPTY_EVENTS);
    setCurrentEvidenceFiles(workbench, files);
    return () => {
      rememberTimelineEvents(retainedView, []);
      setCurrentEvidenceFiles(workbench, []);
    };
  }, [analysis, files]);

  React.useLayoutEffect(() => {
    if (launched.current && launched.current !== plan) {
      launched.current = null;
      resetTask();
    }
  }, [plan, resetTask]);

  React.useEffect(() => {
    if (!hasInput) setCompleted(null);
  }, [hasInput]);

  React.useEffect(() => {
    const request = plan.request;
    if (!active || !request || result || launched.current === plan) return;
    const start = () => {
      launched.current = plan;
      let requestId = 0;
      void runTask(({ signal, requestId: id }) => {
        requestId = id;
        return runWorkerTask<TimelineWorkerRequest, TimelineAnalysis>({
          createWorker: () => new Worker(new URL("../features/timestamp/timestamp.worker.ts", import.meta.url), { type: "module" }),
          request, signal,
          timeoutMs: Math.min(2_147_483_647, PARSE_TIMEOUT_PER_SOURCE_MS * request.sources.length),
        });
      }).then(analysis => {
        commitTask(requestId, () => setCompleted({ sourceList: request.sources, range: request.range,
          filters: request.filters, order: request.order, analysis }));
      }).catch(() => { /* Reported by the workbench runtime. */ });
    };
    if (!request.filters?.query) {
      start();
      return;
    }
    const timer = window.setTimeout(start, SEARCH_DELAY_MS);
    return () => window.clearTimeout(timer);
  }, [active, commitTask, plan, result, runTask]);

  React.useEffect(() => {
    setPage(0);
  }, [filters, sortMode, parsedSources, range]);

  React.useEffect(() => {
    if (page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);


  const clear = () => {
    setSourceView(null);
    setInput("");
    setIntake({ files: [], intakeError: "" });
    setSource(t.pasted_text);
    setTextError("");
    setQuery("");
    setFormat("");
    setSourceFilter("");
    setSourceZones({});
    setDefaultSyslogYear(undefined);
    setSourceSyslogYears({});
    zoneControls.current?.resetDrafts();
    setRange(undefined);
    setSortMode("time");
    setPage(0);
  };

  const openSource = (event: TimelineEvent, trigger: HTMLElement, anchor: TimelineSourceView["anchor"] = "timestamp") => {
    const id = event.sourceId ?? PASTED_SOURCE;
    const original = parsedSources.find(item => (item.id ?? PASTED_SOURCE) === id);
    if (!original || event.column === undefined) return;
    sourceViewTrigger.current = trigger;
    setSourceView({ name: sourcesById.get(id) ?? original.name, content: original.content, query: (result ?? preview)?.filters?.query, anchor,
      location: { line: event.line, column: event.column, raw: event.raw } });
  };

  const changeSourceZone = (id: string, zone: AssumedTimeZone | undefined) => {
    if (!id) {
      if (zone) setDefaultZone(zone);
      return;
    }
    setSourceZones((current) => {
      if (current[id] === zone) return current;
      const next = { ...current };
      if (zone) next[id] = zone;
      else delete next[id];
      return next;
    });
  };

  const changeSyslogYear = (id: string, year: number | undefined) => {
    if (!id) {
      setDefaultSyslogYear(year);
      return;
    }
    setSourceSyslogYears((current) => {
      if (current[id] === year) return current;
      const next = { ...current };
      if (year === undefined) delete next[id];
      else next[id] = year;
      return next;
    });
  };

  const removeFile = (id: string, file: File) => {
    changeSourceZone(id, undefined);
    changeSyslogYear(id, undefined);
    setIntake((current) => ({ files: current.files.filter((existing) => existing !== file), intakeError: "" }));
  };

  const loadFiles = (incoming: FileList | File[] | null) => {
    if (!active) return;
    const selected = Array.from(incoming ?? []);
    setDragActive(false);
    if (!selected.length) return;
    setIntake((current) => {
      const oversized = selected.find((file) => file.size > MAX_TIMELINE_FILE_BYTES);
      if (oversized) return { ...current, intakeError: t.timeline_source_too_large.replace("{name}", oversized.name) };
      const nextFiles = [...new Set([...current.files, ...selected])];
      if (nextFiles.reduce((total, file) => total + file.size, 0) > MAX_TIMELINE_TOTAL_BYTES) {
        return { ...current, intakeError: t.selected_timeline_files_exceed_the_64_mib_total_limit };
      }
      return { files: nextFiles, intakeError: "" };
    });
  };

  const exportEvents = sortedEvents;

  return (
    <div ref={workbenchRef} className={`tool-grid timeline-simple-workbench ${hasInput ? "has-timeline" : "empty-timeline"}`}>
      <div className="tool-panel wide-panel timeline-simple-input-panel">
        <ToolPanelHeader
          title={t.timeline_input}
          subtitle={sourceLabel}
          actions={<>
            <AButton variant="outlined" onClick={() => fileInputRef.current?.click()}>{t.uploadTimeline}</AButton>
            <AButton variant="text" disabled={!hasInput} onClick={clear}>{t.clear}</AButton>
          </>}
        />
        <input ref={fileInputRef} type="file" multiple aria-hidden="true" tabIndex={-1} accept=".log,.txt,.csv,.json,.xml,text/*,application/json" onChange={(event) => { const files = Array.from(event.currentTarget.files ?? []); event.currentTarget.value = ""; void loadFiles(files); }} />
        <div
          className={`desktop-drop-zone timeline-simple-drop-zone ${dragActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => fileInputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              fileInputRef.current?.click();
            }
          }}
          onDragOver={(event) => {
            event.preventDefault();
            setDragActive(true);
          }}
          onDragLeave={() => setDragActive(false)}
          onDrop={(event) => {
            const files = takeToolDropFiles(event, true);
            if (files) void loadFiles(files);
          }}
        >
          <strong>{t.open_one_or_more_log_text_csv_or_json_files}</strong>
          <span>{t.or_paste_source_text_below}</span>
        </div>
        <label className="stack-label">
          {t.source_text}
          <AutoTextarea
            className="single-textarea timeline-simple-input"
            value={input}
            onChange={(event) => {
              if (new TextEncoder().encode(event.currentTarget.value).byteLength > MAX_TIMELINE_TEXT_BYTES) {
                setTextError(t.timeline_text_is_limited_to_32_mib);
                return;
              }
              setInput(event.currentTarget.value);
              setTextError("");
            }}
            placeholder={t.paste_logs_or_tabular_text_containing_timestamps}
          />
        </label>
        {files.length > 0 && <ul className="timeline-source-list" aria-label={t.timeline_imported_sources}>
          {fileSources.map((item) => <li key={item.id}>
            <span>{sourcesById.get(item.id ?? PASTED_SOURCE)}</span>
            <AButton variant="text" aria-label={t.timeline_remove_source.replace("{name}", sourcesById.get(item.id ?? PASTED_SOURCE) ?? item.name)}
              onClick={() => removeFile(item.id, item.content)}>
              {t.timeline_remove_file}
            </AButton>
          </li>)}
        </ul>}
        <TimelineZoneOptions t={t} defaultZone={defaultZone} sourceZones={sourceZones} onChange={changeSourceZone}
          defaultSyslogYear={defaultSyslogYear} sourceSyslogYears={sourceSyslogYears} onYearChange={changeSyslogYear}
          controlsRef={zoneControls}
          sources={fileSources.map(({ id, name }) => ({ id, label: sourcesById.get(id) ?? name }))} />
        {intakeError && <ErrorNotice message={intakeError} />}
        {textError && <ErrorNotice message={textError} />}
      </div>

      {hasInput && (
        <div className="tool-panel wide-panel timeline-simple-results-panel">
          <ToolPanelHeader
            title={t.timelineEvents}
            subtitle={<span ref={scanStatusRef} tabIndex={-1} role="status">{parsing ? t.timeline_searching
              : cancelled ? t.timeline_scan_stopped
              : failed ? t.workspaceTaskFailed
              : t.timeline_search_count.replace("{matching}", String(analysis?.matchingTotal ?? 0)).replace("{total}", String(analysis?.total ?? 0))}</span>}
            actions={<>
              {((launched.current === plan && taskStatus === "running") || cancelled || failed) && <AButton variant="outlined"
                onClick={cancelled || failed ? () => {
                  scanStatusRef.current?.focus({ preventScroll: true });
                  setRetryCount(count => count + 1);
                } : cancelTask}>
                {cancelled || failed ? t.timeline_scan_retry : t.workspaceStopTask}
              </AButton>}
              <AButton variant="outlined" disabled={!analysis || !exportEvents.length} onClick={() => downloadTextFile(`timeline-${Date.now()}.csv`, timelineToCsv(exportEvents), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              <AButton variant="text" disabled={!analysis || !exportEvents.length} onClick={() => analysis && downloadTextFile(`timeline-${Date.now()}.json`, timelineJson(sourceLabel ?? "", exportEvents, analysis), "application/json;charset=utf-8")}>{t.exportJson}</AButton>
            </>}
          />
          {parsing && <ALinearProgress />}
          {failed && taskError && <ErrorNotice message={taskError.error} />}
          {preview && <p className="inline-note" role="status">{t.timeline_scan_previous_results}</p>}
          {analysis && analysis.matchingTotal > events.length && <p className="inline-note" role="status">
            {(sortMode === "line" ? t.timeline_source_order_limit : t.timeline_search_limit).replace("{shown}", String(events.length))}
          </p>}
          {range && analysis && <p className="inline-note" role="status">
            {t.timeline_utc_range_count.replace("{matching}", String(analysis.inRangeTotal)).replace("{total}", String(analysis.total))}
          </p>}
          {analysis?.outcomes.map((outcome) => "error" in outcome && <ErrorNotice
            key={outcome.source.id ?? PASTED_SOURCE}
            message={outcome.error === "TIMELINE_TEXT_TOO_LARGE" ? t.timeline_text_is_limited_to_32_mib
              : `${t.timeline_source_error.replace("{name}", sourcesById.get(outcome.source.id ?? PASTED_SOURCE) ?? outcome.source.name)} ${outcome.error}`}
          />)}
          {analysis?.outcomes.map((outcome) => {
            if ("error" in outcome) return null;
            const { missingYear, invalidTime } = outcome.unresolvedSyslog;
            if (!missingYear && !invalidTime) return null;
            const { id, name } = outcome.source;
            const label = sourcesById.get(id ?? PASTED_SOURCE) ?? name;
            return <div className="timeline-source-review" key={id ?? PASTED_SOURCE}>
              <div role="status">
                {missingYear > 0 && <p>{t.timeline_syslog_missing_year.replace("{name}", label).replace("{count}", String(missingYear))}</p>}
                {invalidTime > 0 && <p>{t.timeline_syslog_invalid_time.replace("{name}", label).replace("{count}", String(invalidTime))}</p>}
              </div>
              <AButton variant="outlined" onClick={() => zoneControls.current?.focusYear(id)}>
                {t.timeline_syslog_set_year}
              </AButton>
            </div>;
          })}
          <div className="timeline-simple-summary">
            <InfoTable rows={[
              [t.first, bounds ? new Date(bounds.first).toISOString() : "--"],
              [t.last, bounds ? new Date(bounds.last).toISOString() : "--"],
              [t.span, span]
            ]} />
          </div>
          <TimelineRangeOptions t={t} range={range} onChange={setRange} summaryRef={rangeSummary} />
          <div className="timeline-simple-toolbar">
            <input type="search" className="text-input" aria-label={t.timelineFilter} value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder={t.timelineFilter} />
            <ASelect value={format} onChange={(value) => setFormat(String(value))} aria-label={t.timelineFormats} options={[{ value: "", label: t.timelineFormatAll }, ...formats.map((item) => ({ value: item, label: item }))]} />
            {sourcesById.size > 1 && <ASelect value={safeSourceFilter} onChange={(value) => setSourceFilter(String(value))}
              aria-label={t.timeline_imported_sources} options={[{ value: "", label: t.timeline_all_sources },
                ...Array.from(sourcesById, ([value, label]) => ({ value, label }))]} />}
            <ASegmentedGroup className="timeline-simple-sort" value={sortMode} selects="single" aria-label={t.timeline_sort_order}>
              <ASegmentedButton value="time" onClick={() => setSortMode("time")}>{t.timelineSortTime}</ASegmentedButton>
              <ASegmentedButton value="line" onClick={() => setSortMode("line")}>{t.timelineSortLine}</ASegmentedButton>
            </ASegmentedGroup>
          </div>

          {visibleEvents.length ? (
            <PagedResults t={t} label={t.timelineEvents} page={page} pageSize={PAGE_SIZE} total={sortedEvents.length}
              scope={sortedEvents} onPageChange={setPage}>
              <ul ref={eventListRef} className="timeline-simple-scroll timeline-event-list" role="list" data-report-output>
                {visibleEvents.map((event, row) => {
                  const eventSource = sourcesById.get(event.sourceId ?? PASTED_SOURCE) ?? event.source;
                  const line = event.column == null ? String(event.line) : `${event.line}:${event.column}`;
                  const utcDay = event.epochMs === undefined ? null : timelineUtcDayRange(event.epochMs);
                  return <li key={event.id}>
                    <details className="timeline-event">
                      <summary aria-keyshortcuts={pagedRowShortcuts}
                        onKeyDown={key => moveRowFocus(key, page * PAGE_SIZE + row)}>
                        <time dateTime={event.iso}>{event.iso}</time>
                        <span className="timeline-event-origin">
                          <span className="timeline-event-source" title={eventSource}>{eventSource}</span>
                          <span className="timeline-event-position">{t.timeline_event_coordinates.replace("{position}", line)}</span>
                        </span>
                        <span className="timeline-event-format">{event.format}</span>
                      </summary>
                      <div className="timeline-event-detail">
                        <InfoTable rows={[
                          [t.timelineSource, eventSource],
                          [t.timeline_event_location, line],
                          [t.timeline_computer_time, event.local],
                          [t.raw_value, event.raw],
                          ...(event.timeBasis ? [[t.timeline_basis, timelineTimeBasisLabel(event.timeBasis, t)] as [string, string]] : []),
                        ]} />
                        <pre className="result-box timeline-simple-context">{event.context}</pre>
                        {event.contextTruncated && <p className="inline-note">{t.timeline_context_excerpt}</p>}
                        <div className="action-row">
                          <AButton variant="outlined" onClick={click => openSource(event, click.currentTarget)}>{t.timeline_open_source}</AButton>
                          {utcDay && <AButton variant="text" onClick={() => {
                            setRange(utcDay);
                            rangeSummary.current?.focus();
                          }}>{t.timeline_filter_utc_day}</AButton>}
                          <AButton variant="text" onClick={() => void copyText(event.iso)}>{t.copy_iso}</AButton>
                          <AButton variant="text" onClick={() => void copyText(event.context)}>{t.copy_context}</AButton>
                        </div>
                        {event.matchingContext && <>
                          <p className="inline-note">{t.timeline_search_excerpt.replace("{column}", String(event.matchingContext.column))}</p>
                          <pre className="result-box timeline-simple-context">{event.matchingContext.text}</pre>
                          <div className="action-row">
                            <AButton variant="outlined" onClick={click => openSource(event, click.currentTarget, "keyword")}>{t.timeline_open_keyword}</AButton>
                            <AButton variant="text"
                            onClick={() => event.matchingContext && void copyText(event.matchingContext.text)}>{t.timeline_copy_search_excerpt}</AButton></div>
                        </>}
                      </div>
                    </details>
                  </li>;
                })}
              </ul>
            </PagedResults>
          ) : analysis && <div className="empty-state">{analysis.total ? t.timeline_no_filter_matches : t.no_timestamps_found}</div>}

        </div>
      )}
      <TimelineSourceInspector t={t} active={active} view={sourceView} onClose={() => setSourceView(null)} onAfterClose={() => {
        if (active && sourceViewTrigger.current?.getClientRects().length) sourceViewTrigger.current.focus({ preventScroll: true });
      }} />

    </div>
  );
}
