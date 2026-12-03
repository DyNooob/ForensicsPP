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
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, ToolPanelHeader } from "../components/ui";
import { evidenceIdForFile } from "../core/evidence/identity";
import { setCurrentEvidenceFiles } from "../features/reporter/evidence";
import { rememberTimelineEvents, timelineBounds } from "../features/reporter/timeline";
import { analyzeTimelineSources, MAX_TIMELINE_TEXT_BYTES, timelineJson, type TimelineAnalysis, type TimelineSource } from "../features/timeline/analysis";
import { formatTimelineDuration, timelineToCsv } from "../features/timestamp/analyzer";
import type { TimestampWorkerRequest, TimestampWorkerResult } from "../features/timestamp/timestamp.worker";
import { copy } from "../i18n";
import type { TimelineEvent } from "../models";
import { downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

const PAGE_SIZE = 50;
const PASTED_SOURCE = "timeline-pasted-text";
const EMPTY_EVENTS: TimelineEvent[] = [];
const MAX_TIMELINE_FILE_BYTES = 16 * 1024 * 1024;
const MAX_TIMELINE_TOTAL_BYTES = 64 * 1024 * 1024;

export function TimelineTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [input, setInput] = useStoredState("timeline.input.v3", "");
  const [source, setSource] = useStoredState("timeline.source.v3", t.pasted_text);
  const [{ files, intakeError }, setIntake] = React.useState<{ files: File[]; intakeError: string }>({ files: [], intakeError: "" });
  const [query, setQuery] = React.useState("");
  const [format, setFormat] = React.useState("");
  const [sourceFilter, setSourceFilter] = React.useState("");
  const [sortMode, setSortMode] = React.useState<"time" | "line">("time");
  const [page, setPage] = React.useState(0);
  const [dragActive, setDragActive] = React.useState(false);
  const [textError, setTextError] = React.useState("");
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const workbenchRef = React.useRef<HTMLDivElement | null>(null);
  const deferredInput = React.useDeferredValue(input);
  const waitingForInput = input !== deferredInput;
  const hasInput = Boolean(input.trim() || files.length);
  const pastedLabel = /^(?:pasted text|粘贴文本)?$/i.test(source) ? t.pasted_text : source;
  const fileSources = React.useMemo<TimelineSource[]>(() => files.map((file) => ({
    id: evidenceIdForFile(file),
    name: file.webkitRelativePath || file.name,
    content: file,
    size: file.size,
    lastModified: file.lastModified
  })), [files]);
  const parsedSources = React.useMemo(() => deferredInput.trim()
    ? [...fileSources, { name: pastedLabel, content: deferredInput, size: new TextEncoder().encode(deferredInput).byteLength, lastModified: 0 }]
    : fileSources, [deferredInput, fileSources, pastedLabel]);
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
  const [completed, setCompleted] = React.useState<{ sourceList: TimelineSource[]; analysis: TimelineAnalysis } | null>(null);
  const completedRef = React.useRef<typeof completed>(null);
  const analysis = !waitingForInput && completed?.sourceList === parsedSources ? completed.analysis : null;
  const parsing = active && hasInput && !analysis;
  const events = analysis?.events ?? EMPTY_EVENTS;
  const safeSourceFilter = sourcesById.has(sourceFilter) ? sourceFilter : "";
  const formats = React.useMemo(() => Array.from(new Set(events.map((event) => event.format))).sort(), [events]);
  const safeFormat = formats.includes(format) ? format : "";
  const filteredEvents = React.useMemo(() => {
    const needle = query.trim().toLowerCase();
    const order = (event: TimelineEvent) => sourceOrder.get(event.sourceId ?? PASTED_SOURCE) ?? 0;
    const byLocation = (a: TimelineEvent, b: TimelineEvent) =>
      order(a) - order(b) || a.line - b.line || (a.column ?? 0) - (b.column ?? 0);
    return events
      .filter((event) => !safeFormat || event.format === safeFormat)
      .filter((event) => !safeSourceFilter || (event.sourceId ?? PASTED_SOURCE) === safeSourceFilter)
      .filter((event) => !needle || [event.iso, event.local, event.raw, event.format, event.source, event.context].some((part) => part.toLowerCase().includes(needle)))
      .sort((left, right) => sortMode === "line" ? byLocation(left, right)
        : (left.epochMs ?? 0) - (right.epochMs ?? 0) || byLocation(left, right));
  }, [events, safeFormat, query, safeSourceFilter, sortMode, sourceOrder]);
  const pageCount = Math.max(1, Math.ceil(filteredEvents.length / PAGE_SIZE));
  const visibleEvents = React.useMemo(() => filteredEvents.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE), [filteredEvents, page]);
  const { first: firstEvent, last: lastEvent } = React.useMemo(() => timelineBounds(events), [events]);
  const span = firstEvent?.epochMs != null && lastEvent?.epochMs != null
    ? formatTimelineDuration(Math.max(0, Math.floor((lastEvent.epochMs - firstEvent.epochMs) / 1000)))
    : "--";

  React.useLayoutEffect(() => {
    const workbench = workbenchRef.current;
    const retainedView = workbench?.closest(".tool-retained-view");
    rememberTimelineEvents(retainedView, events);
    setCurrentEvidenceFiles(workbench, files);
    return () => {
      rememberTimelineEvents(retainedView, []);
      setCurrentEvidenceFiles(workbench, []);
    };
  }, [events, files]);

  React.useEffect(() => {
    if (!active) return;
    if (!parsedSources.length) {
      completedRef.current = null;
      setCompleted(null);
      return;
    }
    if (completedRef.current?.sourceList === parsedSources) return;
    const controller = new AbortController();
    void analyzeTimelineSources(parsedSources, (request) => runWorkerTask<TimestampWorkerRequest, TimestampWorkerResult>({
      createWorker: () => new Worker(new URL("../features/timestamp/timestamp.worker.ts", import.meta.url), { type: "module" }),
      request,
      signal: controller.signal,
      timeoutMs: 120_000
    }), controller.signal).then((analysis) => {
      if (controller.signal.aborted) return;
      const result = { sourceList: parsedSources, analysis };
      completedRef.current = result;
      setCompleted(result);
    }).catch(() => {
      // Cancelling between files discards the unfinished run.
    });
    return () => controller.abort();
  }, [active, parsedSources]);

  React.useEffect(() => {
    setPage(0);
  }, [format, query, safeSourceFilter, sortMode, parsedSources]);

  React.useEffect(() => {
    if (page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);

  const clear = () => {
    setInput("");
    setIntake({ files: [], intakeError: "" });
    setSource(t.pasted_text);
    setTextError("");
    setQuery("");
    setFormat("");
    setSourceFilter("");
    setSortMode("time");
    setPage(0);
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

  const exportEvents = filteredEvents;
  const rangeStart = filteredEvents.length ? page * PAGE_SIZE + 1 : 0;
  const rangeEnd = Math.min((page + 1) * PAGE_SIZE, filteredEvents.length);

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
            event.preventDefault();
            void loadFiles(event.dataTransfer.files);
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
              onClick={() => setIntake((current) => ({ files: current.files.filter((file) => file !== item.content), intakeError: "" }))}>
              {t.timeline_remove_file}
            </AButton>
          </li>)}
        </ul>}
        {intakeError && <ErrorNotice message={intakeError} />}
        {textError && <ErrorNotice message={textError} />}
      </div>

      {hasInput && (
        <div className="tool-panel wide-panel timeline-simple-results-panel">
          <ToolPanelHeader
            title={t.timelineEvents}
            subtitle={`${filteredEvents.length}/${events.length} ${t.events}`}
            actions={<>
              <AButton variant="outlined" disabled={parsing || !exportEvents.length} onClick={() => downloadTextFile(`timeline-${Date.now()}.csv`, timelineToCsv(exportEvents), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              <AButton variant="text" disabled={parsing || !exportEvents.length} onClick={() => analysis && downloadTextFile(`timeline-${Date.now()}.json`, timelineJson(sourceLabel ?? "", exportEvents, analysis), "application/json;charset=utf-8")}>{t.exportJson}</AButton>
            </>}
          />
          {parsing && <ALinearProgress />}
          {analysis && analysis.total > events.length && <p className="inline-note" role="status">
            {t.timestamp_batch_limit.replace("{shown}", String(events.length)).replace("{total}", String(analysis.total))}
          </p>}
          {analysis?.outcomes.map((outcome) => "error" in outcome && <ErrorNotice
            key={outcome.source.id ?? PASTED_SOURCE}
            message={outcome.error === "TIMELINE_TEXT_TOO_LARGE" ? t.timeline_text_is_limited_to_32_mib
              : `${t.timeline_source_error.replace("{name}", sourcesById.get(outcome.source.id ?? PASTED_SOURCE) ?? outcome.source.name)} ${outcome.error}`}
          />)}
          <div className="timeline-simple-summary">
            <InfoTable rows={[
              [t.events_2, String(events.length)],
              [t.first, firstEvent?.iso ?? "--"],
              [t.last, lastEvent?.iso ?? "--"],
              [t.span, span]
            ]} />
          </div>
          <div className="timeline-simple-toolbar">
            <input className="text-input" aria-label={t.timelineFilter} value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder={t.timelineFilter} />
            <ASelect value={safeFormat} onChange={(value) => setFormat(String(value))} aria-label={t.timelineFormats} options={[{ value: "", label: t.timelineFormatAll }, ...formats.map((item) => ({ value: item, label: item }))]} />
            {sourcesById.size > 1 && <ASelect value={safeSourceFilter} onChange={(value) => setSourceFilter(String(value))}
              aria-label={t.timeline_imported_sources} options={[{ value: "", label: t.timeline_all_sources },
                ...Array.from(sourcesById, ([value, label]) => ({ value, label }))]} />}
            <ASegmentedGroup className="timeline-simple-sort" value={sortMode} selects="single">
              <ASegmentedButton value="time" onClick={() => setSortMode("time")}>{t.timelineSortTime}</ASegmentedButton>
              <ASegmentedButton value="line" onClick={() => setSortMode("line")}>{t.timelineSortLine}</ASegmentedButton>
            </ASegmentedGroup>
          </div>

          {visibleEvents.length ? (
            <ul className="timeline-simple-scroll timeline-event-list" role="list" data-report-output>
              {visibleEvents.map((event) => {
                const eventSource = sourcesById.get(event.sourceId ?? PASTED_SOURCE) ?? event.source;
                const line = event.column == null ? String(event.line) : `${event.line}:${event.column}`;
                return <li key={event.id}>
                  <details className="timeline-event">
                    <summary>
                      <time dateTime={event.iso}>{event.iso}</time>
                      <span className="timeline-event-origin">{eventSource} · {t.line} {line}</span>
                      <span className="timeline-event-format">{event.format}</span>
                    </summary>
                    <div className="timeline-event-detail">
                      <InfoTable rows={[
                        [t.local_time, event.local],
                        [t.raw_value, event.raw],
                      ]} />
                      <pre className="result-box timeline-simple-context">{event.context}</pre>
                      {event.contextTruncated && <p className="inline-note">{t.timeline_context_excerpt}</p>}
                      <div className="action-row">
                        <AButton variant="text" onClick={() => void copyText(event.iso)}>{t.copy_iso}</AButton>
                        <AButton variant="text" onClick={() => void copyText(event.context)}>{t.copy_context}</AButton>
                      </div>
                    </div>
                  </details>
                </li>;
              })}
            </ul>
          ) : !parsing && <div className="empty-state">{t.no_timestamps_found}</div>}

          {filteredEvents.length > PAGE_SIZE && (
            <div className="timeline-simple-pagination">
              <span>{rangeStart}-{rangeEnd} / {filteredEvents.length}</span>
              <div className="button-row compact-buttons">
                <AButton variant="text" disabled={page === 0} onClick={() => setPage((current) => Math.max(0, current - 1))}>{t.previous}</AButton>
                <AButton variant="text" disabled={page + 1 >= pageCount} onClick={() => setPage((current) => Math.min(pageCount - 1, current + 1))}>{t.next}</AButton>
              </div>
            </div>
          )}
        </div>
      )}

    </div>
  );
}
