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
import { AutoTextarea } from "../components/AutoTextarea";
import { SampleButton } from "../components/SampleButton";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ALinearProgress, ASelect, ASegmentedButton, ASegmentedGroup, ToolPanelHeader } from "../components/ui";
import {
  dateRows,
  MAX_TIMESTAMP_BATCH_CHARS,
  parseTimestampRows,
  timestampCandidateKey,
  timestampCandidateRows,
  timestampRowsToCsv,
  timelineToCsv
} from "../features/timestamp/analyzer";
import { copy } from "../i18n";
import { downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";
import type { TimestampWorkerRequest, TimestampWorkerResult } from "../features/timestamp/timestamp.worker";

type TimestampPage = "single" | "batch";

const batchPageSize = 20;
const emptyBatchEvents: TimestampWorkerResult["events"] = [];
const currentTimeFormats = [
  "Unix seconds", "Unix milliseconds", "Windows FILETIME", "Chrome/WebKit", ".NET ticks",
  "OLE Automation days", "Cocoa / CoreData seconds", "Mac HFS+ seconds", "GPS seconds",
  "LDAP / AD GeneralizedTime", "ISO"
];

export function TimestampTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [input, setInput] = useStoredState("timestamp.input.v3", "");
  const [batchInput, setBatchInput] = useStoredState("timestamp.batchInput.v3", "");
  const [submittedInput, setSubmittedInput] = useStoredState("timestamp.submittedInput.v3", "");
  const [submittedBatchInput, setSubmittedBatchInput] = useStoredState("timestamp.submittedBatchInput.v3", "");
  const [page, setPage] = React.useState<TimestampPage>(() => input.trim() ? "single" : batchInput.trim() ? "batch" : "single");
  useHomeToolDraft("timestamp", active, (draft) => {
    if (/\r|\n/.test(draft.trim())) {
      setBatchInput(draft); setSubmittedBatchInput(""); setPage("batch"); return;
    }
    setInput(draft);
    setSubmittedInput("");
    setPage("single");
  });
  const [selectedCandidateKey, setSelectedCandidateKey] = React.useState("");
  const [batchFilter, setBatchFilter] = React.useState("");
  const [batchFormat, setBatchFormat] = React.useState("");
  const [batchResult, setBatchResult] = React.useState<TimestampWorkerResult | null>(null);
  const batchEvents = batchResult?.events ?? emptyBatchEvents;
  const [batchPage, setBatchPage] = React.useState(0);
  const [batchParsing, setBatchParsing] = React.useState(false);
  const [batchError, setBatchError] = React.useState("");
  const [outputScope, setOutputScope] = React.useState<"common" | "all">("common");
  const english = t.waiting === "Waiting";
  const hasInput = Boolean(submittedInput.trim());

  const rows = React.useMemo(() => hasInput ? parseTimestampRows(submittedInput) : [], [hasInput, submittedInput]);
  const candidates = React.useMemo(() => timestampCandidateRows(rows), [rows]);
  const selectedCandidate = React.useMemo(() => {
    if (!candidates.length) return null;
    return candidates.find((candidate, index) => timestampCandidateKey(candidate, index) === selectedCandidateKey) ?? candidates[0];
  }, [candidates, selectedCandidateKey]);
  const conversions = React.useMemo(() => selectedCandidate ? dateRows(new Date(selectedCandidate[1])) : [], [selectedCandidate]);
  const commonConversionLabels = React.useMemo(() => new Set(["ISO", "Local", "UTC", "Unix seconds", "Unix milliseconds", selectedCandidate?.[0] ?? ""]), [selectedCandidate]);
  const visibleConversions = React.useMemo(() => outputScope === "all" ? conversions : conversions.filter(([label]) => commonConversionLabels.has(label)), [commonConversionLabels, conversions, outputScope]);
  const conversionMap = React.useMemo(() => new Map(conversions), [conversions]);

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
  const resetBatch = () => {
    setBatchResult(null);
    setBatchFilter("");
    setBatchFormat("");
    setBatchPage(0);
    setBatchError("");
  };

  React.useEffect(() => {
    const controller = new AbortController();
    if (!active) {
      setBatchParsing(false);
      return () => controller.abort();
    }
    if (!submittedBatchInput.trim()) {
      setBatchResult(null);
      setBatchParsing(false);
      setBatchError("");
      return () => controller.abort();
    }
    setBatchParsing(true);
    setBatchError("");
    void runWorkerTask<TimestampWorkerRequest, TimestampWorkerResult>({
      createWorker: () => new Worker(new URL("../features/timestamp/timestamp.worker.ts", import.meta.url), { type: "module" }),
      request: { source: submittedBatchInput, name: "timestamp batch" },
      signal: controller.signal,
      timeoutMs: 120_000
    }).then((result) => {
      if (!controller.signal.aborted) setBatchResult(result);
    }).catch((caught) => {
      if (!controller.signal.aborted) {
        setBatchResult(null);
        setBatchError(caught instanceof Error && caught.message.startsWith("TIMESTAMP_BATCH_TOO_LARGE:")
          ? (t.the_batch_input_exceeds_the_32_mib_limit)
          : caught instanceof Error ? caught.message : String(caught));
      }
    }).finally(() => {
      if (!controller.signal.aborted) setBatchParsing(false);
    });
    return () => controller.abort();
  }, [active, submittedBatchInput, t.the_batch_input_exceeds_the_32_mib_limit]);

  const setSingleValue = (value: string) => {
    setInput(value);
    setSubmittedInput(value);
    setSelectedCandidateKey("");
    setPage("single");
  };
  const [preset, setPreset] = React.useState(currentTimeFormats[0]);
  const applyPreset = () => {
    const current = new Date();
    const value = dateRows(current).find(([label]) => label === preset)?.[1] ?? current.toISOString();
    setSingleValue(value);
    const presetCandidates = timestampCandidateRows(parseTimestampRows(value));
    const index = presetCandidates.findIndex(([label]) => label === preset || (preset === "ISO" && label === "ISO / RFC3339"));
    if (index >= 0) setSelectedCandidateKey(timestampCandidateKey(presetCandidates[index], index));
  };
  const clearSingle = () => {
    setInput("");
    setSubmittedInput("");
    setSelectedCandidateKey("");
  };

  return (
    <div className={`tool-grid timestamp-workbench timestamp-simple-workbench ${hasInput || submittedBatchInput.trim() ? "has-timestamp" : "empty-timestamp"}`}>
      <ASegmentedGroup className="timestamp-page-tabs wide-panel" value={page} selects="single" aria-label={t.timestamp_workspace}>
        <ASegmentedButton value="single" onClick={() => setPage("single")}>{t.single_value}</ASegmentedButton>
        <ASegmentedButton value="batch" onClick={() => setPage("batch")}>{t.batch_extract}{batchEvents.length ? ` (${batchEvents.length})` : ""}</ASegmentedButton>
      </ASegmentedGroup>

      {page === "single" && <>
        <div className="tool-panel wide-panel timestamp-simple-input-panel">
          <ToolPanelHeader title={t.timestamp_input} actions={<><SampleButton toolId="timestamp" english={english} onLoad={(value) => { setInput(value); setSubmittedInput(""); }} /><AButton variant="text" disabled={!input && !hasInput} onClick={clearSingle}>{t.clear}</AButton></>} />
          <input className="text-input full-input" aria-label={t.timestamp_value} value={input} onKeyDown={(event) => {
            if (event.key === "Enter" && !event.nativeEvent.isComposing && input.trim()) setSingleValue(input);
          }} onChange={(event) => { setInput(event.currentTarget.value); setSubmittedInput(""); setSelectedCandidateKey(""); }} placeholder="1719705600 / 133638048000000000 / 20260706083045Z" />
          <div className="timestamp-preset-row">
            <ASelect aria-label={t.timestamp_format} value={preset} onChange={(value) => setPreset(String(value))} options={currentTimeFormats.map((label) => ({ value: label, label }))} />
            <AButton variant="outlined" onClick={applyPreset}>{t.use_current_time}</AButton>
            <AButton variant="filled" disabled={!input.trim()} onClick={() => setSingleValue(input)}>{t.convert}</AButton>
          </div>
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
          {selectedCandidate ? <div className="table-scroll compact-scroll"><table className="data-table timestamp-conversion-table"><thead><tr><th>{t.format}</th><th>{t.httpHeaderValue}</th><th>{t.copy}</th></tr></thead><tbody>
            {visibleConversions.map(([label, value]) => <tr key={`${label}-${value}`}><td>{label}</td><td className="mono-cell">{value}</td><td><AButton variant="text" disabled={!value || value === "--"} onClick={() => void copyText(value)}>{t.copy}</AButton></td></tr>)}
          </tbody></table></div> : <ErrorNotice message={t.unsupported_timestamp} />}
        </div>}

        {candidates.length > 1 && <details className="tool-panel wide-panel timestamp-simple-candidates-panel">
          <summary><span>{t.timestampCandidates}</span><small>{english ? `${candidates.length} possible interpretations` : `${candidates.length} 个可能解释`}</small></summary>
          <div className="table-scroll compact-scroll"><table className="data-table"><thead><tr><th>{t.format}</th><th>ISO</th><th>{t.copy}</th></tr></thead><tbody>{candidates.map((candidate, index) => {
            const key = timestampCandidateKey(candidate, index);
            const active = selectedCandidate?.[0] === candidate[0] && selectedCandidate?.[1] === candidate[1];
            return <tr className={active ? "selected-row" : ""} key={key}><td><AButton variant="text" aria-pressed={active} onClick={() => setSelectedCandidateKey(key)}>{candidate[0]}</AButton></td><td>{candidate[1]}</td><td><AButton variant="text" onClick={() => void copyText(candidate[1])}>{t.copy}</AButton></td></tr>;
          })}</tbody></table></div>
        </details>}
      </>}

      {page === "batch" && <div className="tool-panel wide-panel timestamp-simple-batch-panel">
        <ToolPanelHeader
          title={t.extract_timestamps_from_text}
          subtitle={`${visibleBatchEvents.length}/${batchEvents.length}`}
          actions={<>
            <AButton variant="outlined" disabled={!visibleBatchEvents.length || batchParsing} onClick={() => downloadTextFile(`timestamp-batch-${Date.now()}.csv`, timelineToCsv(visibleBatchEvents), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
            <AButton variant="filled" disabled={!batchInput.trim() || batchInputTooLarge || batchParsing}
              onClick={() => { if (submittedBatchInput !== batchInput) resetBatch(); setSubmittedBatchInput(batchInput); }}>{t.extract}</AButton>
            {batchParsing && <AButton variant="outlined" onClick={() => { setSubmittedBatchInput(""); resetBatch(); }}>{t.timestamp_cancel_extraction}</AButton>}
            <AButton variant="text" disabled={!batchInput && !submittedBatchInput}
              onClick={() => { setBatchInput(""); setSubmittedBatchInput(""); resetBatch(); }}>{t.clear}</AButton>
          </>}
        />
        <AutoTextarea className="single-textarea timestamp-simple-batch-input" aria-label={t.extract_timestamps_from_text} value={batchInput}
          onChange={(event) => { setBatchInput(event.currentTarget.value); setSubmittedBatchInput(""); resetBatch(); }} placeholder={t.textPlaceholder} />
        {batchInputTooLarge && <ErrorNotice message={t.the_batch_input_exceeds_the_32_mib_limit} />}
        {batchParsing && <ALinearProgress />}
        {batchError && <ErrorNotice message={batchError} />}
        {batchResult && batchResult.total > batchEvents.length && <p className="muted" role="status">
          {t.timestamp_batch_limit.replace("{shown}", String(batchEvents.length)).replace("{total}", String(batchResult.total))}
        </p>}
        {batchEvents.length > 0 && <div className="timestamp-simple-batch-filter">
          <input className="text-input" aria-label={t.filter_extracted_timestamps} value={batchFilter}
            onChange={(event) => { setBatchFilter(event.currentTarget.value); setBatchPage(0); }} placeholder={t.filter_raw_value_iso_or_context} />
          <ASelect aria-label={t.batch_result_format} value={batchFormat}
            onChange={(value) => { setBatchFormat(String(value)); setBatchPage(0); }}
            options={[{ value: "", label: t.all_formats }, ...batchFormats.map((format) => ({ value: format, label: format }))]} />
        </div>}
        {displayedBatch.length > 0 ? <>
          <ul className="timestamp-batch-results">
            {displayedBatch.map((event) => <li key={event.id}>
              <div className="timestamp-batch-heading">
                <time dateTime={event.iso}>{event.iso}</time>
                <AButton variant="text" onClick={() => void copyText(event.iso)}>{t.copy_iso}</AButton>
              </div>
              <div className="timestamp-batch-source">
                <code>{event.raw}</code>
                <span>{event.format} · {t.iocLine} {event.line}</span>
              </div>
              <details>
                <summary>{t.regexContext}</summary>
                <div className="timestamp-batch-context">{event.context}</div>
                {event.contextTruncated && <p className="inline-note">{t.timeline_context_excerpt}</p>}
                <div>{t.localTime} · {event.local}</div>
                <AButton variant="text" onClick={() => setSingleValue(event.raw)}>{t.timestamp_convert_raw}</AButton>
              </details>
            </li>)}
          </ul>
          {visibleBatchEvents.length > batchPageSize && <div className="action-row timestamp-batch-pagination">
            <span role="status">{batchStart + 1}–{batchStart + displayedBatch.length} / {visibleBatchEvents.length}</span>
            <AButton variant="outlined" disabled={batchPage === 0} onClick={() => setBatchPage(batchPage - 1)}>{t.previous_page}</AButton>
            <AButton variant="outlined" disabled={batchStart + displayedBatch.length >= visibleBatchEvents.length}
              onClick={() => setBatchPage(batchPage + 1)}>{t.next_page}</AButton>
          </div>}
        </> : batchResult && <div className="empty-state">{t.no_timestamp_found}</div>}
      </div>}
    </div>
  );
}
