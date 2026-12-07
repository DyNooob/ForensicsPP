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
import { Modal } from "antd";
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { FileOpenFeedback, WarningNotice } from "../components/AnalysisNotice";
import { PagedResults, ResultPositionJump } from "../components/PageJump";
import { AButton, ALinearProgress, ASelect, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { countBulkTypes, MAX_BULK_FILES, type BulkArtifact, type BulkBatchEntry, type BulkLocation } from "../features/bulk/analyzer";
import type { BulkWorkerProgress, BulkWorkerRequest } from "../features/bulk/bulk.worker";
import { BulkMatchSource, byteRange } from "../features/bulk/MatchSource";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { buildBulkBatchEnvelope, buildBulkEnvelope } from "../features/bulk/envelope";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { fileDisplayPath } from "../utils/filePaths";
import { downloadJsonFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const pageSize = 100;

type BulkMatch = { source: number; index: number; item: BulkArtifact };
type BulkBatch = { entries: BulkBatchEntry[]; files: File[] };
type BulkMatchLocation = { items: BulkMatch[]; index: number };
type BulkInspection = BulkMatchLocation & { close?: "dismiss" | "reveal" };

function Location({ location }: { location: BulkLocation }) {
  return <div className="bulk-location"><code>{byteRange(location)}</code><small>{location.encoding}</small></div>;
}

function focusBulkResult(target: HTMLElement | null | undefined) {
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
}

export function BulkArtifactTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [batch, setBatch] = React.useState<BulkBatch | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const [progress, setProgress] = React.useState(0);
  const [filter, setFilter] = React.useState("");
  const [kind, setKind] = React.useState("");
  const [source, setSource] = React.useState<number | null>(null);
  const [page, setPage] = React.useState(0);
  const [inspection, setInspection] = React.useState<BulkInspection | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const filterInput = React.useRef<HTMLInputElement>(null);
  const resultScroll = React.useRef<HTMLDivElement>(null);
  const inspectionContent = React.useRef<HTMLDivElement>(null);
  const inspectionTrigger = React.useRef<HTMLButtonElement | null>(null);
  const pendingReveal = React.useRef<BulkMatchLocation | null>(null);
  const runtime = useToolRuntime("bulk", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  useWorkspaceSessionData(Boolean(batch || runtime.retry));

  function resetInspection() {
    setInspection(null);
    inspectionTrigger.current = null;
    pendingReveal.current = null;
  }

  const batchLabel = (files: File[]) => files.length === 1 ? fileDisplayPath(files[0])
    : t.bulkBatchFileCount.replace("{count}", files.length.toLocaleString());

  const load = async (files: File[]) => {
    if (!files.length || !active) return;
    runtime.cancel();
    setOpeningFile(batchLabel(files));
    setProgress(0);
    const startedAt = new Date().toISOString();
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (files.length > MAX_BULK_FILES) throw new Error(t.bulkTooManyFiles.replace("{count}", String(MAX_BULK_FILES)));
        const sources = files.map(file => ({ file, path: fileDisplayPath(file) }));
        const entries = await runWorkerTask<BulkWorkerRequest, BulkBatchEntry[], BulkWorkerProgress>({
          createWorker: () => new Worker(new URL("../features/bulk/bulk.worker.ts", import.meta.url), { type: "module" }),
          request: { sources },
          signal,
          onProgress: ({ index, bytes, total }) => runtime.commit(requestId, () => {
            setProgress((index + (total ? bytes / total : 0)) / files.length);
            setOpeningFile(`${index + 1}/${files.length} · ${sources[index].path}`);
          }),
        });
        const failed = entries.filter(entry => "error" in entry);
        if (failed.length === entries.length) throw new Error(failed.map(entry => `${entry.path} · ${entry.error}`).join("\n"));
        runtime.commit(requestId, () => {
          setBatch({ entries, files });
          setFilter("");
          setKind("");
          setSource(null);
          setPage(0);
          resetInspection();
          const meta = { startedAt, completedAt: new Date().toISOString() };
          const single = entries[0];
          publishAnalysisResult("bulk", entries.length === 1 && "result" in single
            ? buildBulkEnvelope(single.result, meta) : buildBulkBatchEnvelope(entries, meta), files);
        });
      }, { stage: "bulk artifact scan", recovery: "reset", retry: () => void load(files) });
    } catch {
      // The runtime exposes scan errors and discards canceled scans.
    }
  };

  const loadRef = React.useRef(load);
  loadRef.current = load;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("bulk");
      if (handoff) void loadRef.current([handoff.file, ...(handoff.companionFiles ?? [])]);
    };
    consume();
    return subscribeToolHandoff("bulk", consume);
  }, [active]);
  React.useEffect(() => {
    if (!active) resetInspection();
  }, [active]);

  const sources = React.useMemo(() => {
    const counts = new Map<string, number>();
    for (const entry of batch?.entries ?? []) counts.set(entry.path, (counts.get(entry.path) ?? 0) + 1);
    return batch?.entries.map((entry, index) => ({ entry, label: (counts.get(entry.path) ?? 0) > 1
      ? `${entry.path} · #${index + 1}` : entry.path })) ?? [];
  }, [batch]);
  const matches = React.useMemo<BulkMatch[]>(() => sources.flatMap(({ entry }, index) => "result" in entry
    ? entry.result.items.map((item, row) => ({ source: index, index: row, item })) : []), [sources]);
  const counts = React.useMemo(() => countBulkTypes(matches.map(match => match.item)), [matches]);
  const scannedBytes = sources.reduce((total, { entry }) => total + ("result" in entry ? entry.result.scannedBytes : 0), 0);
  const totalBytes = sources.reduce((total, { entry }) => total + entry.size, 0);
  const failedCount = sources.filter(({ entry }) => "error" in entry).length;
  const limitedCount = sources.filter(({ entry }) => "result" in entry && entry.result.truncated).length;
  const single = batch?.entries.length === 1 && "result" in batch.entries[0] ? batch.entries[0].result : null;

  const items = React.useMemo(() => {
    const query = filter.trim().toLowerCase();
    if (!query && !kind && source === null) return matches;
    const matchingSources = query ? sources.map(({ label }) => label.toLowerCase().includes(query)) : [];
    // Offsets are displayed in decimal or as a 0x-prefixed range with an en dash.
    const canMatchOffset = /^[\da-fx–]+$/.test(query);
    const matchesLocation = (location: BulkLocation) => location.encoding.toLowerCase().includes(query)
      || (canMatchOffset && (String(location.offset).includes(query) || byteRange(location).toLowerCase().includes(query)));
    return matches.filter(match => {
      if (source !== null && match.source !== source) return false;
      const { item } = match;
      if (kind && item.type !== kind) return false;
      if (!query) return true;
      return matchingSources[match.source] || item.type.toLowerCase().includes(query) || item.value.toLowerCase().includes(query)
        || matchesLocation(item) || (item.alternateLocation && matchesLocation(item.alternateLocation));
    });
  }, [matches, filter, kind, source, sources]);
  const pageCount = Math.max(1, Math.ceil(items.length / pageSize));
  const currentPage = Math.min(page, pageCount - 1);
  const start = currentPage * pageSize;
  const end = Math.min(start + pageSize, items.length);
  const filtered = Boolean(kind || filter.trim() || source !== null);
  const selected = inspection?.items[inspection.index];
  const selectedFile = selected ? batch?.files[selected.source] : undefined;
  const selectSource = (index: number | null) => { setSource(index); setPage(0); };

  function focusMatch(index: number) {
    const target = resultScroll.current?.querySelector<HTMLButtonElement>(`[data-bulk-match-index="${index}"]`);
    focusBulkResult(target ?? filterInput.current);
  }

  function openInspection(button: HTMLButtonElement, index: number) {
    inspectionTrigger.current = button;
    setInspection({ items, index });
  }

  function inspectMatch(index: number) {
    setInspection(current => current && !current.close && index >= 0 && index < current.items.length ? { ...current, index } : current);
  }

  function closeInspection(close: NonNullable<BulkInspection["close"]>) {
    setInspection(current => current && !current.close ? { ...current, close } : current);
  }

  function finishInspection() {
    const trigger = inspectionTrigger.current;
    inspectionTrigger.current = null;
    setInspection(null);
    if (!active || !inspection?.close) return;
    if (inspection.close === "reveal" && inspection.items === items) {
      const targetPage = Math.floor(inspection.index / pageSize);
      if (targetPage === currentPage) focusMatch(inspection.index);
      else {
        pendingReveal.current = inspection;
        setPage(targetPage);
      }
    } else focusBulkResult(trigger?.isConnected ? trigger : filterInput.current);
  }

  React.useLayoutEffect(() => {
    const target = pendingReveal.current;
    pendingReveal.current = null;
    if (target?.items === items && active) focusMatch(target.index);
  }, [active, currentPage, items]);

  React.useLayoutEffect(() => {
    inspectionContent.current?.closest(".ant-modal-body")?.scrollTo({ top: 0, behavior: "instant" });
  }, [selected]);

  const exportJson = (filteredOnly: boolean) => {
    if (!batch) return;
    const name = filteredOnly ? "bulk-artifacts-filtered.json" : "bulk-artifacts.json";
    const filters = { text: filter.trim(), type: kind };
    if (single) {
      const selectedItems = items.map(match => match.item);
      downloadJsonFile(name, filteredOnly ? { ...single, items: selectedItems, counts: countBulkTypes(selectedItems),
        filter: filters, totalItemCount: single.items.length } : single);
      return;
    }
    const perSource = sources.map((): BulkArtifact[] => []);
    if (filteredOnly) for (const { source, item } of items) perSource[source].push(item);
    downloadJsonFile(name, {
      schemaVersion: "1",
      sources: sources.map(({ entry, label }, index) => {
        const identity = { sourceIndex: index + 1, path: entry.path, label, size: entry.size };
        if ("error" in entry) return { ...identity, status: "error", error: entry.error };
        const { result } = entry;
        return { ...identity, status: result.truncated ? "partial" : "complete", ...result,
          ...(filteredOnly && { items: perSource[index], counts: countBulkTypes(perSource[index]), totalItemCount: result.items.length }) };
      }),
      ...(filteredOnly && { filter: { ...filters, sourceIndex: source === null ? null : source + 1 }, totalItemCount: matches.length }),
    });
  };

  return <div className="tool-grid bulk-artifact-workbench">
    <div className="tool-panel wide-panel">
      <PanelTitle title={t.bulk_artifact_scanner} />
      <input ref={input} type="file" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => {
        const files = Array.from(event.currentTarget.files ?? []);
        event.currentTarget.value = "";
        void load(files);
      }} />
      <button type="button" className="desktop-drop-zone" onClick={() => input.current?.click()}
        onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
          const files = takeToolDropFiles(event, true);
          if (files) void load(Array.from(files));
        }}>
        <strong>{batch ? batchLabel(batch.files) : t.bulkOpenFiles}</strong>
        <span>{batch ? `${formatBytes(scannedBytes)} / ${formatBytes(totalBytes)}` : t.streaming_extraction_of_ioc_like_and_forensic_strings_with_byte_offsets}</span>
      </button>
      <div className="action-row">
        <AButton variant="filled" data-file-open-picker onClick={() => input.current?.click()}>{t.select_files}</AButton>
        <AButton variant="text" disabled={!loading && !batch && !error && !cancelled} onClick={() => {
          runtime.reset();
          setBatch(null);
          setOpeningFile("");
          setFilter("");
          setKind("");
          setSource(null);
          setPage(0);
          resetInspection();
          clearAnalysisResult("bulk");
        }}>{t.clear}</AButton>
      </div>
      {loading && <ALinearProgress percent={progress * 100} label={t.bulk_artifact_scanner} />}
      <FileOpenFeedback fileName={openingFile} currentName={batch ? batchLabel(batch.files) : undefined} loading={loading}
        cancelled={cancelled} error={error} onCancel={runtime.cancel} onRetry={runtime.retry} t={t} />
    </div>
    {batch && <div className="tool-panel wide-panel bulk-result-panel">
      <ToolPanelHeader title={t.extracted_artifacts} subtitle={matches.length.toLocaleString()}
        actions={<AButton variant="outlined" onClick={() => exportJson(false)}>{t.exportJson}</AButton>} />
      <InfoTable rows={[
        [single ? t.bulkCoveredPrefix : t.bulkBatchCoverage, `${formatBytes(scannedBytes)} / ${formatBytes(totalBytes)}`],
        [t.counts, Object.entries(counts).map(([label, count]) => `${label} (${count})`).join(" · ") || "--"],
      ]} />
      {limitedCount > 0 && <WarningNotice text={single ? t.bulkItemLimit.replace("{limit}", single.itemLimit.toLocaleString())
        : t.bulkBatchLimited.replace("{count}", String(limitedCount))}
        english={t.waiting === "Waiting"} />}
      {failedCount > 0 && <WarningNotice text={t.bulkBatchFailures.replace("{count}", String(failedCount))} english={t.waiting === "Waiting"} />}
      {!single && <details className="bulk-source-directory">
        <summary>{t.sourceFiles} ({sources.length})</summary>
        <ResponsiveDataTable className="bulk-source-table" headings={[t.sourceFile, t.bulkCoveredPrefix, t.records_2, t.status]}
          rows={sources.map(({ entry, label }, index) => ({ key: index, cells: [
            "result" in entry ? <button type="button" className="forensic-record-link bulk-source-link" onClick={() => {
              selectSource(index);
              filterInput.current?.focus();
            }}>{label}</button> : label,
            "result" in entry ? `${formatBytes(entry.result.scannedBytes)} / ${formatBytes(entry.size)}` : formatBytes(entry.size),
            "result" in entry ? String(entry.result.items.length) : "--",
            "error" in entry ? <span className="analysis-text-warn">{entry.error}</span> : entry.result.truncated ? t.limited : t.complete,
          ] }))} />
      </details>}
      <div className="bulk-result-filters">
        <input ref={filterInput} className="text-input" value={filter} aria-label={t.bulkFilter} placeholder={t.bulkFilter}
          onChange={(event) => { setFilter(event.currentTarget.value); setPage(0); }} />
        <ASelect aria-label={t.componentType} value={kind} onChange={(value) => { setKind(String(value)); setPage(0); }} options={[
          { value: "", label: t.all }, ...Object.entries(counts).filter(([, count]) => count > 0)
            .map(([value, count]) => ({ value, label: `${value} (${count})` }))
        ]} />
        {!single && <ASelect aria-label={t.sourceFile} className="bulk-source-filter" value={source === null ? "" : String(source)}
          showSearch optionFilterProp="label" onChange={value => selectSource(value === "" ? null : Number(value))}
          options={[{ value: "", label: t.filterAllSources }, ...sources.flatMap(({ entry, label }, index) => "result" in entry
            ? [{ value: String(index), label }] : [])]} />}
      </div>
      {filtered && <div className="action-row">
        <AButton variant="outlined" onClick={() => exportJson(true)}>{t.bulkExportFiltered}</AButton>
        <AButton variant="text" onClick={() => { setFilter(""); setKind(""); selectSource(null); }}>{t.browserClearFilters}</AButton>
      </div>}
      {items.length ? <PagedResults t={t} label={t.extracted_artifacts} page={currentPage} pageSize={pageSize} total={items.length}
        scope={items} onPageChange={setPage} className="bulk-pagination">
        <ResponsiveDataTable className="bulk-results-table" scrollRef={resultScroll}
          headings={[t.httpHeaderValue, t.bulkByteRange, t.componentType, t.regexContext]}
          pagination={{ first: start, total: items.length }}
          rows={items.slice(start, end).map((match, offset) => ({
            key: `${match.source}:${match.index}`,
            cells: [
              <><button type="button" className="forensic-record-link bulk-match-link" title={match.item.value}
                data-bulk-match-index={start + offset} onClick={event => openInspection(event.currentTarget, start + offset)}>
                <span className="structured-row-preview">{match.item.value}</span></button>
                {!single && <small className="bulk-match-source" title={sources[match.source].label}>{sources[match.source].label}</small>}
                <AButton variant="text" size="small" onClick={() => void copyText(match.item.value)}>{t.copy}</AButton></>,
              <><Location location={match.item} />
                {match.item.alternateLocation && <><Location location={match.item.alternateLocation} /><small>{t.bulkAmbiguousEncoding}</small></>}</>,
              match.item.type,
              <span className="structured-row-preview bulk-context">{match.item.context}</span>,
            ],
          }))} />
      </PagedResults> : <div className="empty-state">{filtered ? t.no_matching_entries : t.bulkNoArtifacts}</div>}
    </div>}
    <Modal centered open={Boolean(inspection && !inspection.close)} destroyOnHidden className="structured-value-modal bulk-match-modal"
      title={selected && <span className="structured-row-preview" aria-live="polite" title={selected.item.value}>{selected.item.value}</span>}
      onCancel={() => closeInspection("dismiss")} afterClose={finishInspection} focusTriggerAfterClose={false}
      footer={inspection && <div className="button-row compact-buttons bulk-match-footer">
        {inspection.items.length > 1 && <>
          <div className="sqlite-inspector-navigation" role="group" aria-label={t.extracted_artifacts}>
            <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous_match}
              title={t.previous_match} aria-disabled={inspection.index === 0} onClick={() => inspectMatch(inspection.index - 1)} />
            <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next_match}
              title={t.next_match} aria-disabled={inspection.index + 1 === inspection.items.length} onClick={() => inspectMatch(inspection.index + 1)} />
          </div>
          <ResultPositionJump className="bulk-match-position" position={inspection.index} count={inspection.items.length} scope={inspection.items}
            label={t.sqliteResultRowNumber} action={t.sqliteJumpRow} range={t.sqliteResultRowRange} onJump={inspectMatch} />
        </>}
        {inspection.items === items && <AButton variant="text" onClick={() => closeInspection("reveal")}>{t.sqliteLocateRecord}</AButton>}
      </div>}>
      {selected && selectedFile && <div ref={inspectionContent}>
        <BulkMatchSource key={`${selected.source}:${selected.index}`} file={selectedFile} label={sources[selected.source].label} item={selected.item} t={t} />
      </div>}
    </Modal>
  </div>;
}
