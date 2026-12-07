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
import { FileOpenFeedback, WarningNotice } from "../components/AnalysisNotice";
import { PagedResults } from "../components/PageJump";
import { AButton, ALinearProgress, ATextField, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { memoryWarningLevel, PE_SIGNATURE_AND_COFF_BYTES, type MemoryTriage } from "../features/memory/analyzer";
import { locateMemoryAddress, parseMemoryAddress } from "../features/memory/minidump";
import { MemorySourceBytes, memoryHex as hex, type MemorySourceSpan } from "../features/memory/SourceBytes";
import type { MemoryWorkerProgress, MemoryWorkerRequest } from "../features/memory/memory.worker";
import { buildMemoryEnvelope } from "../features/memory/envelope";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import type { Translation } from "../i18n";
import { fileDisplayPath } from "../utils/filePaths";
import { downloadJsonFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const PAGE_SIZE = 50;
type MemoryInspection = { span: MemorySourceSpan; closing?: boolean };
type ModuleOrigin = { control: HTMLButtonElement; address: string; page: number };
const moduleSearchText = (module: MemoryTriage["modules"][number]) => `${module.name} ${module.base}`;
const peSearchText = (hit: MemoryTriage["peHits"][number]) => `${hex(hit.offset)} ${hit.offset} ${hex(hit.offset + hit.peOffset)} ${hit.offset + hit.peOffset} ${hit.machine}`;

function focusMemoryResult(target: HTMLElement | null | undefined) {
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
}

function MemoryResultTable<T>({ t, title, filterLabel, headings, items, searchText, cells }: {
  t: Translation;
  title: string;
  filterLabel: string;
  headings: string[];
  items: T[];
  searchText: (item: T) => string;
  cells: (item: T) => React.ReactNode[];
}) {
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const normalized = query.trim().toLowerCase();
  const filtered = React.useMemo(() => normalized ? items.filter(item => searchText(item).toLowerCase().includes(normalized)) : items,
    [items, normalized, searchText]);
  const start = page * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, filtered.length);
  return <div className="memory-result-table">
    <PanelTitle title={title} />
    <ATextField className="memory-result-filter" clearable aria-label={filterLabel} placeholder={filterLabel}
      value={query} onChange={(event) => {
        setQuery(event.target.value);
        setPage(0);
      }} />
    {filtered.length > 0 ? <PagedResults t={t} label={title} page={page} pageSize={PAGE_SIZE} total={filtered.length}
      scope={filtered} onPageChange={setPage} className="memory-result-pagination">
      <ResponsiveDataTable headings={headings} pagination={{ first: start, total: filtered.length }}
        rows={filtered.slice(start, end).map((item, index) => ({ key: start + index, cells: cells(item) }))} />
    </PagedResults> : <p className="status-note">{t.no_matching_entries}</p>}
  </div>;
}

export function MemoryTriageTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [opened, setOpened] = React.useState<{ analysis: MemoryTriage; file: File; revision: number } | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const [progress, setProgress] = React.useState<{ scanned: number; scope: number } | null>(null);
  const [requestedRange, setRequestedRange] = React.useState("");
  const [rangePage, setRangePage] = React.useState(0);
  const [inspection, setInspection] = React.useState<MemoryInspection | null>(null);
  const [moduleOrigin, setModuleOrigin] = React.useState<ModuleOrigin | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const rangeInput = React.useRef<HTMLInputElement>(null);
  const rangeTable = React.useRef<HTMLDivElement>(null);
  const inspectionOrigin = React.useRef<HTMLElement | null>(null);
  const rangeErrorId = React.useId();
  const runtime = useToolRuntime("memory", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  const analysis = opened?.analysis;
  useWorkspaceSessionData(Boolean(opened || runtime.retry));
  const address = parseMemoryAddress(requestedRange);
  const invalidAddress = Boolean(requestedRange.trim()) && address === null;
  const matchingRanges = React.useMemo(() => address === null ? analysis?.ranges ?? []
    : analysis?.ranges.filter(range => locateMemoryAddress(range, address) !== null) ?? [], [address, analysis?.ranges]);
  const rangeStart = rangePage * PAGE_SIZE;
  const changeAddress = (value: string) => { setRequestedRange(value); setRangePage(0); };
  const clearInspection = () => { inspectionOrigin.current = null; setInspection(null); };
  const resetReview = () => {
    changeAddress("");
    setModuleOrigin(null);
    clearInspection();
  };
  const inspectBytes = (control: HTMLElement, span: MemorySourceSpan) => {
    inspectionOrigin.current = control;
    setInspection({ span });
  };
  const browseModule = (control: HTMLButtonElement, address: string) => {
    setModuleOrigin({ control, address: requestedRange, page: rangePage });
    changeAddress(address);
    focusMemoryResult(rangeInput.current);
  };
  const returnToModule = () => {
    if (!moduleOrigin) return;
    setRequestedRange(moduleOrigin.address);
    setRangePage(moduleOrigin.page);
    setModuleOrigin(null);
    focusMemoryResult(moduleOrigin.control.isConnected ? moduleOrigin.control : rangeInput.current);
  };
  const progressLabel = progress && t.memoryScanProgress.replace("{done}", formatBytes(progress.scanned)).replace("{total}", formatBytes(progress.scope));
  const load = async (file?: File) => {
    if (!file || !active) return;
    const startedAt = new Date().toISOString();
    runtime.cancel();
    setOpeningFile(fileDisplayPath(file));
    setProgress(null);
    let request = 0;
    try {
      const result = await runtime.run(async ({ signal, requestId }) => {
        request = requestId;
        if (!file.size) throw new Error(t.emptyAnalysisInput);
        return runWorkerTask<MemoryWorkerRequest, MemoryTriage, MemoryWorkerProgress>({
          createWorker: () => new Worker(new URL("../features/memory/memory.worker.ts", import.meta.url), { type: "module" }),
          request: { file, name: fileDisplayPath(file) },
          signal,
          onProgress: ({ loaded, total }) => runtime.commit(requestId, () => setProgress({ scanned: loaded, scope: total })),
        });
      }, { stage: "memory triage", recovery: file.size ? "retry" : "reset", retry: () => void load(file) });
      runtime.commit(request, () => {
        setOpened({ analysis: result, file, revision: request });
        resetReview();
        publishAnalysisResult("memory", buildMemoryEnvelope(result, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
    } catch {
      // The runtime supplies the error message and recovery state.
    }
  };
  const loadRef = React.useRef(load);
  loadRef.current = load;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("memory");
      if (handoff) void loadRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("memory", consume);
  }, [active]);
  React.useEffect(() => {
    if (!active) clearInspection();
  }, [active]);

  const format = analysis?.format === "Raw memory / unknown dump" ? t.memoryRawFormat : analysis?.format;
  return (
    <div className="tool-grid memory-triage-workbench">
      <div className="tool-panel wide-panel">
        <PanelTitle title={t.memory_minidump_triage} />
        <input ref={input} type="file" aria-hidden="true" tabIndex={-1} accept=".dmp,.mdmp,.raw,.mem,*/*" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          void load(file);
        }} />
        <button type="button" className="desktop-drop-zone" onClick={() => input.current?.click()}
          onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
            const file = takeToolDropFiles(event)?.[0];
            if (file) void load(file);
          }}>
          <strong>{analysis?.name ?? t.open_memory_dump}</strong>
          <span>{analysis ? `${format} · ${formatBytes(analysis.size)}` : t.minidump_metadata_bounded_pe_discovery_raw_dumps_stay_random_access}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => input.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading && !cancelled} onClick={() => {
            runtime.reset();
            setOpened(null);
            resetReview();
            setOpeningFile("");
            clearAnalysisResult("memory");
          }}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress percent={progress?.scope ? progress.scanned / progress.scope * 100 : undefined} label={progressLabel ?? t.memory_minidump_triage} />}
        <FileOpenFeedback fileName={openingFile} currentName={analysis?.name} loading={loading} cancelled={cancelled} error={error}
          progress={progressLabel ?? undefined} onCancel={runtime.cancel} onRetry={runtime.retry} t={t} />
      </div>
      {opened && analysis && <div className="tool-panel wide-panel" key={opened.revision}>
        <ToolPanelHeader title={format ?? analysis.format} subtitle={formatBytes(analysis.size)}
          actions={<>
            <AButton variant="text" aria-haspopup="dialog" onClick={event => inspectBytes(event.currentTarget, {
              title: opened.file.name, offset: 0, length: opened.file.size, wholeDump: true,
            })}>{t.memoryViewDumpBytes}</AButton>
            <AButton variant="outlined" onClick={() => downloadJsonFile("memory-triage.json", analysis)}>{t.exportJson}</AButton>
          </>} />
        <InfoTable rows={analysis.rows} />
        {analysis.warnings.map((warning, index) => <WarningNotice text={warning} level={memoryWarningLevel(warning)} key={index} english={english} />)}
        {analysis.modules.length > 0 && <MemoryResultTable t={t} title={t.modules} filterLabel={t.memoryFilterModules}
          headings={[t.base, t.fileSize, t.timestamp_2, t.module]} items={analysis.modules}
          searchText={moduleSearchText}
          cells={(module) => [analysis.ranges.length ? <button type="button" className="forensic-record-link memory-module-address"
            aria-label={`${t.memoryFindAddress} ${module.base}`} onClick={event => browseModule(event.currentTarget, module.base)}>
            {module.base}</button> : module.base, formatBytes(module.size), module.timestamp, module.name]} />}
        {analysis.ranges.length > 0 && <div className="memory-result-table memory-range-table">
          <PanelTitle title={t.memoryRanges} />
          <div className="memory-range-filter">
            <input ref={rangeInput} className="text-input memory-result-filter" autoComplete="off" spellCheck={false}
              aria-label={t.memoryFindAddress} placeholder={t.memoryFindAddress} value={requestedRange}
              aria-invalid={invalidAddress} aria-describedby={invalidAddress ? rangeErrorId : undefined}
              aria-keyshortcuts="ArrowDown Enter" onChange={event => changeAddress(event.currentTarget.value)} onKeyDown={event => {
                if ((event.key !== "Enter" && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing
                  || event.nativeEvent.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                const first = rangeTable.current?.querySelector<HTMLButtonElement>(".memory-range-offset");
                if (!first) return;
                event.preventDefault();
                focusMemoryResult(first);
                if (event.key === "Enter" && matchingRanges.length === 1) first.click();
              }} />
            {requestedRange && <AButton variant="text" onClick={() => { changeAddress(""); rangeInput.current?.focus(); }}>{t.clear}</AButton>}
            {moduleOrigin && <AButton variant="text" onClick={returnToModule}>{t.memoryBackToModule}</AButton>}
            {!invalidAddress && <span role="status">{matchingRanges.length.toLocaleString()} / {analysis.ranges.length.toLocaleString()}</span>}
          </div>
          {address !== null && matchingRanges.length > 1 && <p className="tool-storage-note" role="status">
            {t.memoryOverlappingRanges.replace("{count}", matchingRanges.length.toLocaleString())}
          </p>}
          {invalidAddress ? <p className="analysis-text-warn" id={rangeErrorId} role="alert">{t.memoryInvalidAddress}</p>
            : matchingRanges.length > 0 ? <PagedResults t={t} label={t.memoryRanges} page={rangePage} pageSize={PAGE_SIZE}
              total={matchingRanges.length} scope={matchingRanges} onPageChange={setRangePage} className="memory-result-pagination">
              <ResponsiveDataTable scrollRef={rangeTable} headings={[t.memoryVirtualAddress, t.memoryDumpOffset, t.memoryRangeBytes, t.data_type]}
                pagination={{ first: rangeStart, total: matchingRanges.length }} rows={matchingRanges.slice(rangeStart, rangeStart + PAGE_SIZE).map((range, index) => {
                  const located = address === null ? undefined : locateMemoryAddress(range, address);
                  const displayOffset = located ? located.fileOffset : range.fileOffset;
                  const fileOffset = range.fileOffset;
                  return {
                    key: `${range.stream}:${range.descriptorOffset}:${rangeStart + index}`,
                    cells: [
                      <div className="memory-range-address"><code>{range.startAddress}</code>
                        {address !== null && <small>{t.memoryMatchedAddress} <code>{hex(address)}</code></small>}
                      </div>,
                      displayOffset !== null && fileOffset !== null ? <button type="button" className="forensic-record-link memory-range-offset"
                        title={t.memoryViewSource} aria-label={`${t.memoryViewSource} · ${hex(displayOffset)}`} aria-haspopup="dialog" onClick={event => inspectBytes(event.currentTarget, {
                          title: `${t.memoryVirtualAddress} · ${address !== null ? hex(address) : range.startAddress}`,
                          offset: fileOffset, length: range.availableBytes, target: displayOffset, virtualBase: range.startAddress,
                        })}>{hex(displayOffset)}</button> : <span className="analysis-text-warn">{t.memoryAddressNotCaptured}</span>,
                      `${range.availableBytes.toLocaleString()} / ${BigInt(range.byteLength).toLocaleString()} B`,
                      range.stream,
                    ],
                  };
                })} />
            </PagedResults> : <p className="status-note">{t.no_matching_entries}</p>}
        </div>}
        {analysis.peHits.length > 0 && <MemoryResultTable t={t} title={t.pe_candidates} filterLabel={t.memoryFilterPe}
          headings={[t.memoryMzOffset, t.memoryPeOffset, t.machine, t.sections]} items={analysis.peHits}
          searchText={peSearchText}
          cells={(hit) => [
            <button type="button" className="forensic-record-link" aria-label={`MZ · ${hex(hit.offset)}`} aria-haspopup="dialog" onClick={event => inspectBytes(event.currentTarget, {
              title: `${t.memoryMzOffset} · ${hex(hit.offset)}`, offset: hit.offset, length: 64,
            })}>{hex(hit.offset)}</button>,
            <button type="button" className="forensic-record-link" aria-label={`PE · ${hex(hit.offset + hit.peOffset)}`} aria-haspopup="dialog" onClick={event => inspectBytes(event.currentTarget, {
              title: `${t.memoryPeOffset} · ${hex(hit.offset + hit.peOffset)}`, offset: hit.offset + hit.peOffset, length: PE_SIGNATURE_AND_COFF_BYTES,
            })}>{hex(hit.offset + hit.peOffset)}</button>, hit.machine, hit.sections,
          ]} />}
      </div>}
      <Modal centered open={active && Boolean(inspection && !inspection.closing)} destroyOnHidden focusTriggerAfterClose={false}
        onCancel={() => setInspection(current => current && { ...current, closing: true })} afterClose={() => {
          const origin = inspectionOrigin.current;
          clearInspection();
          if (active && origin?.isConnected) focusMemoryResult(origin);
        }} className="structured-value-modal memory-source-modal" title={inspection?.span.title} footer={null}>
        {inspection && opened && <MemorySourceBytes file={opened.file} span={inspection.span} active={active && !inspection.closing} t={t} />}
      </Modal>
    </div>
  );
}
