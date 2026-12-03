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
import { WarningNotice, ErrorNotice } from "../components/AnalysisNotice";
import { AButton, ALinearProgress, ATextField, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { evidenceReaderFromBlob } from "../core/evidence/reader";
import { useToolRuntime } from "../core/runtime";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { analyzeMemoryTriage, memoryWarningLevel, type MemoryTriage } from "../features/memory/analyzer";
import { buildMemoryEnvelope } from "../features/memory/envelope";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import type { Translation } from "../i18n";
import { downloadJsonFile, formatBytes } from "../utils/files";

const PAGE_SIZE = 50;
const hex = (value: number) => `0x${value.toString(16).toUpperCase()}`;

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
  const filtered = normalized ? items.filter((item) => searchText(item).toLowerCase().includes(normalized)) : items;
  const start = page * PAGE_SIZE;
  const end = Math.min(start + PAGE_SIZE, filtered.length);
  return <div className="memory-result-table">
    <PanelTitle title={title} />
    <ATextField className="memory-result-filter" clearable aria-label={filterLabel} placeholder={filterLabel}
      value={query} onChange={(event) => {
        setQuery(event.target.value);
        setPage(0);
      }} />
    {filtered.length > 0 ? <ResponsiveDataTable headings={headings}
      rows={filtered.slice(start, end).map((item, index) => ({ key: start + index, cells: cells(item) }))} />
      : <p className="status-note">{t.no_matching_entries}</p>}
    {filtered.length > PAGE_SIZE && <div className="action-row memory-result-pagination">
      <AButton variant="text" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previousPage}</AButton>
      <span role="status">{start + 1}–{end} / {filtered.length}</span>
      <AButton variant="text" disabled={end === filtered.length} onClick={() => setPage(page + 1)}>{t.nextPage}</AButton>
    </div>}
  </div>;
}

export function MemoryTriageTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const [analysis, setAnalysis] = React.useState<MemoryTriage | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const runtime = useToolRuntime("memory", active);
  const loading = runtime.status === "running";
  const error = runtime.error?.error ?? "";
  const load = async (file?: File) => {
    if (!file || !active) return;
    const startedAt = new Date().toISOString();
    runtime.cancel();
    setAnalysis(null);
    clearAnalysisResult("memory");
    let request = 0;
    try {
      const result = await runtime.run(({ signal, requestId }) => {
        request = requestId;
        return analyzeMemoryTriage(evidenceReaderFromBlob(file), file.name, signal);
      }, { stage: "memory triage", recovery: "reset" });
      runtime.commit(request, () => {
        setAnalysis(result);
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
          onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); void load(event.dataTransfer.files?.[0]); }}>
          <strong>{analysis?.name ?? t.open_memory_dump}</strong>
          <span>{analysis ? `${format} · ${formatBytes(analysis.size)}` : t.minidump_metadata_bounded_pe_discovery_raw_dumps_stay_random_access}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" onClick={() => input.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading} onClick={() => {
            runtime.reset();
            setAnalysis(null);
            clearAnalysisResult("memory");
          }}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {error && <ErrorNotice message={error} />}
      </div>
      {analysis && <div className="tool-panel wide-panel">
        <ToolPanelHeader title={format ?? analysis.format} subtitle={formatBytes(analysis.size)}
          actions={<AButton variant="outlined" onClick={() => downloadJsonFile("memory-triage.json", analysis)}>{t.exportJson}</AButton>} />
        <InfoTable rows={analysis.rows} />
        {analysis.warnings.map((warning, index) => <WarningNotice text={warning} level={memoryWarningLevel(warning)} key={index} english={english} />)}
        {analysis.modules.length > 0 && <MemoryResultTable t={t} title={t.modules} filterLabel={t.memoryFilterModules}
          headings={[t.base, t.fileSize, t.timestamp_2, t.module]} items={analysis.modules}
          searchText={(module) => `${module.name} ${module.base}`}
          cells={(module) => [module.base, formatBytes(module.size), module.timestamp, module.name]} />}
        {analysis.peHits.length > 0 && <MemoryResultTable t={t} title={t.pe_candidates} filterLabel={t.memoryFilterPe}
          headings={[t.memoryMzOffset, t.memoryPeOffset, t.machine, t.sections]} items={analysis.peHits}
          searchText={(hit) => `${hex(hit.offset)} ${hex(hit.offset + hit.peOffset)} ${hit.machine}`}
          cells={(hit) => [hex(hit.offset), hex(hit.offset + hit.peOffset), hit.machine, hit.sections]} />}
      </div>}
    </div>
  );
}
