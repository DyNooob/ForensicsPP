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
import { ErrorNotice, WarningNotice } from "../components/AnalysisNotice";
import { AButton, ALinearProgress, ASelect, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import type { BulkLocation, BulkScanResult } from "../features/bulk/analyzer";
import type { BulkWorkerProgress, BulkWorkerRequest } from "../features/bulk/bulk.worker";
import { useToolRuntime } from "../core/runtime";
import { buildBulkEnvelope } from "../features/bulk/envelope";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { downloadJsonFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";

const pageSize = 100;

const hexadecimal = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const byteRange = ({ offset, endOffset }: BulkLocation) => `${hexadecimal(offset)}–${hexadecimal(endOffset - 1)}`;

function Location({ location }: { location: BulkLocation }) {
  return <div className="bulk-location"><code>{byteRange(location)}</code><small>{location.encoding}</small></div>;
}

export function BulkArtifactTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [result, setResult] = React.useState<BulkScanResult | null>(null);
  const [progress, setProgress] = React.useState(0);
  const [filter, setFilter] = React.useState("");
  const [kind, setKind] = React.useState("");
  const [page, setPage] = React.useState(0);
  const input = React.useRef<HTMLInputElement>(null);
  const runtime = useToolRuntime("bulk", active);
  const loading = runtime.status === "running";
  const error = runtime.error?.error ?? "";

  const clearResults = () => {
    setResult(null);
    setProgress(0);
    setFilter("");
    setKind("");
    setPage(0);
    clearAnalysisResult("bulk");
  };

  const load = async (file?: File) => {
    if (!file || !active) return;
    runtime.cancel();
    clearResults();
    const startedAt = new Date().toISOString();
    try {
      let requestId = 0;
      const next = await runtime.run(context => {
        requestId = context.requestId;
        return runWorkerTask<BulkWorkerRequest, BulkScanResult, BulkWorkerProgress>({
          createWorker: () => new Worker(new URL("../features/bulk/bulk.worker.ts", import.meta.url), { type: "module" }),
          request: { file },
          signal: context.signal,
          onProgress: ({ bytes, total }) => runtime.commit(requestId, () => setProgress(total ? bytes / total : 0)),
        });
      }, { stage: "bulk artifact scan", recovery: "reset" });
      runtime.commit(requestId, () => {
        setResult(next);
        publishAnalysisResult("bulk", buildBulkEnvelope(next, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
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
      if (handoff) void loadRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("bulk", consume);
  }, [active]);

  const items = React.useMemo(() => {
    const query = filter.trim().toLowerCase();
    return (result?.items ?? []).filter((item) => {
      if (kind && item.type !== kind) return false;
      if (!query) return true;
      const locations = item.alternateLocation ? [item, item.alternateLocation] : [item];
      return item.type.toLowerCase().includes(query) || item.value.toLowerCase().includes(query) ||
        locations.some((location) => [String(location.offset), byteRange(location), location.encoding]
          .some((value) => value.toLowerCase().includes(query)));
    });
  }, [result, filter, kind]);
  const start = page * pageSize;
  const end = Math.min(start + pageSize, items.length);
  const filtered = Boolean(kind || filter.trim());

  const exportFiltered = () => {
    if (!result) return;
    const counts: BulkScanResult["counts"] = {};
    for (const item of items) counts[item.type] = (counts[item.type] ?? 0) + 1;
    downloadJsonFile("bulk-artifacts-filtered.json", {
      ...result, items, counts, filter: { text: filter.trim(), type: kind }, totalItemCount: result.items.length,
    });
  };

  return <div className="tool-grid bulk-artifact-workbench">
    <div className="tool-panel wide-panel">
      <PanelTitle title={t.bulk_artifact_scanner} />
      <input ref={input} type="file" aria-hidden="true" tabIndex={-1} onChange={(event) => {
        const file = event.currentTarget.files?.[0];
        event.currentTarget.value = "";
        void load(file);
      }} />
      <button type="button" className="desktop-drop-zone" onClick={() => input.current?.click()}
        onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
          event.preventDefault();
          void load(event.dataTransfer.files?.[0]);
        }}>
        <strong>{result?.name ?? t.open_any_large_file}</strong>
        <span>{result ? `${formatBytes(result.scannedBytes)} / ${formatBytes(result.size)}` : t.streaming_extraction_of_ioc_like_and_forensic_strings_with_byte_offsets}</span>
      </button>
      <div className="action-row">
        <AButton variant="filled" onClick={() => input.current?.click()}>{t.selectFile}</AButton>
        <AButton variant="text" disabled={!loading && !result && !error} onClick={() => {
          runtime.reset();
          clearResults();
        }}>{loading ? t.binary_strings_cancel : t.clear}</AButton>
      </div>
      {loading && <><ALinearProgress /><small>{(progress * 100).toFixed(1)}%</small></>}
      {error && <ErrorNotice message={error} />}
    </div>
    {result && <div className="tool-panel wide-panel bulk-result-panel">
      <ToolPanelHeader title={t.extracted_artifacts} subtitle={result.items.length.toLocaleString()}
        actions={<AButton variant="outlined" onClick={() => downloadJsonFile("bulk-artifacts.json", result)}>{t.exportJson}</AButton>} />
      <InfoTable rows={[
        [t.bulkCoveredPrefix, `${formatBytes(result.scannedBytes)} / ${formatBytes(result.size)}`],
        [t.counts, Object.entries(result.counts).map(([label, count]) => `${label} (${count})`).join(" · ") || "--"],
      ]} />
      {result.truncated && <WarningNotice text={t.bulkItemLimit.replace("{limit}", result.itemLimit.toLocaleString())}
        english={t.waiting === "Waiting"} />}
      <div className="bulk-result-filters">
        <input className="text-input" value={filter} aria-label={t.bulkFilter} placeholder={t.bulkFilter}
          onChange={(event) => { setFilter(event.currentTarget.value); setPage(0); }} />
        <ASelect aria-label={t.componentType} value={kind} onChange={(value) => { setKind(String(value)); setPage(0); }} options={[
          { value: "", label: t.all }, ...Object.entries(result.counts).filter(([, count]) => count > 0)
            .map(([value, count]) => ({ value, label: `${value} (${count})` }))
        ]} />
      </div>
      {filtered && <div className="action-row"><AButton variant="outlined" onClick={exportFiltered}>{t.bulkExportFiltered}</AButton></div>}
      {items.length ? <>
        <ResponsiveDataTable className="bulk-results-table"
          headings={[t.httpHeaderValue, t.bulkByteRange, t.componentType, t.regexContext]}
          rows={items.slice(start, end).map((item, index) => ({
            key: start + index,
            cells: [
              <>{item.value} <AButton variant="text" size="small" onClick={() => void copyText(item.value)}>{t.copy}</AButton></>,
              <><Location location={item} />
                {item.alternateLocation && <><Location location={item.alternateLocation} /><small>{t.bulkAmbiguousEncoding}</small></>}</>,
              item.type,
              <details><summary>{t.bulkShowContext}</summary><div className="bulk-context">{item.context}</div></details>,
            ],
          }))} />
        <div className="button-row bulk-pagination">
          <span role="status">{start + 1}–{end} / {items.length.toLocaleString()}</span>
          <AButton disabled={!page} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
          <AButton disabled={end === items.length} onClick={() => setPage(page + 1)}>{t.next}</AButton>
        </div>
      </> : <div className="empty-state">{filtered ? t.no_matching_entries : t.bulkNoArtifacts}</div>}
    </div>}
  </div>;
}
