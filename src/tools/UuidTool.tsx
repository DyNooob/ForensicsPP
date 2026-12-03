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
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { ErrorNotice } from "../components/AnalysisNotice";
import { AutoTextarea } from "../components/AutoTextarea";
import { AButton, ACheckbox, ALinearProgress, ASelect, InfoTable, ToolPanelHeader } from "../components/ui";
import {
  analyzeUuidBatch, compareUuidTime, MAX_UUID_INPUT_CHARS, randomUuid, uuidAnalysesToCsv,
  type IndexedUuid, type UuidAnalysis, type UuidBatchResult
} from "../features/uuid/analyzer";
import type { Translation } from "../i18n";
import { copyText } from "../utils/clipboard";
import { downloadJsonFile, downloadTextFile } from "../utils/files";
import { useStoredState } from "../utils/storage";
import { runWorkerTask } from "../utils/workerTask";

export { analyzeUuid } from "../features/uuid/analyzer";

const pageSize = 50;
const workerThreshold = 4096;
const emptyItems: UuidAnalysis[] = [];
const sortModes = ["input", "time", "version"] as const;
type SortMode = typeof sortModes[number];

function isUuidSort(value: unknown): value is SortMode {
  return sortModes.some((mode) => value === mode);
}

function UuidDetails({ item, t }: { item: UuidAnalysis; t: Translation }) {
  if (!item.valid) return <ErrorNotice message={t.invalid_uuid} />;
  const rows: Array<[string, string]> = [["UUID", item.normalized], [t.version, item.version], [t.uuid_variant_label, item.variant]];
  if (item.timestampValue != null) {
    rows.push([t.uuid_exact_timestamp, item.timestamp]);
    rows.push([item.timestampUnit === "unix-ms" ? t.uuid_unix_ms_field : t.uuid_gregorian_ticks, item.timestampValue]);
  }
  if (item.clockSequence != null) {
    rows.push([t.uuid_clock_sequence, String(item.clockSequence)], [t.node, item.node]);
    rows.push([t.uuid_node_flag, item.nodeKind === "multicast" ? t.uuid_node_multicast : t.uuid_node_unicast]);
  }
  if (item.randA && item.randB) rows.push(["rand_a", item.randA], ["rand_b", item.randB]);
  rows.push([t.standardBytes, item.bytes], [t.guidBytes, item.guidBytes]);
  return <div className="uuid-details">
    <InfoTable rows={rows} />
    <div className="action-row uuid-detail-actions">
      <AButton variant="outlined" onClick={() => void copyText(item.bytes)}>{t.standardBytes}</AButton>
      <AButton variant="outlined" onClick={() => void copyText(item.guidBytes)}>{t.guidBytes}</AButton>
      {item.epochMs != null && <AButton variant="text" onClick={() => void copyText(item.timestamp)}>{t.copy_iso}</AButton>}
    </div>
  </div>;
}

export function UuidTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [value, setValue] = useStoredState("uuid.value.v2", "");
  const [query, setQuery] = useStoredState("uuid.query.v2", "");
  const [sortMode, setSortMode] = useStoredState<SortMode>("uuid.sortMode.v2", "input", isUuidSort);
  const [timeOnly, setTimeOnly] = useStoredState("uuid.timeOnly.v2", false);
  const [selectedIndex, setSelectedIndex] = React.useState(0);
  const [showDetails, setShowDetails] = React.useState(true);
  const [page, setPage] = React.useState(0);
  const listRef = React.useRef<HTMLUListElement | null>(null);
  const [pausedValue, setPausedValue] = React.useState<string | null>(null);
  const [completed, setCompleted] = React.useState<{ input: string; result?: UuidBatchResult; error?: string } | null>(null);

  const changeInput = (input: string) => {
    setValue(input);
    setPausedValue(null);
    setSelectedIndex(0);
    setShowDetails(true);
    setPage(0);
  };
  const replaceInput = (input: string) => {
    changeInput(input);
    setQuery("");
    setTimeOnly(false);
  };
  useHomeToolDraft("uuid", active, replaceInput);

  const hasInput = Boolean(value.trim());
  const inputTooLarge = value.length > MAX_UUID_INPUT_CHARS;
  const inWorker = hasInput && !inputTooLarge && value.length > workerThreshold;
  const current = completed?.input === value ? completed : null;
  const pending = active && inWorker && pausedValue !== value && !current;
  const inline = React.useMemo(() => active && hasInput && !inWorker && !inputTooLarge
    ? analyzeUuidBatch(value) : null, [active, hasInput, inWorker, inputTooLarge, value]);
  const result = inWorker ? current?.result : inline;

  React.useEffect(() => {
    if (!pending) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void runWorkerTask<string, UuidBatchResult>({
        createWorker: () => new Worker(new URL("../features/uuid/uuid.worker.ts", import.meta.url), { type: "module" }),
        request: value,
        signal: controller.signal,
        timeoutMs: 60_000
      }).then((result) => {
        if (!controller.signal.aborted) setCompleted({ input: value, result });
      }).catch((error) => {
        if (!controller.signal.aborted) setCompleted({ input: value, error: error instanceof Error ? error.message : String(error) });
      });
    }, 30);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [pending, value]);

  const analyses = result?.items ?? emptyItems;
  const isBatch = analyses.length > 1;
  const list = React.useMemo(() => {
    const search = query.trim().toLowerCase();
    const byteQuery = search.replace(/[\s:-]/g, "");
    const isHexQuery = byteQuery.length > 0 && /^[a-f0-9]+$/.test(byteQuery);
    const indexed = analyses.map((item, index) => ({ item, index }));
    if (!isBatch) return indexed;
    const rows = indexed.filter(({ item }) => {
      if (timeOnly && item.epochMs == null) return false;
      return !search || [
        item.input, item.normalized, item.version, item.variant, item.timestamp, item.timestampValue ?? "", item.node, item.bytes, item.guidBytes
      ].some((field) => field.toLowerCase().includes(search))
        || (isHexQuery && item.valid && [item.bytes, item.guidBytes].some((field) => field.replace(/ /g, "").toLowerCase().includes(byteQuery)));
    });
    if (sortMode === "time") rows.sort(compareUuidTime);
    if (sortMode === "version") rows.sort((a, b) => a.item.version.localeCompare(b.item.version) || a.index - b.index);
    return rows;
  }, [analyses, isBatch, query, sortMode, timeOnly]);

  const validCount = React.useMemo(() => list.reduce((count, { item }) => count + Number(item.valid), 0), [list]);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(list.length / pageSize) - 1));
  const start = currentPage * pageSize;
  const end = Math.min(start + pageSize, list.length);
  const pageItems = list.slice(start, end);
  const selected = pageItems.find((row) => row.index === selectedIndex) ?? pageItems[0];
  const selectedItem = selected?.item;
  React.useLayoutEffect(() => {
    if (listRef.current) listRef.current.scrollTop = 0;
  }, [currentPage, query, sortMode, timeOnly, analyses]);

  const select = (row: IndexedUuid, open: boolean) => {
    setSelectedIndex(row.index);
    setShowDetails(open);
  };

  return (
    <div className={`tool-grid uuid-workbench uuid-simple-workbench ${hasInput ? "has-uuid" : "empty-uuid"}`}>
      <div className="tool-panel wide-panel uuid-simple-input-panel">
        <ToolPanelHeader title={t.uuid_input} actions={<>
          {pending && <AButton variant="text" onClick={() => setPausedValue(value)}>{t.uuid_cancel_parse}</AButton>}
          {(pausedValue === value || current?.error) && <AButton variant="outlined"
            onClick={() => { setPausedValue(null); setCompleted(null); }}>{t.uuid_resume_parse}</AButton>}
          <AButton variant="text" disabled={!value} onClick={() => { replaceInput(""); setCompleted(null); }}>{t.clear}</AButton>
        </>} />
        <AutoTextarea className="single-textarea uuid-simple-input" aria-label={t.uuid_input} value={value}
          placeholder={t.paste_one_or_more_uuid_values} onChange={(event) => changeInput(event.currentTarget.value)} />
        {inputTooLarge && <ErrorNotice message={t.uuid_character_limit} />}
        {result?.error === "row-limit" && <ErrorNotice message={t.batch_parsing_is_limited_to_10_000_uuid_values} />}
        {current?.error && <ErrorNotice message={current.error} />}
        {pending && <ALinearProgress />}
        <div className="action-row">
          <AButton variant="filled" onClick={() => replaceInput(randomUuid(4))}>{t.generate} v4</AButton>
          <AButton variant="outlined" onClick={() => replaceInput(randomUuid(7))}>{t.generate_v7}</AButton>
          <AButton variant="outlined" disabled={!selectedItem?.valid}
            onClick={() => selectedItem?.valid && void copyText(selectedItem.normalized)}>{t.copyOutput}</AButton>
        </div>
      </div>

      {!isBatch && selectedItem && <div className="tool-panel wide-panel uuid-simple-result-panel">
        <ToolPanelHeader title={t.parsed_uuid} />
        <UuidDetails item={selectedItem} t={t} />
      </div>}

      {isBatch && <div className="tool-panel wide-panel uuid-simple-batch-panel">
        <ToolPanelHeader title={t.uuidBatch}
          subtitle={t.uuid_filtered_count.replace("{valid}", String(validCount)).replace("{shown}", String(list.length)).replace("{total}", String(analyses.length))}
          actions={<>
            <AButton variant="outlined" disabled={!list.length}
              onClick={() => downloadTextFile(`uuid-${Date.now()}.csv`, uuidAnalysesToCsv(list), "text/csv;charset=utf-8")}>{t.exportUuidCsv}</AButton>
            <AButton variant="text" disabled={!list.length}
              onClick={() => downloadJsonFile(`uuid-${Date.now()}.json`, {
                filter: { query: query.trim(), timeOnly, order: sortMode }, total: analyses.length,
                items: list.map(({ item, index }) => ({ ...item, position: index + 1 }))
              })}>{t.exportJson}</AButton>
            <AButton variant="text" disabled={!validCount}
              onClick={() => void copyText(list.filter(({ item }) => item.valid).map(({ item }) => item.normalized).join("\n"))}>{t.uuid_copy_filtered}</AButton>
          </>} />
        <div className="uuid-simple-filter-row">
          <input className="text-input" value={query} aria-label={t.uuidSearch}
            onChange={(event) => { setQuery(event.currentTarget.value); setPage(0); }} placeholder={t.uuidSearch} />
          <ASelect aria-label={t.sort_uuids} value={sortMode} popupMatchSelectWidth
            onChange={(value) => { if (isUuidSort(value)) { setSortMode(value); setPage(0); } }}
            options={[{ value: "input", label: t.uuidSortInput }, { value: "time", label: t.uuidSortTime }, { value: "version", label: t.uuidSortVersion }]} />
          <ACheckbox className="checkbox-label" checked={timeOnly}
            onChange={(event) => { setTimeOnly(event.target.checked); setPage(0); }}>{t.uuidTimeOnly}</ACheckbox>
        </div>
        {list.length ? <ul ref={listRef} className="uuid-simple-scroll uuid-batch-list" role="list" data-report-output>
          {pageItems.map((record) => {
            const { item, index } = record;
            const isSelected = selected?.index === index;
            const isOpen = isSelected && showDetails;
            const detailId = `uuid-detail-${index}`;
            return <li key={index} data-uuid-valid={item.valid}>
              <button type="button" className="uuid-batch-select" aria-expanded={isOpen} aria-controls={isOpen ? detailId : undefined}
                data-selected={isSelected} onClick={() => select(record, !isOpen)}>
                <span className="uuid-batch-position">{index + 1}</span>
                <code className="uuid-batch-value">{item.valid ? item.normalized : item.input.slice(0, 160)}</code>
                <span className="uuid-batch-summary">{item.valid
                  ? <><span>{item.version === "--" ? item.variant : item.version}</span>
                    {item.epochMs != null && <time dateTime={item.timestamp}>{item.timestamp}</time>}</>
                  : <span className="uuid-batch-invalid">{t.invalid_uuid}</span>}</span>
              </button>
              {isOpen && <div className="uuid-inline-detail" id={detailId}><UuidDetails item={item} t={t} /></div>}
            </li>;
          })}
        </ul> : <div className="empty-state">{t.no_matching_entries}</div>}
        {list.length > pageSize && <div className="action-row">
          <span role="status">{start + 1}–{end} / {list.length}</span>
          <AButton variant="outlined" disabled={!currentPage} onClick={() => setPage(currentPage - 1)}>{t.previous_page}</AButton>
          <AButton variant="outlined" disabled={end === list.length} onClick={() => setPage(currentPage + 1)}>{t.next_page}</AButton>
        </div>}
      </div>}
    </div>
  );
}
