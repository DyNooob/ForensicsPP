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
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ACheckbox, ALinearProgress, ASelect, InfoTable, ToolPanelHeader } from "../components/ui";
import {
  analyzeUuid, analyzeUuidBatch, compareUuidTime, MAX_UUID_INPUT_CHARS, randomUuid, UUID_INPUT_MODES, uuidAnalysesToCsv,
  type IndexedUuid, type UuidAnalysis, type UuidBatchResult, type UuidInputMode
} from "../features/uuid/analyzer";
import type { UuidWorkerRequest } from "../features/uuid/uuid.worker";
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
const statuses = ["all", "valid", "invalid", "duplicate"] as const;
type Status = typeof statuses[number];

function isUuidSort(value: unknown): value is SortMode {
  return sortModes.some((mode) => value === mode);
}

function isInputMode(value: unknown): value is UuidInputMode {
  return UUID_INPUT_MODES.some((mode) => value === mode);
}

function UuidDetails({ item, t, onLocate }: { item: UuidAnalysis; t: Translation; onLocate: () => void }) {
  const rows: Array<[string, string]> = item.valid
    ? [["UUID", item.normalized], [t.version, item.version], [t.uuid_variant_label, item.variant]]
    : [[t.inputText, item.input.length > 240 ? item.input.slice(0, 240) + "…" : item.input]];
  if (item.source) rows.push([t.uuid_source_location, `${item.source.line}:${item.source.column}`]);
  if (item.occurrences) rows.push([t.uuid_input_occurrences, String(item.occurrences)]);
  if (item.timestampValue != null) {
    rows.push([t.uuid_exact_timestamp, item.timestamp]);
    rows.push([item.timestampUnit === "unix-ms" ? t.uuid_unix_ms_field : t.uuid_gregorian_ticks, item.timestampValue]);
  }
  if (item.clockSequence != null) {
    rows.push([t.uuid_clock_sequence, String(item.clockSequence)], [t.node, item.node]);
    rows.push([t.uuid_node_flag, item.nodeKind === "multicast" ? t.uuid_node_multicast : t.uuid_node_unicast]);
  }
  if (item.randA && item.randB) rows.push(["rand_a", item.randA], ["rand_b", item.randB]);
  if (item.valid) rows.push([t.standardBytes, item.bytes], [t.guidBytes, item.guidBytes]);
  return <div className="uuid-details">
    {!item.valid && <ErrorNotice message={t.invalid_uuid} />}
    <InfoTable rows={rows} />
    <div className="action-row uuid-detail-actions">
      {item.source && <AButton variant="outlined" onClick={onLocate}>{t.uuid_locate_input}</AButton>}
      {item.valid && <>
        <AButton variant="outlined" onClick={() => void copyText(item.bytes)}>{t.standardBytes}</AButton>
        <AButton variant="outlined" onClick={() => void copyText(item.guidBytes)}>{t.guidBytes}</AButton>
      </>}
      {item.epochMs != null && <AButton variant="text" onClick={() => void copyText(item.timestamp)}>{t.copy_iso}</AButton>}
    </div>
  </div>;
}

export function UuidTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const [storedInput, setValue, inputReady] = useStoredState("uuid.value.v2", "");
  const value = React.useMemo(() => storedInput.replace(/\r\n?/g, "\n"), [storedInput]);
  const [inputMode, setInputMode] = useStoredState<UuidInputMode>("uuid.inputMode.v1", "auto", isInputMode);
  const [query, setQuery] = useStoredState("uuid.query.v2", "");
  const [sortMode, setSortMode] = useStoredState<SortMode>("uuid.sortMode.v2", "input", isUuidSort);
  const [timeOnly, setTimeOnly] = useStoredState("uuid.timeOnly.v2", false);
  const [status, setStatus] = React.useState<Status>("all");
  const [distinct, setDistinct] = React.useState(false);
  const [selectedIndex, setSelectedIndex] = React.useState(0);
  const [showDetails, setShowDetails] = React.useState(true);
  const [page, setPage] = React.useState(0);
  const [returnIndex, setReturnIndex] = React.useState<number | null>(null);
  const returnScroll = React.useRef({ inner: 0, outer: 0 });
  const [selectGenerated, setSelectGenerated] = React.useState(false);
  const inputRef = React.useRef<HTMLTextAreaElement>(null);
  const singleRef = React.useRef<HTMLDivElement>(null);
  const request = React.useMemo<UuidWorkerRequest>(() => ({ input: value, mode: inputMode }), [value, inputMode]);
  const [pausedRequest, setPausedRequest] = React.useState<UuidWorkerRequest | null>(null);
  const [completed, setCompleted] = React.useState<{ request: UuidWorkerRequest; result?: UuidBatchResult; error?: string } | null>(null);

  const changeInput = (input: string) => {
    setValue(input);
    setPausedRequest(null);
    setSelectedIndex(0);
    setShowDetails(true);
    setPage(0);
    setSelectGenerated(false);
  };
  const replaceInput = (input: string) => {
    changeInput(input);
    setQuery("");
    setTimeOnly(false);
    setStatus("all");
    setDistinct(false);
  };
  useHomeToolDraft("uuid", active, {
    ready: inputReady,
    hasExistingWork: Boolean(value),
    apply: (input) => {
      setInputMode("auto");
      replaceInput(input);
    },
  });

  const hasInput = Boolean(value.trim());
  const inputTooLarge = value.length > MAX_UUID_INPUT_CHARS;
  const inWorker = hasInput && !inputTooLarge && value.length > workerThreshold;
  const current = completed?.request === request ? completed : null;
  const pending = active && inWorker && pausedRequest !== request && !current;
  const inline = React.useMemo(() => hasInput && !inWorker && !inputTooLarge
    ? analyzeUuidBatch(request.input, request.mode) : null, [hasInput, inWorker, inputTooLarge, request]);
  const result = inWorker ? current?.result : inline;

  React.useEffect(() => {
    if (!pending) return;
    const controller = new AbortController();
    const timer = window.setTimeout(() => {
      void runWorkerTask<UuidWorkerRequest, UuidBatchResult>({
        createWorker: () => new Worker(new URL("../features/uuid/uuid.worker.ts", import.meta.url), { type: "module" }),
        request,
        signal: controller.signal,
        timeoutMs: 60_000
      }).then((result) => {
        if (!controller.signal.aborted) setCompleted({ request, result });
      }).catch((error) => {
        if (!controller.signal.aborted) setCompleted({ request, error: error instanceof Error ? error.message : String(error) });
      });
    }, 30);
    return () => { window.clearTimeout(timer); controller.abort(); };
  }, [pending, request]);

  const analyses = result?.items ?? emptyItems;
  const duplicateGroups = result?.items ? result.duplicateGroups : 0;
  const isBatch = analyses.length > 1;
  const deferredQuery = React.useDeferredValue(query);
  const searching = isBatch && deferredQuery !== query;
  const list = React.useMemo(() => {
    const search = deferredQuery.trim().toLowerCase();
    const byteQuery = search.replace(/[\s:-]/g, "");
    const isHexQuery = byteQuery.length > 0 && /^[a-f0-9]+$/.test(byteQuery);
    const indexed = analyses.map((item, index) => ({ item, index }));
    if (!isBatch) return indexed;
    const seen = new Set<string>();
    const rows = indexed.filter(({ item }) => {
      if (timeOnly && item.epochMs == null) return false;
      if ((status === "valid" && !item.valid) || (status === "invalid" && item.valid) || (status === "duplicate" && !item.occurrences)) return false;
      const matches = !search || [
        item.input, item.normalized, item.version, item.variant, item.timestamp, item.timestampValue ?? "", item.node,
        item.bytes, item.guidBytes, item.randA ?? "", item.randB ?? "", String(item.clockSequence ?? "")
      ].some((field) => field.toLowerCase().includes(search))
        || (isHexQuery && item.valid && [item.bytes, item.guidBytes].some((field) => field.replace(/ /g, "").toLowerCase().includes(byteQuery)));
      if (!matches || !distinct || !item.valid) return matches;
      if (seen.has(item.normalized)) return false;
      seen.add(item.normalized);
      return true;
    });
    if (sortMode === "time") rows.sort(compareUuidTime);
    if (sortMode === "version") rows.sort((a, b) => a.item.version.localeCompare(b.item.version) || a.index - b.index);
    return rows;
  }, [analyses, isBatch, deferredQuery, sortMode, timeOnly, status, distinct]);

  const validCount = React.useMemo(() => list.reduce((count, { item }) => count + Number(item.valid), 0), [list]);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(list.length / pageSize) - 1));
  const start = currentPage * pageSize;
  const end = Math.min(start + pageSize, list.length);
  const pageItems = list.slice(start, end);
  const { viewport: listRef, moveRowFocus } = usePagedRowNavigation<HTMLUListElement>({
    page: currentPage, pageSize, rows: list, selector: ".uuid-batch-select", onPageChange: setPage,
  });
  const selected = pageItems.find((row) => row.index === selectedIndex) ?? pageItems[0];
  const selectedItem = selected?.item;
  React.useLayoutEffect(() => {
    setReturnIndex(null);
  }, [currentPage, deferredQuery, sortMode, timeOnly, status, distinct, analyses]);

  React.useLayoutEffect(() => {
    if (!selectGenerated || !result || searching) return;
    const last = analyses.length - 1;
    const position = list.findIndex(({ index }) => index === last);
    if (position < 0) {
      setSelectGenerated(false);
      return;
    }
    const targetPage = Math.floor(position / pageSize);
    if (selectedIndex !== last || page !== targetPage) {
      setSelectedIndex(last);
      setPage(targetPage);
      return;
    }
    setSelectGenerated(false);
    listRef.current?.querySelector(`[data-uuid-index="${last}"]`)?.scrollIntoView({ block: "nearest" });
  }, [selectGenerated, result, searching, analyses.length, list, selectedIndex, page]);

  const select = (row: IndexedUuid, open: boolean) => {
    setSelectedIndex(row.index);
    setShowDetails(open);
    setReturnIndex(null);
  };

  const locateInput = ({ item, index }: IndexedUuid) => {
    if (!item.source || !inputRef.current || searching) return;
    returnScroll.current = { inner: listRef.current?.scrollTop ?? 0, outer: inputRef.current.closest(".tool-body")?.scrollTop ?? 0 };
    revealTextareaSelection(inputRef.current, item.source.start, item.source.end);
    setReturnIndex(index);
  };
  const returnToResult = () => {
    const target = isBatch ? listRef.current?.querySelector<HTMLElement>(`button[data-uuid-index="${returnIndex}"]`) : singleRef.current;
    if (listRef.current) listRef.current.scrollTop = returnScroll.current.inner;
    target?.closest(".tool-body")?.scrollTo({ top: returnScroll.current.outer, behavior: "instant" });
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "nearest" });
    setReturnIndex(null);
  };
  const generate = (version: 4 | 7) => {
    const uuid = randomUuid(version);
    const record = inputMode === "guid-bytes" ? analyzeUuid(uuid).guidBytes
      : inputMode === "rfc-bytes" ? analyzeUuid(uuid).bytes : uuid;
    replaceInput(hasInput ? value + (value.endsWith("\n") ? "" : "\n") + record : record);
    setSelectGenerated(true);
  };
  const exportActions = <>
    <AButton variant="outlined" disabled={!list.length || searching}
      onClick={() => downloadTextFile(`uuid-${Date.now()}.csv`, uuidAnalysesToCsv(list), "text/csv;charset=utf-8")}>{t.exportUuidCsv}</AButton>
    <AButton variant="text" disabled={!list.length || searching}
      onClick={() => downloadJsonFile(`uuid-${Date.now()}.json`, {
        inputMode, filter: isBatch ? { query: query.trim(), timeOnly, order: sortMode, status, distinct } : undefined,
        total: analyses.length, duplicateGroups,
        items: list.map(({ item, index }) => ({ ...item, position: index + 1 }))
      })}>{t.exportJson}</AButton>
    {isBatch && <AButton variant="text" disabled={!validCount || searching}
      onClick={() => void copyText(list.filter(({ item }) => item.valid).map(({ item }) => item.normalized).join("\n"))}>{t.uuid_copy_filtered}</AButton>}
  </>;
  const modeLabels: Record<UuidInputMode, string> = { auto: t.uuid_mode_auto, list: t.uuid_mode_list,
    extract: t.uuid_mode_extract, "rfc-bytes": t.standardBytes, "guid-bytes": t.guidBytes };
  const statusLabels: Record<Status, string> = { all: t.all, valid: t.uuid_valid_format,
    invalid: t.uuid_invalid_format, duplicate: t.uuid_duplicate_group_filter };

  return (
    <div className={`tool-grid uuid-workbench uuid-simple-workbench ${hasInput ? "has-uuid" : "empty-uuid"}`}>
      <div className="tool-panel wide-panel uuid-simple-input-panel">
        <ToolPanelHeader title={t.uuid_input} actions={<>
          {returnIndex != null && <AButton variant="outlined" onClick={returnToResult}>{t.uuid_return_to_result}</AButton>}
          {pending && <AButton variant="text" onClick={() => setPausedRequest(request)}>{t.uuid_cancel_parse}</AButton>}
          {(pausedRequest === request || current?.error) && <AButton variant="outlined"
            onClick={() => { setPausedRequest(null); setCompleted(null); }}>{t.uuid_resume_parse}</AButton>}
          <AButton variant="text" disabled={!value} onClick={() => { replaceInput(""); setCompleted(null); }}>{t.clear}</AButton>
        </>} />
        <AutoTextarea ref={inputRef} className="single-textarea uuid-simple-input" aria-label={t.uuid_input} value={value}
          placeholder={t.paste_one_or_more_uuid_values} onChange={(event) => changeInput(event.currentTarget.value)} />
        <label className="stack-label uuid-input-format">{t.uuid_input_format}
          <ASelect aria-label={t.uuid_input_format} value={inputMode} popupMatchSelectWidth
            onChange={(next) => {
              if (!isInputMode(next)) return;
              setInputMode(next);
              setPage(0);
              setSelectedIndex(0);
              setShowDetails(true);
              setSelectGenerated(false);
            }} options={UUID_INPUT_MODES.map((mode) => ({ value: mode, label: modeLabels[mode] }))} />
        </label>
        {inputMode === "list" && <p className="inline-note">{t.uuid_list_mode_hint}</p>}
        {(inputMode === "rfc-bytes" || inputMode === "guid-bytes") && <p className="inline-note">{t.uuid_byte_mode_hint}</p>}
        {inputTooLarge && <ErrorNotice message={t.uuid_character_limit} />}
        {result?.error === "row-limit" && <ErrorNotice message={t.batch_parsing_is_limited_to_10_000_uuid_values} />}
        {current?.error && <ErrorNotice message={current.error} />}
        {pending && <ALinearProgress />}
        <div className="action-row">
          <AButton variant="filled" onClick={() => generate(4)}>{hasInput ? t.uuid_append_version.replace("{version}", "v4") : `${t.generate} v4`}</AButton>
          <AButton variant="outlined" onClick={() => generate(7)}>{hasInput ? t.uuid_append_version.replace("{version}", "v7") : t.generate_v7}</AButton>
          <AButton variant="outlined" disabled={!selectedItem?.valid || searching}
            onClick={() => selectedItem?.valid && void copyText(selectedItem.normalized)}>{t.copyOutput}</AButton>
        </div>
      </div>

      {!isBatch && selected && <div ref={singleRef} tabIndex={-1} className="tool-panel wide-panel uuid-simple-result-panel">
        <ToolPanelHeader title={t.parsed_uuid} actions={exportActions} />
        <UuidDetails item={selected.item} t={t} onLocate={() => locateInput(selected)} />
      </div>}
      {result?.items?.length === 0 && <div className="tool-panel wide-panel empty-state" role="status">{t.uuid_no_extracted}</div>}

      {isBatch && <div className="tool-panel wide-panel uuid-simple-batch-panel">
        <ToolPanelHeader title={t.uuidBatch}
          subtitle={t.uuid_filtered_count.replace("{valid}", String(validCount)).replace("{shown}", String(list.length)).replace("{total}", String(analyses.length))}
          actions={exportActions} />
        <div className="uuid-simple-filter-row">
          <input className="text-input" type="search" value={query} aria-label={t.uuidSearch}
            onChange={(event) => { setQuery(event.currentTarget.value); setPage(0); }} placeholder={t.uuidSearch} />
          <ASelect aria-label={t.sort_uuids} value={sortMode} popupMatchSelectWidth
            onChange={(value) => { if (isUuidSort(value)) { setSortMode(value); setPage(0); } }}
            options={[{ value: "input", label: t.uuidSortInput }, { value: "time", label: t.uuidSortTime }, { value: "version", label: t.uuidSortVersion }]} />
          <ASelect aria-label={t.uuid_filter_status} value={status} popupMatchSelectWidth
            onChange={(value) => { if (statuses.some((item) => item === value)) { setStatus(value as Status); setPage(0); } }}
            options={statuses.map((value) => ({ value, label: statusLabels[value] }))} />
          <div className="uuid-filter-toggles">
            <ACheckbox className="checkbox-label" checked={timeOnly}
              onChange={(event) => { setTimeOnly(event.target.checked); setPage(0); }}>{t.uuidTimeOnly}</ACheckbox>
            <ACheckbox className="checkbox-label" checked={distinct}
              onChange={(event) => { setDistinct(event.target.checked); setPage(0); }}>{t.uuid_distinct}</ACheckbox>
            {duplicateGroups > 0 && <span className="muted">{t.uuid_duplicate_count.replace("{count}", String(duplicateGroups))}</span>}
          </div>
        </div>
        {list.length ? <PagedResults t={t} label={t.uuidBatch} page={currentPage} total={list.length} pageSize={pageSize}
          scope={list} onPageChange={setPage}>
          <ul ref={listRef} className="uuid-simple-scroll uuid-batch-list" role="list" data-report-output>
            {pageItems.map((record, position) => {
              const { item, index } = record;
              const isSelected = selected?.index === index;
              const isOpen = isSelected && showDetails;
              const detailId = `uuid-detail-${index}`;
              return <li key={index} data-uuid-valid={item.valid} onKeyDown={event => {
                if (!isOpen || event.key !== "Escape" || !event.currentTarget.contains(event.target as Node)) return;
                event.preventDefault();
                event.stopPropagation();
                select(record, false);
                const button = event.currentTarget.querySelector<HTMLButtonElement>(".uuid-batch-select");
                button?.scrollIntoView({ block: "nearest", inline: "nearest" });
                button?.focus({ preventScroll: true });
              }}>
                <button type="button" className="uuid-batch-select" aria-expanded={isOpen} aria-controls={isOpen ? detailId : undefined}
                  aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, start + position)}
                  data-uuid-index={index} data-selected={isSelected} onClick={() => select(record, !isOpen)}>
                  <span className="uuid-batch-position">{index + 1}</span>
                  <code className="uuid-batch-value">{item.valid ? item.normalized : item.input.slice(0, 160)}</code>
                  <span className="uuid-batch-summary">{item.valid
                    ? <><span>{item.version === "--" ? item.variant : item.version}</span>
                      {item.epochMs != null && <time dateTime={item.timestamp}>{item.timestamp}</time>}
                      {item.occurrences && <span>{t.uuid_occurrences_badge.replace("{count}", String(item.occurrences))}</span>}</>
                    : <span className="uuid-batch-invalid">{t.invalid_uuid}</span>}</span>
                </button>
                {isOpen && <div className="uuid-inline-detail" id={detailId}><UuidDetails item={item} t={t} onLocate={() => locateInput(record)} /></div>}
              </li>;
            })}
          </ul>
        </PagedResults> : <div className="empty-state">{t.no_matching_entries}</div>}
      </div>}
    </div>
  );
}
