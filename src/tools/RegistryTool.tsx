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

import { ErrorNotice, FileOpenFeedback, WarningNotice } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { ArrowLeftOutlined, DownloadOutlined, FolderOpenOutlined, RightOutlined } from "@ant-design/icons";
import { AButton, ALinearProgress, ATextField, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PageJump, PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { ByteOffsetJump } from "../components/ReaderBytePreview";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { hashFileInWorker } from "../features/hash/task";
import { formatRegistryHex, registryValueUsesHex, resolveRegistryKeyPath, type RegistryHive, type RegistryValue } from "../features/registry/analyzer";
import { buildRegistryEnvelope } from "../features/registry/envelope";
import type { RegistryWorkerRequest, RegistryWorkerResult } from "../features/registry/registry.worker";
import { copy } from "../i18n";
import { copyText } from "../utils/clipboard";
import { downloadBlob, downloadTextFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { takeToolDropFiles } from "../utils/droppedFiles";

const LIMIT = 256 * 1024 * 1024;
const MAX_PERSISTED_REGISTRY_BYTES = 8 * 1024 * 1024;
const PAGE_SIZE = 100;
const MAX_HEX_COPY_BYTES = 64 * 1024;
const HEX_PAGE_BYTES = 4 * 1024;
type RegistryWorkspace = { hive: RegistryHive; selectedId: number; query: string; valueFilter: string; fileName: string; fileSize: number; sha256?: string };
type RegistryReview = Pick<RegistryWorkspace, "selectedId" | "query" | "valueFilter"> & { keyPage: number; valuePage: number };
type KeyHit = { id: number; valueIndex: number };
type ValueDetail = { path: string; entry: RegistryValue; hex?: { text: string; page: number; highlight?: number }; reading?: boolean; error?: boolean };
type RegistryPathOrigin = { review: RegistryReview; keyScroll: number; valueScroll: number; outerScroll: number };
const defaultReview: RegistryReview = { selectedId: 0, query: "", valueFilter: "", keyPage: 0, valuePage: 0 };
const emptyKeyResults: readonly KeyHit[] = [];
const emptyChildKeys: readonly number[] = [];

function isRegistryWorkspace(value: unknown): value is RegistryWorkspace {
  return Boolean(value && typeof value === "object" && "hive" in value && value.hive && typeof value.hive === "object" &&
    "keys" in value.hive && Array.isArray(value.hive.keys) && "selectedId" in value && "fileName" in value && "fileSize" in value);
}

function isRegistryReview(value: unknown): value is RegistryReview {
  if (!value || typeof value !== "object") return false;
  const view = value as Partial<RegistryReview>;
  return typeof view.query === "string" && typeof view.valueFilter === "string"
    && [view.selectedId, view.keyPage, view.valuePage].every(number => typeof number === "number" && Number.isSafeInteger(number) && number >= 0);
}

function matchesValue(value: RegistryValue, query: string) {
  return `${value.name} ${value.type} ${value.value}`.toLowerCase().includes(query);
}

function isHexPreview(value: RegistryValue) {
  return Boolean(value.rawData || registryValueUsesHex(value.type, value.size) && value.value.endsWith(" ..."));
}

function* findKeys(hive: RegistryHive, query: string): Generator<KeyHit | null> {
  let checked = 0;
  for (const key of hive.keys) {
    let valueIndex = -1;
    for (const [index, value] of key.values.entries()) {
      if (++checked % 128 === 0) yield null;
      if (matchesValue(value, query)) {
        valueIndex = index;
        break;
      }
    }
    if (valueIndex >= 0 || key.path.toLowerCase().includes(query)) yield { id: key.id, valueIndex };
    if (++checked % 128 === 0) yield null;
  }
}

function keyPager(page: number, count: number) {
  const total = Math.max(1, Math.ceil(count / PAGE_SIZE));
  return { current: Math.min(page, total - 1), total };
}

function Pager({ current, total, onPage, t, scope }: ReturnType<typeof keyPager> & { onPage: (page: number) => void; t: (typeof copy)["zh"]; scope: unknown }) {
  return total > 1 && <div className="button-row compact-buttons registry-pager">
    <AButton disabled={!current} onClick={() => onPage(current - 1)}>{t.previous}</AButton>
    <span role="status">{current + 1} / {total}</span>
    <PageJump t={t} page={current} pageCount={total} scope={scope} onPageChange={onPage} />
    <AButton disabled={current + 1 >= total} onClick={() => onPage(current + 1)}>{t.next}</AButton>
  </div>;
}

export function RegistryTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const english = t.waiting === "Waiting";
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const originalInputRef = React.useRef<HTMLInputElement | null>(null);
  const keyFilterRef = React.useRef<HTMLDivElement | null>(null);
  const detailRef = React.useRef<HTMLElement | null>(null);
  const pathForm = React.useRef<HTMLDetailsElement | null>(null);
  const restoredLocation = React.useRef<RegistryPathOrigin | null>(null);
  const pathErrorId = React.useId();
  const hexNavigationRef = React.useRef<HTMLDivElement | null>(null);
  const rawValueRef = React.useRef<HTMLPreElement | null>(null);
  const focusIntent = React.useRef<"detail" | number | null>(null);
  const [sourceFile, setSourceFile] = React.useState<File | null>(null);
  const [hive, setHive] = React.useState<RegistryHive | null>(null);
  const [review, setReview] = React.useState(defaultReview);
  const changeReview = (changes: Partial<RegistryReview>) => setReview(current => ({ ...current, ...changes }));
  const { selectedId, query, valueFilter } = review;
  const [pathDraft, setPathDraft] = React.useState("");
  const [pathError, setPathError] = React.useState("");
  const [pathOrigin, setPathOrigin] = React.useState<RegistryPathOrigin | null>(null);
  const [valueDetail, setValueDetail] = React.useState<ValueDetail | null>(null);
  const [openingFile, setOpeningFile] = React.useState<{ name: string; original: boolean } | null>(null);
  const runtime = useToolRuntime("registry", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  const [fileMeta, setFileMeta] = React.useState<{ name: string; size: number; sha256?: string } | null>(null);
  useWorkspaceSessionData(Boolean(sourceFile));
  const workspace = useAnalysisReview({
    id: "registry",
    version: 1,
    isValidAnalysis: isRegistryWorkspace,
    isValidReview: isRegistryReview,
    review: hive ? review : null,
    onRestore: (restored, view) => {
      setSourceFile(null);
      setFileMeta({ name: restored.fileName, size: restored.fileSize, sha256: restored.sha256 });
      setHive(restored.hive);
      const position = view ?? { ...defaultReview, selectedId: restored.selectedId, query: restored.query ?? "", valueFilter: restored.valueFilter ?? "" };
      setReview({ ...position, selectedId: restored.hive.keys[position.selectedId] ? position.selectedId : restored.hive.rootId });
    }
  });
  React.useEffect(() => {
    if (!active) setValueDetail(null);
  }, [active]);
  const selected = hive?.keys[selectedId] ?? null;
  const needle = query.trim().toLowerCase();
  const [search, setSearch] = React.useState<{ hive: RegistryHive; query: string; hits: KeyHit[] } | null>(null);
  React.useEffect(() => {
    if (!active || !needle || !hive) return;
    const iterator = findKeys(hive, needle);
    const hits: KeyHit[] = [];
    const run = () => {
      const deadline = performance.now() + 8;
      do {
        const next = iterator.next();
        if (next.done) {
          setSearch({ hive, query: needle, hits });
          return;
        }
        if (next.value) hits.push(next.value);
      } while (performance.now() < deadline);
      timer = window.setTimeout(run, 0);
    };
    let timer = window.setTimeout(run, 100);
    return () => window.clearTimeout(timer);
  }, [active, hive, needle]);
  const searchHits = search && search.hive === hive && search.query === needle ? search.hits : null;
  const childKeys = selected?.children ?? emptyChildKeys;
  const keyResults = needle ? searchHits ?? emptyKeyResults : childKeys;
  const keyCount = keyResults.length;
  const keysPage = keyPager(review.keyPage, keyCount);
  const changeKeyPage = (keyPage: number) => changeReview({ keyPage });
  const start = keysPage.current * PAGE_SIZE;
  const shownKeys = needle ? searchHits?.slice(start, start + PAGE_SIZE) ?? []
    : childKeys.slice(start, start + PAGE_SIZE).map(id => ({ id, valueIndex: -1 }));
  const visibleValues = React.useMemo(() => {
    const needle = valueFilter.trim().toLowerCase();
    const values = selected?.values ?? [];
    return needle ? values.filter(value => matchesValue(value, needle)) : values;
  }, [selected, valueFilter]);
  const valuesPage = keyPager(review.valuePage, visibleValues.length);
  const valueStart = valuesPage.current * PAGE_SIZE;
  const changeValuePage = (valuePage: number) => changeReview({ valuePage });
  const { viewport: keyListRef, moveRowFocus: moveKeyFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: keysPage.current, pageSize: PAGE_SIZE, rows: keyResults, selector: "[data-registry-key]", onPageChange: changeKeyPage,
  });
  const { viewport: valueListRef, moveRowFocus: moveValueFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: valuesPage.current, pageSize: PAGE_SIZE, rows: visibleValues, selector: ".registry-value-action", onPageChange: changeValuePage,
  });

  React.useLayoutEffect(() => {
    const intent = focusIntent.current;
    if (intent === null) return;
    if (typeof intent === "number" && intent >= 0 && needle && !searchHits) return;
    focusIntent.current = null;
    if (intent === "detail") {
      detailRef.current?.focus({ preventScroll: true });
      detailRef.current?.scrollIntoView({ block: "nearest" });
      return;
    }
    const list = keyListRef.current;
    const location = restoredLocation.current;
    restoredLocation.current = null;
    if (location) {
      list?.scrollTo({ top: location.keyScroll, behavior: "instant" });
      valueListRef.current?.scrollTo({ top: location.valueScroll, behavior: "instant" });
      detailRef.current?.closest(".tool-body")?.scrollTo({ top: location.outerScroll, behavior: "instant" });
    }
    const button = list?.querySelector<HTMLButtonElement>(`[data-registry-key="${intent}"]`);
    const target = button ?? keyFilterRef.current?.querySelector("input");
    target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    target?.focus({ preventScroll: true });
  }, [review, needle, searchHits, keyListRef, valueListRef]);
  const hexLoaded = valueDetail?.hex !== undefined;
  React.useLayoutEffect(() => {
    if (hexLoaded) hexNavigationRef.current?.querySelector("input")?.focus();
  }, [hexLoaded]);
  React.useLayoutEffect(() => {
    if (sourceFile) rawValueRef.current?.focus();
  }, [sourceFile]);
  const resetPathJump = () => {
    setPathDraft("");
    setPathError("");
    setPathOrigin(null);
    restoredLocation.current = null;
    if (pathForm.current) pathForm.current.open = false;
  };
  const open = async (next: File | undefined, original = false) => {
    if (!next || !active) return;
    if (original && (sourceFile || !fileMeta?.sha256)) return;
    runtime.cancel();
    setOpeningFile({ name: next.name, original });
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (original) {
          if (next.size !== fileMeta?.size || (await hashFileInWorker(next, ["sha256"], { signal })).sha256 !== fileMeta.sha256) {
            throw new Error(t.registrySourceMismatch);
          }
          runtime.commit(requestId, () => setSourceFile(next));
          return;
        }
        if (next.size > LIMIT) throw new Error(t.hive_exceeds_the_256_mib_limit);
        const bytes = await next.arrayBuffer();
        signal.throwIfAborted();
        const persist = next.size <= MAX_PERSISTED_REGISTRY_BYTES;
        const { hive: result, sha256 } = await runWorkerTask<RegistryWorkerRequest, RegistryWorkerResult>({
          createWorker: () => new Worker(new URL("../features/registry/registry.worker.ts", import.meta.url), { type: "module" }),
          request: { bytes, fingerprint: persist },
          transfer: [bytes],
          signal,
          timeoutMs: 180_000
        });
        runtime.commit(requestId, () => {
          const envelope = buildRegistryEnvelope(result, { sourceName: next.name, sourceSize: next.size });
          setSourceFile(next);
          setFileMeta({ name: next.name, size: next.size, sha256 });
          setHive(result);
          setReview({ ...defaultReview, selectedId: result.rootId });
          setSearch(null);
          setValueDetail(null);
          resetPathJump();
          publishAnalysisResult("registry", envelope, [next]);
          if (persist) workspace.save({ hive: result, selectedId: result.rootId, query: "", valueFilter: "", fileName: next.name, fileSize: next.size, sha256 });
          else workspace.clear();
        });
      });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };
  const openRef = React.useRef(open);
  openRef.current = open;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("registry");
      if (handoff) void openRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("registry", consume);
  }, [active]);
  const clear = () => {
    runtime.reset();
    workspace.clear();
    setSourceFile(null);
    setFileMeta(null);
    setHive(null);
    clearAnalysisResult("registry");
    setReview(defaultReview);
    setSearch(null);
    setValueDetail(null);
    resetPathJump();
    setOpeningFile(null);
    if (inputRef.current) inputRef.current.value = "";
  };
  const openKeyPath = () => {
    if (!hive) return;
    const result = resolveRegistryKeyPath(hive, pathDraft);
    if (typeof result === "string") {
      setPathError(result === "ambiguous" ? t.registryPathAmbiguous : t.registryPathNotFound);
      return;
    }
    setPathError("");
    if (pathForm.current) pathForm.current.open = false;
    setPathOrigin({ review: { ...review, keyPage: keysPage.current, valuePage: valuesPage.current },
      keyScroll: keyListRef.current?.scrollTop ?? 0, valueScroll: valueListRef.current?.scrollTop ?? 0,
      outerScroll: detailRef.current?.closest(".tool-body")?.scrollTop ?? 0 });
    focusIntent.current = "detail";
    setReview({ ...defaultReview, selectedId: result.key.id });
  };
  const returnFromPath = () => {
    if (!pathOrigin) return;
    restoredLocation.current = pathOrigin;
    focusIntent.current = pathOrigin.review.selectedId;
    setReview(pathOrigin.review);
    setPathOrigin(null);
  };
  const selectKey = ({ id, valueIndex }: KeyHit, keyboardActivation: boolean) => {
    if (keyboardActivation || needle || window.matchMedia("(max-width: 980px)").matches) focusIntent.current = "detail";
    else focusIntent.current = -1;
    changeReview({ selectedId: id, keyPage: needle ? keysPage.current : 0, valueFilter: valueIndex >= 0 ? query : "", valuePage: 0 });
  };
  const parentKey = selected?.parentId != null ? hive?.keys[selected.parentId] : undefined;
  const goUp = () => {
    if (!selected || !parentKey) return;
    const originIndex = parentKey.children.indexOf(selected.id);
    focusIntent.current = selected.id;
    changeReview({ selectedId: parentKey.id, keyPage: Math.floor(Math.max(0, originIndex) / PAGE_SIZE), valueFilter: "", valuePage: 0 });
  };
  const returnToKeys = () => {
    if (!needle && parentKey) {
      goUp();
      return;
    }
    const offset = searchHits?.findIndex(hit => hit.id === selectedId) ?? -1;
    focusIntent.current = selectedId;
    changeReview({ keyPage: offset >= 0 ? Math.floor(offset / PAGE_SIZE) : keysPage.current });
  };
  const exportCurrentKey = () => {
    if (!selected) return;
    const values = selected.values.map(entry => {
      const { rawData: _rawData, ...value } = entry;
      return isHexPreview(entry) ? { ...value, preview: true } : value;
    });
    downloadTextFile(`${selected.name || "registry-key"}.json`, JSON.stringify({ path: selected.path, lastWrite: selected.lastWrite, values }, null, 2), "application/json;charset=utf-8");
  };

  const inspected = valueDetail?.entry;
  const hexPreview = Boolean(inspected && isHexPreview(inspected));
  const rawRanges = !inspected?.incomplete ? inspected?.rawData : undefined;
  const rawSize = inspected?.size;
  const rawBlob = React.useMemo(() => {
    if (!sourceFile || !rawRanges) return null;
    const segments = [];
    for (const { offset, length } of rawRanges) {
      if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(length) || offset < 0 || length < 1 || offset + length > sourceFile.size) return null;
      segments.push(sourceFile.slice(offset, offset + length));
    }
    const blob = new Blob(segments, { type: "application/octet-stream" });
    return blob.size === rawSize ? blob : null;
  }, [rawRanges, rawSize, sourceFile]);
  const hex = valueDetail?.hex;
  const hexStart = (hex?.page ?? 0) * HEX_PAGE_BYTES;
  const highlightIndex = hex?.highlight === undefined ? -1 : (hex.highlight - hexStart) * 3;
  const inspectedText = hex?.text ?? inspected?.value;
  const canCopy = Boolean(inspectedText && !inspected?.incomplete && (!hexPreview || hex));
  const hexPageCount = rawBlob && rawBlob.size > MAX_HEX_COPY_BYTES ? Math.ceil(rawBlob.size / HEX_PAGE_BYTES) : 1;
  const pagedHex = hexPageCount > 1;
  const canReconnect = hexPreview && Boolean(rawRanges && !sourceFile && fileMeta?.sha256);
  const checkingOriginal = openingFile?.original === true && loading;
  const loadHex = async (page = 0, highlight?: number) => {
    if (!rawBlob || !valueDetail || valueDetail.reading) return;
    if (valueDetail.hex?.page === page) {
      setValueDetail({ ...valueDetail, hex: { ...valueDetail.hex, highlight } });
      return;
    }
    const pending = { ...valueDetail, error: false, reading: true };
    setValueDetail(pending);
    try {
      const start = page * HEX_PAGE_BYTES;
      const bytes = await (pagedHex ? rawBlob.slice(start, start + HEX_PAGE_BYTES) : rawBlob).arrayBuffer();
      const text = formatRegistryHex(new Uint8Array(bytes));
      setValueDetail(current => current === pending ? { ...pending, hex: { text, page, highlight }, reading: false } : current);
    } catch {
      setValueDetail(current => current === pending ? { ...pending, error: true, reading: false } : current);
    }
  };
  React.useLayoutEffect(() => {
    const viewport = rawValueRef.current;
    if (!viewport) return;
    const marker = viewport.querySelector("mark");
    viewport.scrollTop = marker ? viewport.scrollTop + marker.getBoundingClientRect().top - viewport.getBoundingClientRect().top - viewport.clientHeight / 3 : 0;
  }, [hex]);

  return <div className="tool-grid browser-tool-workbench registry-browser-workbench">
    <section className="tool-panel wide-panel browser-source-panel">
      <ToolPanelHeader title={t.registry_hive_browser} subtitle={hive && fileMeta ? `${fileMeta.name} · ${hive.keys.length} ${t.keys} · ${formatBytes(fileMeta.size)}` : undefined} />
      <input ref={inputRef} className="hidden-file-input" type="file" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void open(file); }} />
      <input ref={originalInputRef} className="hidden-file-input registry-original-input" type="file" aria-hidden="true" tabIndex={-1}
        onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void open(file, true); }} />
      {!hive && !loading && <div className="desktop-drop-zone" role="button" tabIndex={0} onClick={() => inputRef.current?.click()} onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
        const file = takeToolDropFiles(event)?.[0];
        if (file) void open(file);
      }}><strong>{t.open_a_registry_hive}</strong><span>NTUSER.DAT · SOFTWARE · SYSTEM · SAM · SECURITY</span></div>}
      <div className="action-row">
        <AButton variant="filled" onClick={() => inputRef.current?.click()}><FolderOpenOutlined /> {t.selectFile}</AButton>
        {!sourceFile && fileMeta?.sha256 && <AButton variant="outlined" disabled={loading}
          onClick={() => originalInputRef.current?.click()}>{t.registryReconnectSource}</AButton>}
        {loading && <AButton variant="outlined" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}
        <AButton variant="text" disabled={!loading && !hive && !error && !cancelled} onClick={clear}>{t.clear}</AButton>
      </div>
      {loading && <ALinearProgress />}
      {(!openingFile?.original || !valueDetail) && <FileOpenFeedback fileName={openingFile?.name ?? ""} currentName={fileMeta?.name}
        loading={loading} cancelled={cancelled} error={error} t={t} />}
      {fileMeta && fileMeta.size > MAX_PERSISTED_REGISTRY_BYTES && <p className="tool-storage-note" role="status">{t.this_file_is_available_for_the_current_session_only_files_over_8_mib_are_not_restored_automatically}</p>}
      {workspace.state === "failed" && <p className="tool-storage-note" role="status">{t.automatic_restore_unavailable}</p>}
      {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
      {hive && hive.warnings.length > 0 && <WarningNotice level="danger" text={hive.warnings.map((warning) => english ? warning.replace("主序列号与次序列号不一致，Hive 可能需要事务日志恢复。", "Primary and secondary sequence numbers differ; transaction logs may be required.").replace("Hive 文件头校验和不匹配。", "Hive header checksum does not match.") : warning).join("\n")} english={english} />}
    </section>

    {hive && selected && <>
      <section className="tool-panel browser-tree-panel">
        <ToolPanelHeader title={t.keys_2} subtitle={needle && !searchHits ? undefined : keyCount.toLocaleString()} />
        <div ref={keyFilterRef}><ATextField allowClear value={query} aria-label={t.search_keys_and_values} placeholder={t.search_keys_and_values}
          onChange={event => {
            focusIntent.current = null;
            restoredLocation.current = null;
            changeReview({ query: event.currentTarget.value, keyPage: 0 });
          }} /></div>
        <details className="registry-path-jump" ref={pathForm}>
          <summary>{t.registryGoToKeyPath}</summary>
          <form onSubmit={event => { event.preventDefault(); openKeyPath(); }}>
            <ATextField value={pathDraft} aria-label={t.registryKeyPath} placeholder={`${hive.keys[hive.rootId]?.path ?? "ROOT"}\\…`}
              autoComplete="off" spellCheck={false} aria-invalid={Boolean(pathError)} aria-describedby={pathError ? pathErrorId : undefined}
              onChange={event => { setPathDraft(event.currentTarget.value); setPathError(""); }} />
            <AButton variant="outlined" htmlType="submit">{t.registryGoToKeyPath}</AButton>
          </form>
          {pathError && <p className="analysis-text-warn" role="alert" id={pathErrorId}>{pathError}</p>}
        </details>
        {!needle && <div className="browser-toolbar"><AButton variant="text" disabled={!parentKey} aria-label={t.up} icon={<ArrowLeftOutlined />}
          onClick={goUp} /><code className="browser-path" title={selected.path}>{selected.path}</code></div>}
        <PagedResults t={t} label={t.keys_2} page={keysPage.current} total={keyCount} pageSize={PAGE_SIZE}
          scope={keyResults} onPageChange={changeKeyPage} className="registry-pager">
          <div className="browser-key-list" ref={keyListRef} aria-busy={Boolean(needle && !searchHits)}>
            {shownKeys.map((hit, index) => {
              const key = hive.keys[hit.id];
              const matched = key.values[hit.valueIndex];
              return <button type="button" key={key.id} data-registry-key={key.id}
                aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveKeyFocus(event, start + index)}
                aria-current={key.id === selectedId ? "true" : undefined} title={key.path} onClick={event => selectKey(hit, event.detail === 0)}>
                <span>{key.name}</span>
                <small>{needle ? `${key.path}${matched ? ` · ${matched.name}` : ""}` : `${key.values.length} ${t.values}`}</small>
                <RightOutlined />
              </button>;
            })}
            {!keyCount && <div className="empty-state" role="status">{needle
              ? (searchHits ? t.no_matching_entries : t.registrySearchPending) : t.no_subkeys}</div>}
          </div>
        </PagedResults>
      </section>

      <section className="tool-panel browser-detail-panel" ref={detailRef} tabIndex={-1} aria-label={selected.path}>
        <ToolPanelHeader title={selected.name} subtitle={selected.lastWrite} actions={<>
          <AButton variant="text" onClick={() => void copyText(selected.path)}>{t.json_copy_path}</AButton>
          <AButton variant="outlined" onClick={exportCurrentKey}><DownloadOutlined /> JSON</AButton>
        </>} />
        <InfoTable rows={[[t.jsonPath, selected.path], [t.subkeys, String(selected.children.length)], [t.values_2, String(selected.values.length)]]} />
        <div className="button-row compact-buttons registry-return-keys">
          <AButton variant="text" icon={<ArrowLeftOutlined />} onClick={returnToKeys}>{t.registryReturnToKeys}</AButton>
          {pathOrigin && <AButton variant="text" onClick={returnFromPath}>{t.structuredReturnBeforeJump}</AButton>}
        </div>
        {selected.values.length ? <>
          <ATextField className="browser-value-filter" allowClear value={valueFilter} aria-label={t.filter_current_values}
            placeholder={t.filter_current_values} onChange={event => changeReview({ valueFilter: event.currentTarget.value, valuePage: 0 })} />
          {visibleValues.length > 0 ? <PagedResults t={t} label={t.values_2} page={valuesPage.current} total={visibleValues.length} pageSize={PAGE_SIZE}
            scope={visibleValues} onPageChange={changeValuePage} className="registry-pager">
            <ResponsiveDataTable className="browser-data-table" scrollClassName="browser-value-table-scroll" scrollRef={valueListRef} label={t.values_2}
              headings={[t.name, t.componentType, t.data]} pagination={{ first: valueStart, total: visibleValues.length }}
              rows={visibleValues.slice(valueStart, valueStart + PAGE_SIZE).map((value, index) => ({
                key: `${selected.id}:${valueStart + index}`, cells: [
                  <AButton variant="text" className="registry-value-action" title={value.name} aria-label={`${t.details} · ${value.name}`}
                    aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveValueFocus(event, valueStart + index)}
                    onClick={() => setValueDetail({ path: selected.path, entry: value })}>
                    <span className="structured-row-preview">{value.name}</span>
                  </AButton>, value.type,
                  <span className="structured-row-preview">{value.value.length > 160 ? `${value.value.slice(0, 160).replace(/[\uD800-\uDBFF]$/, "")}…` : value.value || '""'}</span>,
                ],
              }))} />
          </PagedResults> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
        </> : <div className="empty-state">{t.this_key_has_no_values}</div>}
      </section>
    </>}
    <Modal centered title={<span className="structured-row-preview" title={inspected?.name}>{inspected?.name}</span>}
      className="structured-value-modal registry-value-modal" open={valueDetail !== null} onCancel={() => setValueDetail(null)}
      footer={<div className="button-row registry-inspector-actions">
        {rawBlob && <AButton variant="outlined" icon={<DownloadOutlined />} onClick={() =>
          downloadBlob(`${inspected?.name || "registry-value"}.bin`, rawBlob)}>{t.registrySaveRaw}</AButton>}
        {canReconnect && <AButton variant="filled" loading={checkingOriginal} disabled={loading}
          onClick={() => originalInputRef.current?.click()}>{t.registryReconnectSource}</AButton>}
        {canReconnect && checkingOriginal && <AButton variant="text" onClick={runtime.cancel}>{t.cancelEdit}</AButton>}
        {rawBlob && !hex && <AButton variant="filled" loading={valueDetail?.reading} onClick={() => void loadHex()}>
          {pagedHex ? t.registryBrowseHex : t.registryShowFullHex}
        </AButton>}
        {(!hexPreview || hex) && <AButton variant="filled" disabled={!canCopy || valueDetail?.reading}
          onClick={() => void copyText(inspectedText ?? "")}>{pagedHex ? t.registryCopyHexPage : t.copy}</AButton>}
      </div>}>
      {inspected && <>
        <code className="registry-value-path">{valueDetail.path}</code>
        <div className="registry-value-type">{inspected.type} · {formatBytes(inspected.size)}</div>
        {inspected.incomplete ? <p className="tool-storage-note">{t.registryValueIncomplete}</p>
          : hexPreview && !hex && <p className="tool-storage-note">{rawBlob ? t.registryValuePreview
            : sourceFile ? t.registryRawReadError : canReconnect ? t.registryReconnectHint : t.registryReopenSource}</p>}
        {canReconnect && openingFile?.original && <FileOpenFeedback fileName={openingFile.name}
          loading={loading} cancelled={cancelled} error={error} t={t} />}
        {valueDetail.error && <ErrorNotice message={t.registryRawReadError} english={english} />}
        {hex && rawBlob && <div className="registry-hex-navigation" ref={hexNavigationRef}>
          <p className="tool-storage-note registry-hex-range" role="status">{t.registryHexRange
            .replace("{start}", `0x${hexStart.toString(16)}`)
            .replace("{end}", `0x${((pagedHex ? Math.min(hexStart + HEX_PAGE_BYTES, inspected.size) : inspected.size) - 1).toString(16)}`)}</p>
          <ByteOffsetJump offset={hex.highlight ?? hexStart} min={0} max={rawBlob.size - 1} scope={inspected}
            label={t.registryValueByteOffset} disabled={valueDetail.reading} t={t}
            onJump={offset => void loadHex(pagedHex ? Math.floor(offset / HEX_PAGE_BYTES) : 0, offset)} />
          <Pager current={hex.page} total={hexPageCount} onPage={page => void loadHex(page)} t={t} scope={inspected} />
        </div>}
        <pre ref={rawValueRef} className={`structured-full-value registry-full-value${hex ? " registry-full-value-hex" : ""}`} tabIndex={0} role="region" aria-label={t.data}
          aria-busy={valueDetail.reading}>{hex && highlightIndex >= 0 ? <>{hex.text.slice(0, highlightIndex)}<mark>{hex.text.slice(highlightIndex, highlightIndex + 2)}</mark>{hex.text.slice(highlightIndex + 2)}</>
            : inspectedText || '""'}</pre>
      </>}
    </Modal>
  </div>;
}
