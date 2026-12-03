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

import { ErrorNotice, WarningNotice } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useStaleRunGuard } from "../core/runtime";
import { AButton, ALinearProgress, ASelect, InfoTable, PanelTitle } from "../components/ui";
import { copy } from "../i18n";
import type { ArchiveWorkerListing, ArchiveWorkerRequest } from "../features/archive/archive.worker";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { hexPreview, previewText } from "../utils/binary";
import { hashBytesInWorker } from "../features/hash/task";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { runWorkerTask } from "../utils/workerTask";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildArchiveEnvelope } from "../features/archive/envelope";
import { parseArchive, type ArchiveFormat, type ArchiveParseResult } from "../features/archive/archiveParse";
import { readZipDirectory, readZipEntryPayload, type ZipDirectory, type ZipDirectoryEntry } from "../features/archive/zipDirectory";

type EntryMeta = ZipDirectoryEntry;

type ArchiveEntry = EntryMeta & { index: number };

type ArchiveState = {
  name: string;
  size: number;
  kind: string;
  format: ArchiveFormat;
  entries: EntryMeta[];
  skipped: number;
  directoryIssue?: ZipDirectory["issue"];
};

type ArchiveWorkspace = {
  archive: ArchiveState;
  selectedName: string;
  selectedIndex?: number;
  query: string;
  entryType: "all" | "files" | "directories" | "encrypted";
  sortBy: "path" | "size";
};

function isArchiveWorkspace(value: unknown): value is ArchiveWorkspace {
  if (!value || typeof value !== "object" || !("archive" in value) || !value.archive || typeof value.archive !== "object") return false;
  const snapshot = value as Partial<ArchiveWorkspace>;
  return typeof snapshot.archive?.name === "string" && Number.isFinite(snapshot.archive.size) &&
    Array.isArray(snapshot.archive.entries) &&
    snapshot.archive.entries.every(entry => entry && typeof entry.name === "string" && Number.isFinite(entry.uncompressed)) &&
    typeof snapshot.selectedName === "string" &&
    (snapshot.entryType === "all" || snapshot.entryType === "files" || snapshot.entryType === "directories" || snapshot.entryType === "encrypted") &&
    (snapshot.sortBy === "path" || snapshot.sortBy === "size");
}

const MAX_BUFFERED_ARCHIVE_BYTES = 256 * 1024 * 1024;
const MAX_ENTRY_BYTES = 64 * 1024 * 1024;
const MAX_ENTRIES = 2000;
const EMPTY_ENTRIES: EntryMeta[] = [];

function archiveTask<Result>(request: ArchiveWorkerRequest, signal: AbortSignal) {
  return runWorkerTask<ArchiveWorkerRequest, Result>({
    createWorker: () => new Worker(new URL("../features/archive/archive.worker.ts", import.meta.url), { type: "module" }),
    request, transfer: [request.bytes], signal, timeoutMs: 120_000
  });
}

export function parseArchiveEntries(bytes: Uint8Array): { entries: EntryMeta[]; skipped: number } {
  const parsed = parseArchive(bytes, MAX_ENTRIES);
  return parsed ? { entries: parsed.entries, skipped: parsed.skipped } : { entries: [], skipped: 0 };
}

function inferKind(name: string, entries: EntryMeta[], format: ArchiveFormat, gzipped = false) {
  if (format === "tar") return gzipped ? "TAR.GZ" : "TAR";
  if (format === "cpio") return "CPIO";
  const names = new Set(entries.map((entry) => entry.name.toLowerCase()));
  if (names.has("androidmanifest.xml") && entries.some((entry) => /^classes\d*\.dex$/i.test(entry.name))) return "APK";
  if (names.has("meta-inf/manifest.mf") && entries.some((entry) => /\.class$/i.test(entry.name))) return "JAR";
  if (names.has("[content_types].xml") && entries.some((entry) => /^word\//i.test(entry.name))) return "DOCX / OOXML";
  if (names.has("[content_types].xml") && entries.some((entry) => /^xl\//i.test(entry.name))) return "XLSX / OOXML";
  if (names.has("[content_types].xml") && entries.some((entry) => /^ppt\//i.test(entry.name))) return "PPTX / OOXML";
  if (/\.apk$/i.test(name)) return "APK / ZIP";
  if (/\.jar$/i.test(name)) return "JAR / ZIP";
  return "ZIP";
}

function methodLabel(method: number) {
  if (method === 0) return "Stored";
  if (method === 8) return "Deflate";
  return String(method);
}

function isImage(name: string) {
  return /\.(png|jpe?g|gif|webp|bmp)$/i.test(name);
}

function mimeForName(name: string) {
  const extension = name.split(".").pop()?.toLowerCase();
  return ({ png: "image/png", jpg: "image/jpeg", jpeg: "image/jpeg", gif: "image/gif", webp: "image/webp", bmp: "image/bmp" } as Record<string, string>)[extension ?? ""] ?? "application/octet-stream";
}

export function ArchiveTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [archive, setArchive] = React.useState<ArchiveState | null>(null);
  const [selectedIndex, setSelectedIndex] = React.useState(-1);
  const [query, setQuery] = React.useState("");
  const [entryType, setEntryType] = React.useState<"all" | "files" | "directories" | "encrypted">("all");
  const [sortBy, setSortBy] = React.useState<"path" | "size">("path");
  const [loading, setLoading] = React.useState(false);
  const [loadingEntry, setLoadingEntry] = React.useState(false);
  const [loadedEntry, setLoadedEntry] = React.useState<{ index: number; data: Uint8Array } | null>(null);
  const [entryHashes, setEntryHashes] = React.useState<Record<number, string>>({});
  const [entryHashing, setEntryHashing] = React.useState(false);
  const [entryError, setEntryError] = React.useState("");
  const [error, setError] = React.useState("");
  const [dropActive, setDropActive] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const archiveSource = React.useRef<Blob | null>(null);
  const previewRef = React.useRef<HTMLDivElement>(null);
  const guard = useStaleRunGuard(active);
  const entryAbortRef = React.useRef<AbortController | null>(null);
  const entryHashAbortRef = React.useRef<AbortController | null>(null);
  const archiveAbortRef = React.useRef<AbortController | null>(null);
  const workspace = useToolWorkspace<ArchiveWorkspace>({
    id: "archive",
    version: 1,
    isValid: isArchiveWorkspace,
    onRestore: (restored) => {
      setArchive(restored.archive);
      const index = restored.selectedIndex;
      setSelectedIndex(index !== undefined && restored.archive.entries[index]?.name === restored.selectedName
        ? index : restored.archive.entries.findIndex(entry => entry.name === restored.selectedName));
      setQuery(typeof restored.query === "string" ? restored.query : "");
      setEntryType(restored.entryType);
      setSortBy(restored.sortBy);
      archiveSource.current = null;
      setError("");
    }
  });
  React.useEffect(() => () => {
    guard.next();
    entryAbortRef.current?.abort();
    entryHashAbortRef.current?.abort();
    archiveAbortRef.current?.abort();
    archiveSource.current = null;
  }, []);

  React.useEffect(() => {
    if (active) return;
    guard.next();
    archiveAbortRef.current?.abort();
    entryAbortRef.current?.abort();
    entryAbortRef.current = null;
    entryHashAbortRef.current?.abort();
    entryHashAbortRef.current = null;
    setLoading(false);
    setLoadingEntry(false);
    setEntryHashing(false);
  }, [active]);

  const [entryPage, setEntryPage] = React.useState(0);
  React.useEffect(() => setEntryPage(0), [archive?.name, query, entryType, sortBy]);
  const archiveEntries = archive?.entries ?? EMPTY_ENTRIES;
  const entries = React.useMemo(() => archiveEntries.map((entry, index) => ({ ...entry, index })), [archiveEntries]);
  const visibleEntries = React.useMemo(() => {
    const value = query.trim().toLowerCase();
    return entries
      .filter((entry) => {
        if (value && !entry.name.toLowerCase().includes(value)) return false;
        if (entryType === "files" && entry.name.endsWith("/")) return false;
        if (entryType === "directories" && !entry.name.endsWith("/")) return false;
        if (entryType === "encrypted" && !entry.encrypted) return false;
        return true;
      })
      .sort((left, right) => sortBy === "size" ? right.uncompressed - left.uncompressed || left.name.localeCompare(right.name) : left.name.localeCompare(right.name));
  }, [entries, entryType, query, sortBy]);
  const pageCount = Math.max(1, Math.ceil(visibleEntries.length / 100));
  const currentPage = Math.min(entryPage, pageCount - 1);
  const pageEntries = visibleEntries.slice(currentPage * 100, (currentPage + 1) * 100);
  const selected = entries[selectedIndex] ?? null;
  const selectedData = loadedEntry?.index === selectedIndex ? loadedEntry.data : undefined;
  const imageUrl = React.useMemo(() => {
    if (!selected || !selectedData || !isImage(selected.name)) return "";
    const bytes = new Uint8Array(selectedData);
    return URL.createObjectURL(new Blob([bytes.buffer], { type: mimeForName(selected.name) }));
  }, [selected, selectedData]);

  React.useEffect(() => () => { if (imageUrl) URL.revokeObjectURL(imageUrl); }, [imageUrl]);

  const stopEntryTasks = () => {
    entryAbortRef.current?.abort();
    entryAbortRef.current = null;
    entryHashAbortRef.current?.abort();
    entryHashAbortRef.current = null;
    setLoadingEntry(false);
    setEntryHashing(false);
    setEntryError("");
    setLoadedEntry(null);
  };

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    const requestId = guard.next();
    resetArchive();
    setDropActive(false);
    setLoading(true);
    const controller = new AbortController();
    archiveAbortRef.current = controller;
    const startedAt = new Date().toISOString();
    try {
      const directory = await readZipDirectory(file, { maxEntries: MAX_ENTRIES });
      if (!guard.isCurrent(requestId)) return;
      let parsed: Omit<ArchiveParseResult, "contentBytes"> | null;
      let source: Blob = file;
      if (directory) {
        parsed = {
          format: "zip", gzipped: false, entries: directory.entries, skipped: directory.skipped, directoryIssue: directory.issue
        };
      } else {
        if (file.size > MAX_BUFFERED_ARCHIVE_BYTES) throw new Error(t.archive_large_file_requires_zip_directory);
        const bytes = await file.arrayBuffer();
        if (!guard.isCurrent(requestId)) return;
        const result = await archiveTask<ArchiveWorkerListing | null>({ action: "list", bytes, maxEntries: MAX_ENTRIES }, controller.signal);
        parsed = result;
        if (result?.contentBytes) source = new Blob([result.contentBytes as Uint8Array<ArrayBuffer>]);
      }
      if (!parsed) throw new Error(t.no_archive_entries_were_found);
      const { format, entries, skipped, directoryIssue, gzipped } = parsed;
      const firstFile = entries.findIndex(entry => !entry.name.endsWith("/"));
      const selection = firstFile >= 0 ? firstFile : entries.length ? 0 : -1;
      const nextArchive: ArchiveState = {
        name: file.name, size: file.size, kind: inferKind(file.name, entries, format, gzipped), format, entries, skipped, directoryIssue
      };
      guard.commit(requestId, () => {
        archiveSource.current = source;
        setArchive(nextArchive);
        setSelectedIndex(selection);
        workspace.save({ archive: nextArchive, selectedName: entries[selection]?.name ?? "", selectedIndex: selection, query: "", entryType: "all", sortBy: "path" });
        publishAnalysisResult("archive", buildArchiveEnvelope(nextArchive, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
    } catch (caught) {
      if (guard.isCurrent(requestId)) {
        setArchive(null);
        archiveSource.current = null;
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (archiveAbortRef.current === controller) archiveAbortRef.current = null;
      if (guard.isCurrent(requestId)) setLoading(false);
    }
  };

  const loadFileRef = React.useRef(loadFile);
  loadFileRef.current = loadFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("archive");
      if (handoff) void loadFileRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("archive", consume);
  }, [active]);

  const resetArchive = () => {
    archiveAbortRef.current?.abort();
    archiveAbortRef.current = null;
    stopEntryTasks();
    workspace.clear();
    archiveSource.current = null;
    setArchive(null);
    clearAnalysisResult("archive");
    setSelectedIndex(-1);
    setEntryPage(0);
    setQuery("");
    setEntryType("all");
    setSortBy("path");
    setError("");
    setLoading(false);
    setEntryHashes({});
  };

  const clear = () => {
    guard.next();
    resetArchive();
    if (inputRef.current) inputRef.current.value = "";
  };

  const loadEntry = async (entry: ArchiveEntry) => {
    const source = archiveSource.current;
    if (!active || !source || entry.name.endsWith("/") || entry.encrypted || entryAbortRef.current) return null;
    if (loadedEntry?.index === entry.index) return loadedEntry.data;
    const ratio = entry.compressed > 0 ? entry.uncompressed / entry.compressed : entry.uncompressed ? Infinity : 0;
    if (entry.uncompressed > MAX_ENTRY_BYTES || entry.compressed > MAX_ENTRY_BYTES + 1024 * 1024 ||
        (ratio > 500 && entry.uncompressed > 16 * 1024 * 1024)) {
      setEntryError(t.this_entry_is_too_large_or_expands_too_aggressively_for_browser_preview);
      return null;
    }
    setLoadingEntry(true);
    setEntryError("");
    const requestId = guard.current();
    const controller = new AbortController();
    entryAbortRef.current = controller;
    try {
      const { zip, dataOffset, dataLength } = entry;
      let extracted: ArrayBuffer;
      if (zip) {
        const bytes = await readZipEntryPayload(source, entry);
        extracted = await archiveTask<ArrayBuffer>({
          action: "zip-entry", bytes, method: entry.method, size: entry.uncompressed, checksum: zip.crc32
        }, controller.signal);
      } else if (dataOffset !== undefined && dataLength !== undefined) {
        extracted = await source.slice(dataOffset, dataOffset + dataLength).arrayBuffer();
      } else {
        throw new Error(t.this_entry_was_not_extracted_for_preview);
      }
      if (!guard.isCurrent(requestId) || controller.signal.aborted) return null;
      const data = new Uint8Array(extracted);
      setLoadedEntry({ index: entry.index, data });
      return data;
    } catch (caught) {
      if (guard.isCurrent(requestId) && !controller.signal.aborted) setEntryError(caught instanceof Error ? caught.message : String(caught));
      return null;
    } finally {
      if (entryAbortRef.current === controller) {
        entryAbortRef.current = null;
        setLoadingEntry(false);
      }
    }
  };

  const downloadEntry = async () => {
    if (!selected) return;
    const data = selectedData ?? await loadEntry(selected);
    if (!data) return;
    const bytes = new Uint8Array(data.length);
    bytes.set(data);
    downloadBlob(selected.name.split("/").pop() || "entry.bin", new Blob([bytes], { type: "application/octet-stream" }));
  };

  const hashSelectedEntry = async () => {
    if (!active || !selected || selected.name.endsWith("/") || selected.encrypted || entryHashAbortRef.current) return;
    const key = selected.index;
    if (entryHashes[key]) return;
    const requestId = guard.current();
    setEntryHashing(true);
    setEntryError("");
    const controller = new AbortController();
    entryHashAbortRef.current = controller;
    try {
      const data = selectedData ?? await loadEntry(selected);
      if (!data) return;
      const dataCopy = new Uint8Array(data.length);
      dataCopy.set(data);
      const result = await hashBytesInWorker(dataCopy, ["sha256"], { signal: controller.signal });
      if (!guard.isCurrent(requestId) || controller.signal.aborted) return;
      if (!result.sha256) throw new Error(t.sha_256_calculation_returned_no_result);
      setEntryHashes((current) => ({ ...current, [key]: result.sha256 ?? "" }));
    } catch (caught) {
      if (guard.isCurrent(requestId) && !controller.signal.aborted) setEntryError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (entryHashAbortRef.current === controller) {
        entryHashAbortRef.current = null;
        setEntryHashing(false);
      }
    }
  };

  const totalUncompressed = entries.reduce((sum, entry) => sum + entry.uncompressed, 0);
  const fileCount = entries.filter((entry) => !entry.name.endsWith("/")).length;
  const directoryCount = entries.filter((entry) => entry.name.endsWith("/")).length;
  const encryptedCount = entries.filter((entry) => entry.encrypted).length;
  const selectedPreview = selectedData ? previewText(selectedData, 12000) : "";
  const selectedHex = selectedData && !selectedPreview ? hexPreview(selectedData, 256) : "";
  const sourceAvailable = Boolean(archiveSource.current);
  const canExtract = selected && sourceAvailable && !selected.encrypted && !selected.name.endsWith("/");

  return (
    <div className={`tool-grid archive-workbench ${archive ? "has-archive" : "empty-archive"}`}>
      <div className="tool-panel wide-panel archive-source-panel">
        <PanelTitle title={t.archive} />
        <input className="hidden-file-input" ref={inputRef} type="file" tabIndex={-1} aria-hidden="true" accept=".zip,.apk,.jar,.docx,.xlsx,.pptx,.docm,.xlsm,.pptm,.tar,.gz,.tgz,.cpio" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <div className={`desktop-drop-zone ${dropActive ? "active" : ""}`} role="button" tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }} onDragLeave={() => setDropActive(false)}
          onDrop={(event) => { event.preventDefault(); setDropActive(false); void loadFile(event.dataTransfer.files?.[0]); }}>
          <strong>{archive?.name || t.dropFileTitle}</strong>
          <span>{archive ? `${archive.kind} · ${fileCount} ${t.files}` : t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!archive && !error && !loading} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {error && <ErrorNotice message={error} />}
      </div>

      {archive && <>
        <div className="tool-panel wide-panel archive-summary-panel">
          <PanelTitle title={t.summary} />
          <InfoTable rows={[
            [t.componentType, archive.kind],
            [t.archive_size, formatBytes(archive.size)],
            [t.totalFiles, String(fileCount)],
            [t.directories, String(directoryCount)],
            [t.uncompressed_size, formatBytes(totalUncompressed)],
            [t.encrypted_entries, String(encryptedCount)],
            ...(archive.skipped ? [[t.not_listed, String(archive.skipped)] as [string, string]] : [])
          ]} />
          {archive.directoryIssue && <WarningNotice text={
            archive.directoryIssue === "malformed" ? t.archive_directory_incomplete : t.archive_listing_limit
          } />}
        </div>

        <div className="archive-browser-layout wide-panel">
          <div className="tool-panel archive-entry-panel">
            <div className="panel-heading-row">
              <PanelTitle title={t.archive_entries} />
              <div className="button-row compact-buttons">
                <span className="status-pill">{visibleEntries.length}/{entries.length}</span>
                <AButton variant="outlined" disabled={!visibleEntries.length} onClick={() => downloadJsonFile("archive-entries.json", {
                  kind: archive.kind, listed: entries.length, skipped: archive.skipped,
                  directoryIssue: archive.directoryIssue,
                  entries: visibleEntries.map(({ index: _index, ...entry }) => entry)
                })}>{t.exportJson}</AButton>
              </div>
            </div>
            <div className="archive-list-toolbar">
              <input className="text-input" aria-label={t.search_archive_paths} value={query} onChange={(event) => setQuery(event.currentTarget.value)} placeholder={t.search_path} />
              <ASelect aria-label={t.entry_type} value={entryType} onChange={(value) => setEntryType(value as typeof entryType)} options={[
                { value: "all", label: t.all },
                { value: "files", label: t.totalFiles },
                { value: "directories", label: t.directories },
                { value: "encrypted", label: t.encrypted }
              ]} />
              <ASelect aria-label={t.sort_entries} value={sortBy} onChange={(value) => setSortBy(value as typeof sortBy)} options={[
                { value: "path", label: t.jsonPath },
                { value: "size", label: t.fileSize }
              ]} />
            </div>
            <div className="archive-file-list">
              {pageEntries.map((entry) => (
                <button
                  data-severity={entry.encrypted ? "warn" : undefined}
                  className={entry.index === selectedIndex ? "active" : ""}
                  type="button" key={entry.index} title={entry.name}
                  aria-pressed={entry.index === selectedIndex}
                  onClick={() => {
                    if (entry.index === selectedIndex) return;
                    stopEntryTasks();
                    setSelectedIndex(entry.index);
                  }}
                >
                  <span>{entry.name}</span>
                  <small>{entry.encrypted ? `${t.encrypted} · ` : ""}{entry.name.endsWith("/") ? (t.directory) : formatBytes(entry.uncompressed)}</small>
                </button>
              ))}
              {!visibleEntries.length && <div className="empty-state">{entries.length ? t.no_matching_entries : t.archive_empty_directory}</div>}
            </div>
            {pageCount > 1 && <div className="button-row compact-buttons">
              <AButton disabled={!currentPage} onClick={() => setEntryPage(currentPage - 1)}>{t.previous}</AButton>
              <span>{currentPage + 1} / {pageCount}</span>
              <AButton disabled={currentPage + 1 >= pageCount} onClick={() => setEntryPage(currentPage + 1)}>{t.next}</AButton>
            </div>}
            {selected && <div className="archive-mobile-preview">
              <AButton variant="outlined" onClick={() => {
                previewRef.current?.focus({ preventScroll: true });
                previewRef.current?.scrollIntoView({ block: "start" });
              }}>{t.archive_view_selected}</AButton>
            </div>}
          </div>

          <div className="tool-panel archive-preview-panel" ref={previewRef} tabIndex={-1}>
            <div className="panel-heading-row">
              <PanelTitle title={t.preview} />
              <div className="button-row compact-buttons">
                <AButton variant="filled" disabled={!canExtract || Boolean(selectedData) || loadingEntry} onClick={() => selected && void loadEntry(selected)}>{loadingEntry ? t.loading : t.load_preview}</AButton>
                <AButton variant="outlined" disabled={!canExtract || loadingEntry} onClick={() => void downloadEntry()}>{t.save_entry}</AButton>
              </div>
            </div>
            {selected ? <>
              <InfoTable rows={[
                [t.jsonPath, selected.name],
                [t.fileSize, formatBytes(selected.uncompressed)],
                [t.compressedSize, formatBytes(selected.compressed)],
                [t.cipherMethod, methodLabel(selected.method)],
                [t.encrypted, selected.encrypted ? (t.yes) : (t.no)]
              ]} />
              <div className="archive-entry-integrity">
                <span>SHA-256</span>
                {entryHashes[selected.index]
                  ? <button type="button" className="archive-entry-hash" title={t.copy} onClick={() => void copyText(entryHashes[selected.index])}>{entryHashes[selected.index]}</button>
                  : <AButton variant="text" disabled={!canExtract || entryHashing || loadingEntry} onClick={() => void hashSelectedEntry()}>{entryHashing ? t.calculating : t.calculate}</AButton>}
              </div>
              {entryError && <ErrorNotice message={entryError} />}
              {imageUrl ? <div className="archive-image-preview"><img src={imageUrl} alt={selected.name} /></div> : selectedData ? (
                <AutoTextarea aria-label={t.archive_entry_preview} className="single-textarea archive-entry-preview" value={selectedPreview || selectedHex || "--"} readOnly />
              ) : !sourceAvailable ? <WarningNotice text={t.archive_reopen_source} />
                : selected.encrypted ? <WarningNotice text={t.encrypted_entry_cannot_be_previewed} />
                : <div className="empty-state">{t.this_entry_was_not_extracted_for_preview}</div>}
            </> : <div className="empty-state">--</div>}
          </div>
        </div>
      </>}
    </div>
  );
}
