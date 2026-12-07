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
import { copyText } from "../utils/clipboard";
import React from "react";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { useStaleRunGuard, useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { AButton, ALinearProgress, ASelect, InfoTable, PanelTitle } from "../components/ui";
import { PagedResults, pagedRowShortcuts, ResultPositionJump, usePagedRowNavigation } from "../components/PageJump";
import { copy } from "../i18n";
import type { ArchiveWorkerListing, ArchiveWorkerRequest } from "../features/archive/archive.worker";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { hashBytesInWorker, hashFileInWorker } from "../features/hash/task";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildArchiveEnvelope } from "../features/archive/envelope";
import { parseArchive, type ArchiveFormat } from "../features/archive/archiveParse";
import { MAX_CLASSIC_ZIP_ENTRIES, readZipEntryPayload, type ZipDirectory, type ZipDirectoryEntry } from "../features/archive/zipDirectory";
import { ByteRangePreview } from "../features/file/ByteRangePreview";
import { ArchiveFolderNavigation } from "../features/archive/FolderNavigation";
import { archiveEntryPath, indexArchiveFolders } from "../features/archive/folders";

type EntryMeta = ZipDirectoryEntry;

type ArchiveEntry = EntryMeta & { index: number };

type ArchiveState = {
  name: string;
  size: number;
  kind: string;
  format: ArchiveFormat;
  entries: EntryMeta[];
  skipped: number;
  gzipped?: boolean;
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

type ArchiveReview = Pick<ArchiveWorkspace, "query" | "entryType" | "sortBy"> & {
  page: number;
  selectedIndex: number;
  folder?: string;
  directOnly?: boolean;
  sourceHash?: string;
};
const entryTypes = ["all", "files", "directories", "encrypted"] as const;
const sortOptions = ["path", "size"] as const;

function isArchiveReview(value: unknown): value is ArchiveReview {
  if (!value || typeof value !== "object") return false;
  const review = value as Partial<ArchiveReview>;
  return typeof review.query === "string" && entryTypes.some(type => type === review.entryType)
    && sortOptions.some(sort => sort === review.sortBy)
    && (review.folder === undefined || typeof review.folder === "string" && (!review.folder || review.folder.endsWith("/")))
    && (review.directOnly === undefined || typeof review.directOnly === "boolean")
    && (review.sourceHash === undefined || typeof review.sourceHash === "string" && /^[0-9a-f]{64}$/i.test(review.sourceHash))
    && typeof review.page === "number" && Number.isSafeInteger(review.page) && review.page >= 0
    && typeof review.selectedIndex === "number" && Number.isSafeInteger(review.selectedIndex) && review.selectedIndex >= -1;
}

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
const MAX_BUFFERED_ENTRIES = 2000;
const ENTRY_PAGE_SIZE = 100;
const EMPTY_ENTRIES: EntryMeta[] = [];

function archiveTask<Result>(request: ArchiveWorkerRequest, signal: AbortSignal) {
  return runWorkerTask<ArchiveWorkerRequest, Result>({
    createWorker: () => new Worker(new URL("../features/archive/archive.worker.ts", import.meta.url), { type: "module" }),
    request, transfer: "bytes" in request ? [request.bytes] : [], signal, timeoutMs: 120_000
  });
}

async function readArchiveSource(file: File, signal: AbortSignal, t: (typeof copy)["zh"]) {
  const directory = await archiveTask<ZipDirectory | null>({ action: "zip-directory", file }, signal);
  signal.throwIfAborted();
  if (directory) return {
    format: "zip" as const, gzipped: false, entries: directory.entries, skipped: directory.skipped,
    directoryIssue: directory.issue, source: file as Blob,
  };
  if (file.size > MAX_BUFFERED_ARCHIVE_BYTES) throw new Error(t.archive_large_file_requires_zip_directory);
  const bytes = await file.arrayBuffer();
  signal.throwIfAborted();
  const result = await archiveTask<ArchiveWorkerListing | null>({ action: "list", bytes, maxEntries: MAX_BUFFERED_ENTRIES }, signal);
  if (!result) throw new Error(t.no_archive_entries_were_found);
  const { contentBytes, ...listing } = result;
  return { ...listing, source: contentBytes ? new Blob([contentBytes as Uint8Array<ArrayBuffer>]) : file };
}

type ArchiveFilters = Pick<ArchiveReview, "query" | "folder" | "entryType" | "directOnly">;
type ArchiveScroll = { top: number; left: number; panel: number; outer: number };
type ArchiveLocation = Pick<ArchiveReview, "sortBy" | "page" | "selectedIndex"> & ArchiveFilters & {
  cursor?: number;
  fromSubfolder?: boolean;
  scroll: ArchiveScroll;
};

function filterArchiveEntries(entries: ArchiveEntry[], { query, folder = "", entryType, directOnly }: ArchiveFilters) {
  const value = query.trim().toLowerCase();
  if (!value && !folder && !directOnly && entryType === "all") return entries;
  return entries.filter(entry => {
    if (directOnly ? archiveEntryPath(entry.name).parent !== folder
      : folder && (entry.name === folder || !entry.name.startsWith(folder))) return false;
    if (value && !entry.name.toLowerCase().includes(value)) return false;
    if (entryType === "files" && entry.name.endsWith("/")) return false;
    if (entryType === "directories" && !entry.name.endsWith("/")) return false;
    return entryType !== "encrypted" || entry.encrypted;
  });
}

function sortArchiveEntries(entries: ArchiveEntry[], sortBy: ArchiveReview["sortBy"]) {
  return [...entries].sort((left, right) => (sortBy === "size" ? right.uncompressed - left.uncompressed : 0)
    || left.name.localeCompare(right.name));
}

export function parseArchiveEntries(bytes: Uint8Array): { entries: EntryMeta[]; skipped: number } {
  const parsed = parseArchive(bytes, MAX_BUFFERED_ENTRIES);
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
  const [folder, setFolder] = React.useState("");
  const [directOnly, setDirectOnly] = React.useState(false);
  const [entryType, setEntryType] = React.useState<"all" | "files" | "directories" | "encrypted">("all");
  const [sortBy, setSortBy] = React.useState<"path" | "size">("path");
  const [entryPage, setEntryPage] = React.useState(0);
  const [rowCursor, setRowCursor] = React.useState(-1);
  const [previousLocation, setPreviousLocation] = React.useState<ArchiveLocation | null>(null);
  const [listFocus, setListFocus] = React.useState<{ index?: number; scroll?: ArchiveScroll; subfolder?: boolean } | null>(null);
  const [loadingEntry, setLoadingEntry] = React.useState(false);
  const [loadedEntry, setLoadedEntry] = React.useState<{ index: number; data: Uint8Array<ArrayBuffer> } | null>(null);
  const [entryHashes, setEntryHashes] = React.useState<Record<number, string>>({});
  const [entryHashing, setEntryHashing] = React.useState(false);
  const [entryError, setEntryError] = React.useState("");
  const [openingFile, setOpeningFile] = React.useState("");
  const [dropActive, setDropActive] = React.useState(false);
  const [sourceHash, setSourceHash] = React.useState("");
  const [fingerprinting, setFingerprinting] = React.useState(false);
  const [recoveryRequested, setRecoveryRequested] = React.useState(false);
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const restoreInput = React.useRef<HTMLInputElement | null>(null);
  const archiveSource = React.useRef<Blob | null>(null);
  const previewRef = React.useRef<HTMLDivElement>(null);
  const queryRef = React.useRef<HTMLInputElement>(null);
  const previewOrigin = React.useRef<{ index: number; page: number; scope: readonly ArchiveEntry[]; scroll: ArchiveScroll } | null>(null);
  const pendingRowFocus = React.useRef<number | null>(null);
  const pendingFolderFocus = React.useRef(false);
  const currentFolderRef = React.useRef<HTMLSpanElement>(null);
  const parentLocations = React.useRef(new Map<string, ArchiveLocation>());
  const entryListId = React.useId();
  const runtime = useToolRuntime("archive", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = runtime.error?.error ?? "";
  const entryGuard = useStaleRunGuard(active);
  const entryAbortRef = React.useRef<AbortController | null>(null);
  const entryHashAbortRef = React.useRef<AbortController | null>(null);
  const fingerprintAbortRef = React.useRef<AbortController | null>(null);
  const review = React.useMemo(() => ({ query, folder, directOnly, entryType, sortBy, page: entryPage, selectedIndex,
    sourceHash: sourceHash || undefined }), [entryPage, entryType, folder, directOnly, query, selectedIndex, sortBy, sourceHash]);
  const workspace = useAnalysisReview({
    id: "archive",
    version: 1,
    isValidAnalysis: isArchiveWorkspace,
    isValidReview: isArchiveReview,
    review,
    onRestore: (restored, savedReview) => {
      setArchive(restored.archive);
      const index = restored.selectedIndex;
      const legacySelection = index !== undefined && restored.archive.entries[index]?.name === restored.selectedName
        ? index : restored.archive.entries.findIndex(entry => entry.name === restored.selectedName);
      setSelectedIndex(savedReview ? (restored.archive.entries[savedReview.selectedIndex] ? savedReview.selectedIndex : -1) : legacySelection);
      setQuery(savedReview?.query ?? (typeof restored.query === "string" ? restored.query : ""));
      setEntryType(savedReview?.entryType ?? restored.entryType);
      setSortBy(savedReview?.sortBy ?? restored.sortBy);
      setEntryPage(savedReview?.page ?? 0);
      setFolder(savedReview?.folder ?? "");
      setDirectOnly(savedReview?.directOnly ?? false);
      setSourceHash(savedReview?.sourceHash ?? "");
      archiveSource.current = null;
    }
  });
  React.useEffect(() => () => {
    entryGuard.next();
    entryAbortRef.current?.abort();
    entryHashAbortRef.current?.abort();
    fingerprintAbortRef.current?.abort();
    archiveSource.current = null;
  }, []);

  React.useEffect(() => {
    if (active) return;
    entryGuard.next();
    entryAbortRef.current?.abort();
    entryAbortRef.current = null;
    entryHashAbortRef.current?.abort();
    entryHashAbortRef.current = null;
    setLoadingEntry(false);
    setEntryHashing(false);
  }, [active]);

  const archiveEntries = archive?.entries ?? EMPTY_ENTRIES;
  const entries = React.useMemo(() => archiveEntries.map((entry, index) => ({ ...entry, index })), [archiveEntries]);
  const folders = React.useMemo(() => indexArchiveFolders(entries), [entries]);
  const directoryIndex = React.useMemo(() => {
    const duplicates = new Map<string, number>();
    let directoryCount = 0;
    let encryptedCount = 0;
    let totalUncompressed = 0;
    for (const entry of entries) {
      duplicates.set(entry.name, (duplicates.get(entry.name) ?? 0) + 1);
      if (entry.name.endsWith("/")) directoryCount++;
      if (entry.encrypted) encryptedCount++;
      totalUncompressed += entry.uncompressed;
    }
    return { duplicates, directoryCount, encryptedCount, totalUncompressed, fileCount: entries.length - directoryCount };
  }, [entries]);
  const sortedEntries = React.useMemo(() => sortArchiveEntries(entries, sortBy), [entries, sortBy]);
  const visibleEntries = React.useMemo(() => filterArchiveEntries(sortedEntries, { query, folder, entryType, directOnly }),
    [sortedEntries, entryType, folder, directOnly, query]);
  const folderOptions = React.useMemo(() => [{ value: "", label: t.archiveAllFolders },
    ...folders.all.map(path => ({ value: path, label: path }))], [folders, t.archiveAllFolders]);
  const pageCount = Math.max(1, Math.ceil(visibleEntries.length / ENTRY_PAGE_SIZE));
  const currentPage = Math.min(entryPage, pageCount - 1);
  const pageStart = currentPage * ENTRY_PAGE_SIZE;
  const pageEntries = visibleEntries.slice(pageStart, pageStart + ENTRY_PAGE_SIZE);
  const { viewport: listRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: ENTRY_PAGE_SIZE, rows: visibleEntries, selector: "button[data-archive-index]", onPageChange: setEntryPage,
  });
  const selected = pageEntries.find((entry) => entry.index === selectedIndex) ?? null;
  const directoryReview = React.useRef({ review, visibleSelectedIndex: selected?.index });
  directoryReview.current = { review, visibleSelectedIndex: selected?.index };
  const cursor = pageEntries.some(entry => entry.index === rowCursor) ? rowCursor : selected?.index ?? pageEntries[0]?.index;
  const selectedFolder = selected?.name.endsWith("/") ? selected.name : selected ? archiveEntryPath(selected.name).parent : "";
  const selectedData = loadedEntry?.index === selectedIndex ? loadedEntry.data : undefined;
  const selectedDigest = selected ? entryHashes[selected.index] : undefined;
  const imageUrl = React.useMemo(() => {
    if (!selected || !selectedData || !isImage(selected.name)) return "";
    return URL.createObjectURL(new Blob([selectedData], { type: mimeForName(selected.name) }));
  }, [selected, selectedData]);

  const readListPosition = (): ArchiveScroll => {
    const list = listRef.current;
    return { top: list?.scrollTop ?? 0, left: list?.scrollLeft ?? 0, panel: list?.parentElement?.scrollTop ?? 0,
      outer: list?.closest(".tool-body")?.scrollTop ?? 0 };
  };

  const focusListLocation = React.useCallback((index?: number, scroll?: ArchiveScroll, subfolder?: boolean) => {
    const list = listRef.current;
    if (scroll) {
      list?.scrollTo({ top: scroll.top, left: scroll.left, behavior: "instant" });
      list?.parentElement?.scrollTo({ top: scroll.panel, behavior: "instant" });
      list?.closest(".tool-body")?.scrollTo({ top: scroll.outer, behavior: "instant" });
    }
    const row = index === undefined ? null : list?.querySelector<HTMLButtonElement>(`button[data-archive-index="${index}"]`);
    const picker = subfolder ? currentFolderRef.current?.closest(".archive-folder-navigation")
      ?.querySelector<HTMLInputElement>(".archive-child-folder input") : null;
    const target = picker ?? row ?? queryRef.current;
    target?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    target?.focus({ preventScroll: true });
  }, [listRef]);

  React.useEffect(() => () => { if (imageUrl) URL.revokeObjectURL(imageUrl); }, [imageUrl]);
  React.useLayoutEffect(() => {
    const index = pendingRowFocus.current;
    pendingRowFocus.current = null;
    const focusFolder = pendingFolderFocus.current;
    pendingFolderFocus.current = false;
    if (index !== null) focusListLocation(index);
    else if (focusFolder) {
      // The subfolder select restores its input focus as its popup closes.
      const frame = requestAnimationFrame(() => currentFolderRef.current?.focus());
      return () => cancelAnimationFrame(frame);
    }
  }, [currentPage, visibleEntries, focusListLocation]);

  React.useLayoutEffect(() => {
    if (listFocus) focusListLocation(listFocus.index, listFocus.scroll, listFocus.subfolder);
  }, [listFocus, focusListLocation]);

  const stopEntryTasks = () => {
    entryGuard.next();
    entryAbortRef.current?.abort();
    entryAbortRef.current = null;
    entryHashAbortRef.current?.abort();
    entryHashAbortRef.current = null;
    setLoadingEntry(false);
    setEntryHashing(false);
    setEntryError("");
    setLoadedEntry(null);
  };

  const updateSelectedEntry = (index: number) => {
    if (index !== selectedIndex) {
      stopEntryTasks();
      setSelectedIndex(index);
    }
  };

  const selectEntry = (index: number, keyboardActivation: boolean) => {
    previewOrigin.current = { index, page: currentPage, scope: visibleEntries, scroll: readListPosition() };
    updateSelectedEntry(index);
    if (keyboardActivation || window.matchMedia("(max-width: 900px)").matches) {
      previewRef.current?.focus({ preventScroll: true });
      previewRef.current?.scrollIntoView({ block: "start" });
    }
  };

  const clearFingerprint = () => {
    fingerprintAbortRef.current?.abort();
    fingerprintAbortRef.current = null;
    setFingerprinting(false);
    setSourceHash("");
  };

  const fingerprintSource = async (file: File) => {
    const controller = new AbortController();
    fingerprintAbortRef.current = controller;
    setFingerprinting(true);
    try {
      const result = await hashFileInWorker(file, ["sha256"], { signal: controller.signal, timeoutMs: 600_000 });
      if (fingerprintAbortRef.current === controller && result.sha256) setSourceHash(result.sha256);
    } catch {
      // The current file is still usable if a fingerprint could not be stored.
    } finally {
      if (fingerprintAbortRef.current === controller) {
        fingerprintAbortRef.current = null;
        setFingerprinting(false);
      }
    }
  };

  const loadFile = async (file?: File) => {
    if (!file || !active) return;
    runtime.cancel();
    setDropActive(false);
    setRecoveryRequested(false);
    setOpeningFile(file.name);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        const startedAt = new Date().toISOString();
        const { source, format, entries, skipped, directoryIssue, gzipped } = await readArchiveSource(file, signal, t);
        const selection = entries.length ? entries.reduce((best, entry, index) =>
          entry.name.localeCompare(entries[best].name) < 0 ? index : best, 0) : -1;
        const nextArchive: ArchiveState = {
          name: file.name, size: file.size, kind: inferKind(file.name, entries, format, gzipped), format, entries, skipped, directoryIssue, gzipped
        };
        runtime.commit(requestId, () => {
          resetArchiveSelection();
          clearFingerprint();
          archiveSource.current = source;
          setArchive(nextArchive);
          setSelectedIndex(selection);
          workspace.save({ archive: nextArchive, selectedName: entries[selection]?.name ?? "", selectedIndex: selection, query: "", entryType: "all", sortBy: "path" });
          publishAnalysisResult("archive", buildArchiveEnvelope(nextArchive, { startedAt, completedAt: new Date().toISOString() }), [file]);
          void fingerprintSource(file);
        });
      }, { retry: () => void loadFile(file) });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };

  const reconnectSource = async (file?: File) => {
    if (!file || !active || !archive || !sourceHash || archiveSource.current) return;
    runtime.cancel();
    setRecoveryRequested(true);
    setOpeningFile(file.name);
    try {
      await runtime.run(async ({ signal, requestId }) => {
        const startedAt = new Date().toISOString();
        if (file.size !== archive.size || (await hashFileInWorker(file, ["sha256"], {
          signal, timeoutMs: 600_000
        })).sha256 !== sourceHash) throw new Error(t.archiveSourceMismatch);
        signal.throwIfAborted();
        const source = archive.gzipped ? (await readArchiveSource(file, signal, t)).source : file;
        const canExpandListing = !archive.gzipped && (!archive.format || archive.format === "zip") && archive.skipped > 0
          && archive.entries.length < MAX_CLASSIC_ZIP_ENTRIES
          && (archive.directoryIssue === "entry-limit" || (!archive.directoryIssue && archive.entries.length === MAX_BUFFERED_ENTRIES));
        const directory = canExpandListing ? await archiveTask<ZipDirectory | null>({ action: "zip-directory", file }, signal) : null;
        runtime.commit(requestId, () => {
          archiveSource.current = source;
          if (!directory || directory.entries.length <= archive.entries.length) return;
          const updated = { ...archive, format: "zip" as const, entries: directory.entries,
            skipped: directory.skipped, directoryIssue: directory.issue };
          const { review: current, visibleSelectedIndex } = directoryReview.current;
          if (visibleSelectedIndex !== undefined) {
            const ordered = sortArchiveEntries(updated.entries.map((entry, index) => ({ ...entry, index })), current.sortBy);
            const position = filterArchiveEntries(ordered, current).findIndex(entry => entry.index === visibleSelectedIndex);
            if (position >= 0) setEntryPage(Math.floor(position / ENTRY_PAGE_SIZE));
          }
          setArchive(updated);
          workspace.save({ archive: updated, selectedName: updated.entries[current.selectedIndex]?.name ?? "",
            selectedIndex: current.selectedIndex, query: current.query, entryType: current.entryType, sortBy: current.sortBy });
          publishAnalysisResult("archive", buildArchiveEnvelope(updated, { startedAt, completedAt: new Date().toISOString() }), [file]);
        });
      }, { recovery: "reset", retry: () => void reconnectSource(file) });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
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

  const resetArchiveSelection = () => {
    stopEntryTasks();
    previewOrigin.current = null;
    parentLocations.current.clear();
    setSelectedIndex(-1);
    setEntryPage(0);
    setRowCursor(-1);
    setQuery("");
    setFolder("");
    setDirectOnly(false);
    setEntryType("all");
    setSortBy("path");
    setEntryHashes({});
    setPreviousLocation(null);
    setListFocus(null);
  };

  const clear = () => {
    runtime.reset();
    resetArchiveSelection();
    clearFingerprint();
    setRecoveryRequested(false);
    workspace.clear();
    archiveSource.current = null;
    setArchive(null);
    clearAnalysisResult("archive");
    setOpeningFile("");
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
    const requestId = entryGuard.current();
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
      if (!entryGuard.isCurrent(requestId) || controller.signal.aborted) return null;
      const data = new Uint8Array(extracted);
      setLoadedEntry({ index: entry.index, data });
      return data;
    } catch (caught) {
      if (entryGuard.isCurrent(requestId) && !controller.signal.aborted) setEntryError(caught instanceof Error ? caught.message : String(caught));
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
    downloadBlob(selected.name.split("/").pop() || "entry.bin", new Blob([data], { type: "application/octet-stream" }));
  };

  const openEntryPreview = async (entry: ArchiveEntry, trigger: HTMLElement) => {
    const data = await loadEntry(entry);
    if (!data) return;
    requestAnimationFrame(() => {
      const currentFocus = document.activeElement;
      if (directoryReview.current.visibleSelectedIndex !== entry.index || (currentFocus !== trigger && currentFocus !== document.body)) return;
      const preview = previewRef.current?.querySelector<HTMLElement>(".archive-image-preview, .byte-range-preview");
      if (preview?.checkVisibility()) {
        preview.focus({ preventScroll: true });
        preview.scrollIntoView({ block: "start" });
      }
    });
  };

  const hashSelectedEntry = async () => {
    if (!active || !selected || selected.name.endsWith("/") || selected.encrypted || entryHashAbortRef.current) return;
    const key = selected.index;
    if (entryHashes[key]) return;
    const requestId = entryGuard.current();
    setEntryHashing(true);
    setEntryError("");
    const controller = new AbortController();
    entryHashAbortRef.current = controller;
    try {
      const data = selectedData ?? await loadEntry(selected);
      if (!data) return;
      const result = await hashBytesInWorker(data, ["sha256"], { signal: controller.signal });
      if (!entryGuard.isCurrent(requestId) || controller.signal.aborted) return;
      if (!result.sha256) throw new Error(t.sha_256_calculation_returned_no_result);
      setEntryHashes((current) => ({ ...current, [key]: result.sha256 ?? "" }));
    } catch (caught) {
      if (entryGuard.isCurrent(requestId) && !controller.signal.aborted) setEntryError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (entryHashAbortRef.current === controller) {
        entryHashAbortRef.current = null;
        setEntryHashing(false);
      }
    }
  };

  const { totalUncompressed, fileCount, directoryCount, encryptedCount } = directoryIndex;
  const sourceAvailable = Boolean(archiveSource.current);
  useWorkspaceSessionData(sourceAvailable || Boolean(runtime.retry));
  const canExtract = selected && sourceAvailable && !selected.encrypted && !selected.name.endsWith("/");
  const chooseFolder = (value: string) => {
    parentLocations.current.clear();
    setFolder(value);
    setEntryPage(0);
  };
  const readLocation = (): ArchiveLocation => ({
    query, folder, directOnly, entryType, sortBy, page: currentPage, selectedIndex, cursor, scroll: readListPosition(),
  });
  const applyFilters = (filters: ArchiveFilters) => {
    setQuery(filters.query);
    setFolder(filters.folder ?? "");
    setDirectOnly(Boolean(filters.directOnly));
    setEntryType(filters.entryType);
  };
  const restoreLocation = (location: ArchiveLocation) => {
    applyFilters(location);
    setSortBy(location.sortBy);
    setEntryPage(location.page);
    updateSelectedEntry(location.selectedIndex);
    setRowCursor(location.cursor ?? -1);
    setListFocus({ index: location.cursor, scroll: location.scroll, subfolder: location.fromSubfolder });
  };
  const locateFolderEntry = (value: string, onlyDirect: boolean, entry?: ArchiveEntry | null) => entry
    ? filterArchiveEntries(sortedEntries, { query, folder: value, entryType, directOnly: onlyDirect }).findIndex(row => row.index === entry.index)
    : -1;
  const browseFolder = (value: string, { entry, keepEntry, fromSubfolder }: {
    entry?: ArchiveEntry;
    keepEntry?: boolean;
    fromSubfolder?: boolean;
  } = {}) => {
    if (value === folder) return;
    const locations = parentLocations.current;
    const parent = locations.get(value);
    for (const path of locations.keys()) {
      if (path === value || !value.startsWith(path)) locations.delete(path);
    }
    if (parent) {
      restoreLocation(parent);
      return;
    }
    if (value.startsWith(folder)) {
      const location = readLocation();
      const preview = previewOrigin.current;
      if (keepEntry && preview && preview.index === entry?.index && preview.page === currentPage && preview.scope === visibleEntries) {
        location.scroll = preview.scroll;
      }
      locations.set(folder, { ...location, cursor: entry?.index ?? location.cursor, fromSubfolder });
    }
    const position = locateFolderEntry(value, directOnly, keepEntry ? entry : undefined);
    pendingRowFocus.current = position >= 0 && entry ? entry.index : null;
    pendingFolderFocus.current = position < 0 && !(fromSubfolder && folders.children.has(value));
    setFolder(value);
    setEntryPage(position >= 0 ? Math.floor(position / ENTRY_PAGE_SIZE) : 0);
  };
  const toggleDirectEntries = () => {
    const onlyDirect = !directOnly;
    const position = locateFolderEntry(folder, onlyDirect, selected);
    setDirectOnly(onlyDirect);
    setEntryPage(position >= 0 ? Math.floor(position / ENTRY_PAGE_SIZE) : 0);
  };
  const jumpToEntry = (index: number) => {
    const entry = entries[index];
    if (!entry) return;
    let position = visibleEntries.findIndex(row => row.index === index);
    if (position < 0) {
      const noFilters = { query: "", folder: "", directOnly: false, entryType: "all" } as const;
      const matches = (filters: Partial<ArchiveFilters>) => filterArchiveEntries([entry], { ...noFilters, ...filters }).length > 0;
      const nextFolder = matches({ folder }) ? folder : "";
      const filters: ArchiveFilters = {
        query: matches({ query }) ? query : "",
        folder: nextFolder,
        directOnly: directOnly && matches({ folder: nextFolder, directOnly }),
        entryType: matches({ entryType }) ? entryType : "all",
      };
      position = filterArchiveEntries(sortedEntries, filters).findIndex(row => row.index === index);
      setPreviousLocation(readLocation());
      applyFilters(filters);
    }
    updateSelectedEntry(index);
    setEntryPage(Math.floor(position / ENTRY_PAGE_SIZE));
    setListFocus({ index });
  };
  const restoreEntryLocation = () => {
    if (!previousLocation) return;
    restoreLocation(previousLocation);
    setPreviousLocation(null);
  };
  const focusSelectedEntry = () => {
    if (!selected) return;
    const origin = previewOrigin.current;
    const scroll = origin && origin.index === selected.index && origin.page === currentPage && origin.scope === visibleEntries ? origin.scroll : undefined;
    focusListLocation(selected.index, scroll);
  };

  const navigateEntry = (event: React.KeyboardEvent<HTMLButtonElement>, entry: ArchiveEntry, index: number) => {
    if (event.defaultPrevented || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey
      || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
    if (event.key === "ArrowRight" && entry.name.endsWith("/")) {
      event.preventDefault();
      if (!event.repeat) browseFolder(entry.name, { entry });
      return;
    }
    if (event.key === "ArrowLeft" && folder) {
      event.preventDefault();
      if (!event.repeat) browseFolder(archiveEntryPath(folder).parent);
      return;
    }
    moveRowFocus(event, index);
  };

  return (
    <div className={`tool-grid archive-workbench ${archive ? "has-archive" : "empty-archive"}`}>
      <div className="tool-panel wide-panel archive-source-panel">
        <PanelTitle title={t.archive} />
        {archive && <div className="tool-source-file archive-source-file">
          <strong>{archive.name}</strong>
          <span>{[archive.kind, formatBytes(archive.size),
            workspace.state === "saved" ? t.saved_locally : workspace.state === "saving" ? t.saving : workspace.state === "failed" ? t.not_saved : ""]
            .filter(Boolean).join(" · ")}</span>
        </div>}
        <input className="hidden-file-input" ref={inputRef} type="file" tabIndex={-1} aria-hidden="true" accept=".zip,.apk,.jar,.docx,.xlsx,.pptx,.docm,.xlsm,.pptm,.tar,.gz,.tgz,.cpio" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void loadFile(file); }} />
        <input className="hidden-file-input archive-restore-source" ref={restoreInput} type="file" tabIndex={-1} aria-hidden="true"
          onChange={event => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void reconnectSource(file); }} />
        <div className={`desktop-drop-zone ${dropActive ? "active" : ""}`} role="button" tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => { if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); } }}
          onDragOver={(event) => { event.preventDefault(); setDropActive(true); }} onDragLeave={() => setDropActive(false)}
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void loadFile(file);
          }}>
          <strong>{archive?.name || t.dropFileTitle}</strong>
          <span>{archive ? `${archive.kind} · ${fileCount} ${t.files}` : t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          {archive && !sourceAvailable && sourceHash && <AButton variant="outlined" disabled={loading}
            onClick={() => restoreInput.current?.click()}>{t.archiveReconnectSource}</AButton>}
          <AButton variant="text" disabled={!archive && !error && !loading && !cancelled} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {fingerprinting && <p className="tool-storage-note" role="status">{t.archiveFingerprinting}</p>}
        <FileOpenFeedback fileName={openingFile} currentName={archive?.name} loading={loading} cancelled={cancelled} error={error}
          onCancel={runtime.cancel} onRetry={runtime.retry} t={t} />
        {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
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
                <span className="status-pill" role="status">{visibleEntries.length.toLocaleString()}/{entries.length.toLocaleString()}</span>
                <AButton variant="outlined" disabled={!visibleEntries.length} onClick={() => downloadJsonFile("archive-entries.json", {
                  kind: archive.kind, listed: entries.length, skipped: archive.skipped,
                  directoryIssue: archive.directoryIssue,
                  filter: { query: query.trim(), folder, type: entryType, sort: sortBy, includeSubfolders: !directOnly },
                  entries: visibleEntries.map(({ index, ...entry }) => ({ ...entry, entryNumber: index + 1 }))
                })}>{t.exportJson}</AButton>
              </div>
            </div>
            <div className="archive-list-toolbar">
              <input ref={queryRef} className="text-input" aria-label={t.search_archive_paths} aria-controls={entryListId}
                value={query} onChange={(event) => { setQuery(event.currentTarget.value); setEntryPage(0); }} placeholder={t.search_path}
                onKeyDown={event => {
                  if (event.nativeEvent.isComposing || event.repeat || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                  if (event.key === "Enter" && visibleEntries.length === 1) {
                    event.preventDefault();
                    selectEntry(visibleEntries[0].index, true);
                  } else if (event.key === "ArrowDown" && pageEntries.length) {
                    event.preventDefault();
                    listRef.current?.querySelector<HTMLButtonElement>("button[data-archive-index]")?.focus();
                  }
                }} />
              {folders.all.length > 0 && <ASelect className="archive-folder-selector" aria-label={t.archiveFolderScope}
                value={folder} showSearch optionFilterProp="label" onChange={value => { if (typeof value === "string") chooseFolder(value); }}
                options={folder && !folders.paths.has(folder) ? [...folderOptions, { value: folder, label: folder }] : folderOptions} />}
              <ASelect aria-label={t.entry_type} value={entryType} onChange={(value) => { setEntryType(value as typeof entryType); setEntryPage(0); }} options={[
                { value: "all", label: t.all },
                { value: "files", label: t.totalFiles },
                { value: "directories", label: t.directories },
                { value: "encrypted", label: t.encrypted }
              ]} />
              <ASelect aria-label={t.sort_entries} value={sortBy} onChange={(value) => { setSortBy(value as typeof sortBy); setEntryPage(0); }} options={[
                { value: "path", label: t.jsonPath },
                { value: "size", label: t.fileSize }
              ]} />
            </div>
            {entries.length > 1 && <div className="button-row compact-buttons archive-entry-location">
              <ResultPositionJump className="archive-entry-jump" count={entries.length} scope={entries} label={t.archiveEntryOrder}
                action={t.archiveJumpEntry} range={t.archiveEntryRange} onJump={jumpToEntry} />
              {previousLocation && <>
                <span className="archive-entry-scope-status" role="status">{t.archiveEntryScopeWidened}</span>
                <AButton variant="text" onClick={restoreEntryLocation}>{t.archiveRestoreEntryLocation}</AButton>
              </>}
            </div>}
            {folders.all.length > 0 && <ArchiveFolderNavigation t={t} folder={folder} childFolders={folders.children}
              directOnly={directOnly} currentRef={currentFolderRef} onBrowse={(path, fromSubfolder) => browseFolder(path, { fromSubfolder })}
              onToggleDirect={toggleDirectEntries} />}
            <PagedResults t={t} label={t.archive_entries} page={currentPage} pageSize={ENTRY_PAGE_SIZE} total={visibleEntries.length}
              scope={visibleEntries} onPageChange={setEntryPage} className="archive-entry-pager">
              <div id={entryListId} className="archive-file-list" ref={listRef} role="group" aria-label={t.archive_entries}>
                {pageEntries.map((entry, offset) => {
                  const { base, parent } = archiveEntryPath(entry.name);
                  const directory = entry.name.endsWith("/");
                  const duplicate = (directoryIndex.duplicates.get(entry.name) ?? 0) > 1;
                  const identified = t.archiveEntryNumber.replace("{number}", String(entry.index + 1));
                  return <button key={entry.index} type="button" title={entry.name}
                    data-severity={entry.encrypted ? "warn" : undefined}
                    className={entry.index === selectedIndex ? "active" : ""}
                    data-archive-index={entry.index}
                    tabIndex={entry.index === cursor ? 0 : -1}
                    aria-label={duplicate ? entry.name + " · " + identified : entry.name}
                    aria-pressed={entry.index === selectedIndex}
                    aria-keyshortcuts={`${pagedRowShortcuts}${directory ? " ArrowRight" : ""}${folder ? " ArrowLeft" : ""}`}
                    onFocus={() => setRowCursor(entry.index)}
                    onKeyDown={event => navigateEntry(event, entry, pageStart + offset)}
                    onClick={event => selectEntry(entry.index, event.detail === 0)}
                    onDoubleClick={event => {
                      if (directory) browseFolder(entry.name, { entry });
                      else void openEntryPreview(entry, event.currentTarget);
                    }}>
                    <span className="archive-file-label">
                      <strong>{base || entry.name}</strong>
                      {parent && <small className="archive-file-parent">{parent}</small>}
                    </span>
                    <small className="archive-file-meta">{duplicate && <span>{identified}</span>}
                      {entry.encrypted ? `${t.encrypted} · ` : ""}{directory ? t.directory : formatBytes(entry.uncompressed)}
                    </small>
                  </button>;
                })}
                {!visibleEntries.length && <div className="empty-state">{!entries.length ? t.archive_empty_directory
                  : (directOnly || folder) && !query.trim() && entryType === "all" ? t.archiveEmptyLevel : t.no_matching_entries}</div>}
              </div>
            </PagedResults>
          </div>

          <div className="tool-panel archive-preview-panel" ref={previewRef} tabIndex={-1} onKeyDown={event => {
            if (event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229 || !selected) return;
            const target = event.target;
            if (target instanceof HTMLElement && (target.isContentEditable || target.closest("input, textarea, select"))) return;
            event.preventDefault();
            event.stopPropagation();
            focusSelectedEntry();
          }}>
            <div className="panel-heading-row">
              <PanelTitle title={t.preview} />
              <div className="button-row compact-buttons">
                {selected && <AButton variant="text" aria-keyshortcuts="Escape" onClick={focusSelectedEntry}>{t.backToResultRow}</AButton>}
                {selected && selectedFolder !== folder && <AButton variant="text" onClick={() => browseFolder(selectedFolder, { entry: selected, keepEntry: true })}>
                  {selected.name.endsWith("/") ? t.archiveOpenFolder : t.archiveBrowseFolder}
                </AButton>}
                <AButton variant="filled" disabled={!canExtract} aria-disabled={!canExtract || Boolean(selectedData) || loadingEntry}
                  onClick={event => { if (canExtract && selected && !selectedData && !loadingEntry) void openEntryPreview(selected, event.currentTarget); }}>
                  {loadingEntry ? t.loading : t.load_preview}</AButton>
                <AButton variant="outlined" disabled={!canExtract || loadingEntry} onClick={() => void downloadEntry()}>{t.save_entry}</AButton>
              </div>
            </div>
            {selected ? <>
              <InfoTable rows={[
                [t.jsonPath, selected.name],
                [t.archiveEntryOrder, String(selected.index + 1)],
                [t.fileSize, formatBytes(selected.uncompressed)],
                [t.compressedSize, formatBytes(selected.compressed)],
                [t.archiveCompressionMethod, methodLabel(selected.method)],
                [t.encrypted, selected.encrypted ? (t.yes) : (t.no)],
                ...(selected.zip ? [["CRC-32", selected.zip.crc32.toString(16).toUpperCase().padStart(8, "0")
                  + " · " + (selectedData ? t.checksum_verified : t.archiveRecordedChecksum)] as [string, string]] : [])
              ]} />
              <div className="archive-entry-integrity">
                <span>SHA-256</span>
                <AButton variant="text" className={selectedDigest ? "archive-entry-hash" : undefined} title={selectedDigest ? t.copy : undefined}
                  disabled={!canExtract && !selectedDigest} aria-disabled={!selectedDigest && (!canExtract || entryHashing || loadingEntry)}
                  onClick={() => {
                    if (selectedDigest) void copyText(selectedDigest);
                    else if (canExtract && !entryHashing && !loadingEntry) void hashSelectedEntry();
                  }}>{selectedDigest ?? (entryHashing ? t.calculating : t.calculate)}</AButton>
              </div>
              {entryError && <ErrorNotice message={entryError} />}
              {selectedData ? (imageUrl ? <>
                <div className="archive-image-preview" tabIndex={-1}><img src={imageUrl} alt={selected.name} /></div>
                <details className="archive-entry-bytes"><summary>{t.archiveViewEntryBytes}</summary>
                  <ByteRangePreview key={selected.index} bytes={selectedData} name={selected.name} label={t.archive_entry_preview}
                  findLabel={t.archiveFindInEntry} offsetLabel={t.archiveEntryOffset} active={active} t={t} />
                </details>
              </> : <ByteRangePreview key={selected.index} bytes={selectedData} name={selected.name} label={t.archive_entry_preview}
                  findLabel={t.archiveFindInEntry} offsetLabel={t.archiveEntryOffset} active={active} t={t} />)
                : !sourceAvailable ? <>
                  <WarningNotice text={t.archive_reopen_source} />
                  {recoveryRequested && error && <ErrorNotice message={error} />}
                  {sourceHash && <AButton variant="outlined" disabled={loading} onClick={() => restoreInput.current?.click()}>
                    {recoveryRequested && loading ? t.archiveVerifyingSource : t.archiveReconnectSource}
                  </AButton>}
                </>
                : selected.encrypted ? <WarningNotice text={t.encrypted_entry_cannot_be_previewed} />
                : <div className="empty-state">{t.this_entry_was_not_extracted_for_preview}</div>}
            </> : <div className="empty-state">{t.archiveSelectEntry}</div>}
          </div>
        </div>
      </>}
    </div>
  );
}
