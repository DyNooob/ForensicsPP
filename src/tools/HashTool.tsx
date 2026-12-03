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

import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { AButton, ACheckbox, ASegmentedButton, ASegmentedGroup, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { SampleButton } from "../components/SampleButton";
import { copy } from "../i18n";
import type { BatchHashRow } from "../models";
import { HASH_ALGORITHMS } from "../features/hash/algorithms";
import { isHashWorkspace, restoreHashWorkspace, type HashWorkspace } from "../features/hash/workspace";
import { downloadTextFile, formatBytes } from "../utils/files";
import { formatHashCase, normalizeHashAlgorithms, SM3_FILE_SIZE_LIMIT } from "../utils/hash";
import { hashBytesInWorker, hashFileInWorker } from "../features/hash/task";
import { useStoredState } from "../utils/storage";
import { useToolWorkspace } from "../utils/useToolWorkspace";

export type HashToolServices = Pick<typeof import("../features/hash/matching"),
  "annotateBatchHashMatches" | "parseExpectedHashSet" | "matchesTextHash" | "formatSha256Manifest">;

const PAGE_SIZE = 50;
const MAX_HASH_TEXT_BYTES = 16 * 1024 * 1024;

function algorithmLabel(id: string) {
  return HASH_ALGORITHMS.find((item) => item.id === id)?.label ?? id.toUpperCase();
}

function matchStatus(row: BatchHashRow, t: (typeof copy)["zh"]) {
  return row.matched ? t.hashMatched : row.ambiguousExpectedPath ? t.hashAmbiguousPath : t.hashNoMatch;
}

function FileDigests({ row, algorithms, hashCase, t }: {
  row: BatchHashRow;
  algorithms: string[];
  hashCase: "upper" | "lower";
  t: (typeof copy)["zh"];
}) {
  const [open, setOpen] = React.useState(false);
  const [first, ...other] = algorithms;
  function digestLine(algorithm: string) {
    const value = row[algorithm as keyof BatchHashRow];
    const digest = typeof value === "string" ? formatHashCase(value, hashCase) : "";
    return <div key={algorithm} className="hash-result-digest">
      <small>{algorithmLabel(algorithm)}</small>
      {digest ? <button className="hash-simple-digest" type="button" title={t.copy_digest}
        onClick={() => void copyText(digest)}>{digest}</button> : "–"}
    </div>;
  }
  return <div className="hash-result-digests">
    {first && digestLine(first)}
    {other.length > 0 && <details onToggle={(event) => setOpen(event.currentTarget.open)}>
      <summary>{t.hashOtherDigests.replace("{count}", String(other.length))}</summary>
      {open && other.map(digestLine)}
    </details>}
  </div>;
}

function csvEscape(value: string | number) {
  const text = String(value);
  const safeText = /^\s*[=+@-]/.test(text) ? "'" + text : text;
  return /[",\n\r]/.test(safeText) ? `"${safeText.replace(/"/g, '""')}"` : safeText;
}

function rowsToCsv(rows: BatchHashRow[], algorithms: string[], hashCase: "lower" | "upper") {
  const headers = ["name", "size", "last_modified", "match", ...algorithms];
  const values = rows.map((row) => [
    row.name,
    row.size,
    row.lastModified ?? "",
    row.matched == null ? "" : row.matched ? "MATCH" : row.ambiguousExpectedPath ? "AMBIGUOUS PATH" : "NO MATCH",
    ...algorithms.map((algorithm) => {
      const digest = row[algorithm as keyof BatchHashRow];
      return typeof digest === "string" ? formatHashCase(digest, hashCase) : "";
    })
  ]);
  return [headers, ...values].map((row) => row.map(csvEscape).join(",")).join("\n");
}

export function HashTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: HashToolServices; active?: boolean }) {
  const { annotateBatchHashMatches, parseExpectedHashSet, matchesTextHash, formatSha256Manifest } = services;
  const english = t.waiting === "Waiting";
  const [text, setText] = useStoredState("hash.text.v2", "");
  const [mode, setMode] = useStoredState<"file" | "text">("hash.mode.v2", "file");
  const [hashCase, setHashCase] = useStoredState<"lower" | "upper">("hash.case", "lower");
  const [selectedAlgorithms, setSelectedAlgorithms] = useStoredState<string[]>("hash.algorithms", ["sha256"]);
  const [expectedHash, setExpectedHash] = useStoredState("hash.expectedHash.v2", "");
  useHomeToolDraft("hash", active, (draft) => {
    if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i.test(draft.trim())) {
      setExpectedHash(draft); changeMode("file");
    } else {
      changeMode("text"); handleTextChange(draft);
    }
  });
  const [batchRows, setBatchRows] = React.useState<BatchHashRow[]>([]);
  const [selectedFiles, setSelectedFiles] = React.useState<File[]>([]);
  const [textHashes, setTextHashes] = React.useState<Record<string, string> | null>(null);
  const [resultAlgorithms, setResultAlgorithms] = React.useState<string[]>([]);
  const [filter, setFilter] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [isHashing, setIsHashing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [progress, setProgress] = React.useState({ done: 0, total: 0, name: "" });
  const [dragActive, setDragActive] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const directoryInputRef = React.useRef<HTMLInputElement | null>(null);
  const lastFilesRef = React.useRef<File[]>([]);
  const abortRef = React.useRef<AbortController | null>(null);
  const textRunRef = React.useRef(0);
  const directoryInputProps = { webkitdirectory: "", directory: "" } as React.InputHTMLAttributes<HTMLInputElement> & Record<string, string>;
  const algorithms = React.useMemo(() => normalizeHashAlgorithms(selectedAlgorithms), [selectedAlgorithms]);
  const workspace = useToolWorkspace<HashWorkspace>({
    id: "hash.v1",
    version: 1,
    isValid: isHashWorkspace,
    onRestore: (stored) => {
      const value = restoreHashWorkspace(stored);
      setMode(value.mode);
      setBatchRows(value.batchRows);
      setTextHashes(value.textHashes);
      setResultAlgorithms(value.resultAlgorithms);
      setSelectedFiles([]);
    }
  });
  const expectedTargets = React.useMemo(() => parseExpectedHashSet(expectedHash), [expectedHash, parseExpectedHashSet]);
  const evaluatedRows = React.useMemo(() => annotateBatchHashMatches(batchRows, expectedTargets), [annotateBatchHashMatches, batchRows, expectedTargets]);
  const filteredRows = React.useMemo(() => {
    const needle = filter.trim().toLowerCase();
    return needle ? evaluatedRows.filter((row) => row.name.toLowerCase().includes(needle)) : evaluatedRows;
  }, [evaluatedRows, filter]);
  const pageCount = Math.max(1, Math.ceil(filteredRows.length / PAGE_SIZE));
  const visibleRows = React.useMemo(() => filteredRows.slice(page * PAGE_SIZE, (page + 1) * PAGE_SIZE), [filteredRows, page]);
  const displayedTextHashes = React.useMemo(() => textHashes
    ? resultAlgorithms.map((algorithm) => [algorithmLabel(algorithm), textHashes[algorithm] ? formatHashCase(textHashes[algorithm], hashCase) : "--"] as [string, string])
    : [], [hashCase, resultAlgorithms, textHashes]);
  const textTargets = React.useMemo(() => expectedTargets.filter((target) => !target.fileName), [expectedTargets]);
  const textMatched = Boolean(textHashes && matchesTextHash(textHashes, textTargets));
  const matchedFiles = evaluatedRows.filter((row) => row.matched).length;
  const selectedFileBytes = React.useMemo(() => selectedFiles.reduce((total, file) => total + file.size, 0), [selectedFiles]);
  const hasInput = Boolean(selectedFiles.length || batchRows.length || text.trim() || textHashes || expectedHash.trim() || isHashing || error);

  React.useEffect(() => {
    setPage(0);
  }, [filter]);

  React.useEffect(() => {
    if (page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);

  React.useEffect(() => () => abortRef.current?.abort(), []);

  React.useEffect(() => {
    if (active) return;
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    setIsHashing(false);
    setProgress({ done: 0, total: 0, name: "" });
  }, [active]);

  const changeMode = (nextMode: "file" | "text") => {
    if (nextMode === mode) return;
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    workspace.clear();
    setMode(nextMode);
    setSelectedFiles([]);
    setBatchRows([]);
    setTextHashes(null);
    setResultAlgorithms([]);
    setFilter("");
    setPage(0);
    setError("");
    setIsHashing(false);
    setProgress({ done: 0, total: 0, name: "" });
  };

  const queueFiles = (files: FileList | File[] | null | undefined) => {
    if (!active) return;
    const fileArray = Array.from(files ?? []);
    if (!fileArray.length) return;
    abortRef.current?.abort();
    textRunRef.current += 1;
    lastFilesRef.current = fileArray;
    setSelectedFiles(fileArray);
    setMode("file");
    setBatchRows([]);
    workspace.clear();
    setFilter("");
    setPage(0);
    setError("");
    setProgress({ done: 0, total: fileArray.length, name: "" });
  };

  const hashFiles = async (files: File[] = lastFilesRef.current, selected = algorithms) => {
    if (!active) return;
    const fileArray = Array.from(files);
    if (!fileArray.length) return;
    abortRef.current?.abort();
    const runId = ++textRunRef.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setIsHashing(true);
    setError("");
    setBatchRows([]);
    setFilter("");
    setPage(0);
    const totalBytes = fileArray.reduce((total, file) => total + file.size, 0);
    setProgress({ done: 0, total: totalBytes, name: fileArray[0]?.name ?? "" });
    const rows: BatchHashRow[] = [];
    let completedBytes = 0;
    try {
      for (const [index, file] of fileArray.entries()) {
        const selectedPath = file.webkitRelativePath || "";
        const name = selectedPath || file.name;
        const rootSeparator = selectedPath.indexOf("/");
        if (controller.signal.aborted) throw new DOMException("Hash calculation cancelled", "AbortError");
        setProgress({ done: completedBytes, total: totalBytes, name });
        await new Promise<void>((resolve) => requestAnimationFrame(() => resolve()));
        const digests = await hashFileInWorker(file, selected, { signal: controller.signal, onProgress: ({ loaded }) => {
          if (runId === textRunRef.current) setProgress({ done: completedBytes + loaded, total: totalBytes, name });
        } });
        if (!active || controller.signal.aborted || runId !== textRunRef.current) return;
        rows.push({
          index: index + 1,
          name,
          ...(rootSeparator !== -1 && { relativePath: selectedPath.slice(rootSeparator + 1) }),
          size: file.size,
          lastModified: Number.isFinite(file.lastModified) ? new Date(file.lastModified).toISOString() : "",
          ...digests
        });
        completedBytes += file.size;
      }
      if (!active || controller.signal.aborted || runId !== textRunRef.current) return;
      setBatchRows(rows);
      setResultAlgorithms(selected);
      workspace.save({ mode: "file", batchRows: rows, textHashes: null, resultAlgorithms: selected, sha3Standard: "fips202" });
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      if (!active || runId !== textRunRef.current) return;
      if (caught instanceof Error && caught.message.startsWith("SM3_FILE_TOO_LARGE:")) {
        setError(english
          ? `SM3 is limited to files up to ${formatBytes(SM3_FILE_SIZE_LIMIT)}. Deselect SM3 to hash larger files.`
          : `SM3 仅支持不超过 ${formatBytes(SM3_FILE_SIZE_LIMIT)} 的文件。取消勾选 SM3 后可计算更大的文件。`);
      } else {
        setError(caught instanceof Error ? caught.message : String(caught));
      }
      setBatchRows(rows);
      setResultAlgorithms(selected);
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setIsHashing(false);
        setProgress({ done: completedBytes, total: totalBytes, name: "" });
      }
    }
  };

  const hashText = async () => {
    if (!text || !active) return;
    abortRef.current?.abort();
    const runId = ++textRunRef.current;
    const controller = new AbortController();
    abortRef.current = controller;
    setError("");
    setIsHashing(true);
    try {
      const bytes = new TextEncoder().encode(text);
      if (bytes.byteLength > MAX_HASH_TEXT_BYTES) {
        setError(t.text_input_exceeds_the_16_mib_limit);
        return;
      }
      const values = await hashBytesInWorker(bytes, algorithms, { signal: controller.signal });
      if (!active || controller.signal.aborted || runId !== textRunRef.current) return;
      setTextHashes(Object.fromEntries(Object.entries(values).filter((entry): entry is [string, string] => Boolean(entry[1]))));
      setResultAlgorithms(algorithms);
      workspace.save({
        mode: "text",
        batchRows: [],
        textHashes: Object.fromEntries(Object.entries(values).filter((entry): entry is [string, string] => Boolean(entry[1]))),
        resultAlgorithms: algorithms,
        sha3Standard: "fips202",
      });
    } catch (caught) {
      if (active && runId === textRunRef.current) setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (abortRef.current === controller) abortRef.current = null;
      if (runId === textRunRef.current) setIsHashing(false);
    }
  };

  const cancelHashing = () => {
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    setIsHashing(false);
    setProgress({ done: 0, total: 0, name: "" });
  };

  const toggleAlgorithm = (algorithm: string) => {
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    setIsHashing(false);
    setProgress({ done: 0, total: 0, name: "" });
    const next = algorithms.includes(algorithm)
      ? algorithms.filter((item) => item !== algorithm)
      : [...algorithms, algorithm];
    if (!next.length) return;
    setSelectedAlgorithms(next);
  };

  const handleTextChange = (value: string) => {
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    setIsHashing(false);
    setProgress({ done: 0, total: 0, name: "" });
    workspace.clear();
    setText(value);
    setTextHashes(null);
    setResultAlgorithms([]);
  };

  const clear = () => {
    cancelHashing();
    if (fileInputRef.current) fileInputRef.current.value = "";
    if (directoryInputRef.current) directoryInputRef.current.value = "";
    lastFilesRef.current = [];
    setSelectedFiles([]);
    setText("");
    setBatchRows([]);
    setTextHashes(null);
    setResultAlgorithms([]);
    setExpectedHash("");
    setFilter("");
    setPage(0);
    setError("");
    setProgress({ done: 0, total: 0, name: "" });
    workspace.clear();
  };

  const rangeStart = filteredRows.length ? page * PAGE_SIZE + 1 : 0;
  const rangeEnd = Math.min((page + 1) * PAGE_SIZE, filteredRows.length);

  return (
    <div className={`tool-grid hash-simple-workbench hash-workbench ${hasInput ? "has-hash" : "empty-hash"}`}>
      <div className="tool-panel wide-panel hash-simple-input-panel">
        <ToolPanelHeader
          title={t.hash_input}
          actions={<>
            <ASegmentedGroup className="hash-simple-mode" value={mode} selects="single">
              <ASegmentedButton value="file" onClick={() => changeMode("file")}>{t.totalFiles}</ASegmentedButton>
              <ASegmentedButton value="text" onClick={() => changeMode("text")}>{t.text}</ASegmentedButton>
            </ASegmentedGroup>
            <AButton variant="text" disabled={!hasInput} onClick={clear}>{t.clear}</AButton>
            <SampleButton toolId="hash" english={english} onLoad={(text) => { changeMode("text"); handleTextChange(text); }} />
          </>}
        />
        <input className="hidden-file-input" ref={fileInputRef} type="file" multiple aria-hidden="true" tabIndex={-1} onChange={(event) => { queueFiles(event.currentTarget.files); event.currentTarget.value = ""; }} />
        <input className="hidden-file-input" ref={directoryInputRef} type="file" multiple aria-hidden="true" tabIndex={-1} {...directoryInputProps} onChange={(event) => { queueFiles(event.currentTarget.files); event.currentTarget.value = ""; }} />

        {mode === "file" ? (
          <>
            <div
              className={`desktop-drop-zone hash-simple-drop-zone ${dragActive ? "active" : ""}`}
              role="button"
              tabIndex={0}
              onClick={() => fileInputRef.current?.click()}
              onKeyDown={(event) => {
                if (event.key === "Enter" || event.key === " ") {
                  event.preventDefault();
                  fileInputRef.current?.click();
                }
              }}
              onDragOver={(event) => {
                event.preventDefault();
                setDragActive(true);
              }}
              onDragLeave={() => setDragActive(false)}
              onDrop={(event) => {
                event.preventDefault();
                setDragActive(false);
                queueFiles(event.dataTransfer.files);
              }}
            >
              <strong>{selectedFiles.length
                ? (english ? `${selectedFiles.length} files selected` : `已选择 ${selectedFiles.length} 个文件`)
                : batchRows.length
                  ? (english ? `${batchRows.length} calculated results restored` : `已恢复 ${batchRows.length} 条计算结果`)
                  : (t.select_or_drop_files)}</strong>
              <span>{selectedFiles.length
                ? formatBytes(selectedFileBytes)
                : batchRows.length
                  ? (t.re_select_files_to_calculate_again)
                  : (t.multiple_files_are_supported)}</span>
            </div>
            <div className="button-row">
              <AButton variant="outlined" onClick={() => fileInputRef.current?.click()}>{t.select_files}</AButton>
              <AButton variant="text" onClick={() => directoryInputRef.current?.click()}>{t.select_folder}</AButton>
            </div>
            {selectedFiles.length > 0 && <ul className="input-file-list">{selectedFiles.slice(0, 5).map((file, index) => <li key={`${file.name}-${index}`}><span title={file.name}>{file.name}</span><small>{formatBytes(file.size)}</small></li>)}{selectedFiles.length > 5 && <li>+{selectedFiles.length - 5} …</li>}</ul>}
          </>
        ) : (
          <label className="stack-label">
            {t.text}
            <AutoTextarea className="single-textarea hash-simple-text-input" value={text} onChange={(event) => handleTextChange(event.currentTarget.value)} placeholder={t.enter_text_to_hash} />
          </label>
        )}

        <div className="hash-simple-options">
          <div className="hash-simple-option-block">
            <span>{t.algorithms}</span>
            <div className="hash-simple-algorithms">
              {HASH_ALGORITHMS.map((algorithm) => (
                <ACheckbox className="checkbox-line" key={algorithm.id} checked={algorithms.includes(algorithm.id)} onChange={() => toggleAlgorithm(algorithm.id)}>{algorithm.label}</ACheckbox>
              ))}
            </div>
          </div>
          <div className="hash-simple-case-row">
            <span>{t.output_case}</span>
            <ASegmentedGroup value={hashCase} selects="single">
              <ASegmentedButton value="lower" onClick={() => setHashCase("lower")}>{t.lowercase}</ASegmentedButton>
              <ASegmentedButton value="upper" onClick={() => setHashCase("upper")}>{t.uppercase}</ASegmentedButton>
            </ASegmentedGroup>
          </div>
        </div>

        <label className="stack-label">
          {t.expectedHash}
          <AutoTextarea className="compact-textarea hash-simple-expected" value={expectedHash} onChange={(event) => setExpectedHash(event.currentTarget.value)} placeholder={t.expectedHashHint} />
        </label>

        <div className="button-row">
          {mode === "text" && <AButton variant="filled" disabled={!text || isHashing} onClick={() => void hashText()}>{t.calculate}</AButton>}
          {mode === "file" && <AButton variant="filled" disabled={!selectedFiles.length || isHashing} onClick={() => void hashFiles()}>{t.calculate_hashes}</AButton>}
          {isHashing && <AButton variant="outlined" onClick={cancelHashing}>{t.cancelEdit}</AButton>}
        </div>
        {isHashing && <div className="hash-simple-progress"><progress max={Math.max(1, progress.total)} value={progress.done} /><span>{progress.name || (t.calculating)}{progress.total > 0 ? ` · ${formatBytes(progress.done)} / ${formatBytes(progress.total)}` : ""}</span></div>}
        {error && <ErrorNotice message={error} />}
      </div>

      {mode === "text" && textHashes && (
        <div className="tool-panel wide-panel hash-simple-text-result">
          <ToolPanelHeader
            title={t.text_hash}
            subtitle={textTargets.length ? (textMatched ? t.hashMatched : t.hashNoMatch) : formatBytes(new TextEncoder().encode(text).length)}
            actions={<AButton variant="text" onClick={() => void copyText(displayedTextHashes.map(([label, value]) => `${label}: ${value}`).join("\n"))}>{t.copy}</AButton>}
          />
          <InfoTable rows={displayedTextHashes} />
        </div>
      )}

      {mode === "file" && evaluatedRows.length > 0 && (
        <div className="tool-panel wide-panel hash-simple-results-panel hash-file-browser-panel">
          <ToolPanelHeader
            title={t.file_hashes}
            subtitle={`${evaluatedRows.length} ${t.files}${expectedTargets.length ? ` · ${matchedFiles} ${t.hashMatched}` : ""}`}
            actions={<>
              <AButton variant="outlined" disabled={!filteredRows.length} onClick={() => downloadTextFile(`hashes-${Date.now()}.csv`, rowsToCsv(filteredRows, resultAlgorithms, hashCase), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
              {resultAlgorithms.includes("sha256") && <AButton variant="text" disabled={!filteredRows.some((row) => row.sha256)}
                onClick={() => downloadTextFile(`hashes-${Date.now()}.sha256`, formatSha256Manifest(filteredRows, hashCase),
                  "text/plain;charset=utf-8")}>SHA256SUM</AButton>}
            </>}
          />
          <div className="hash-simple-result-toolbar">
            <input className="text-input" aria-label={t.filter_hashed_files} value={filter} onChange={(event) => setFilter(event.currentTarget.value)} placeholder={t.filter_file_name} />
            <span>{filteredRows.length}/{evaluatedRows.length}</span>
          </div>
          {visibleRows.length ? <ResponsiveDataTable className="hash-simple-table"
            headings={[t.sourceFile, t.fileSize, ...(expectedTargets.length ? [t.evidenceVerification] : []), t.hashDigests]}
            rows={visibleRows.map((row) => ({
              key: `${row.index}-${row.name}-${row.size}`,
              cells: [
                <div className="hash-result-source">{row.name}{row.lastModified && <small>{row.lastModified}</small>}</div>,
                formatBytes(row.size),
                ...(expectedTargets.length ? [matchStatus(row, t)] : []),
                <FileDigests row={row} algorithms={resultAlgorithms} hashCase={hashCase} t={t} />,
              ],
            }))} /> : <div className="empty-state">{t.no_matching_entries}</div>}
          {filteredRows.length > PAGE_SIZE && <div className="hash-simple-pagination"><span>{rangeStart}-{rangeEnd} / {filteredRows.length}</span><div className="button-row compact-buttons"><AButton variant="text" disabled={page === 0} onClick={() => setPage((current) => Math.max(0, current - 1))}>{t.previous}</AButton><AButton variant="text" disabled={page + 1 >= pageCount} onClick={() => setPage((current) => Math.min(pageCount - 1, current + 1))}>{t.next}</AButton></div></div>}
        </div>
      )}
    </div>
  );
}
