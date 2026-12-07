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
import { fileDisplayPath, relativeFilePath } from "../utils/filePaths";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { AutoTextarea } from "../components/AutoTextarea";
import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { useWorkspaceSessionData, WorkspaceActivityContext, type WorkspaceActivity } from "../core/runtime/workspaceActivity";
import { AButton, ACheckbox, ASelect, ASegmentedButton, ASegmentedGroup, ATextField, InfoTable, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { SampleButton } from "../components/SampleButton";
import { copy } from "../i18n";
import type { BatchHashRow } from "../models";
import { HASH_ALGORITHMS } from "../features/hash/algorithms";
import type { HashCheckStatus, HashFileVerification, NamedHashCheck, VerifiedHashRow } from "../features/hash/matching";
import { isHashWorkspace, restoreHashWorkspace, type HashWorkspace } from "../features/hash/workspace";
import { spreadsheetCsvCell } from "../utils/csv";
import { downloadTextFile, formatBytes } from "../utils/files";
import { formatHashCase, normalizeHashAlgorithms } from "../utils/hash";
import { hashBytesInWorker, hashFilesInWorker } from "../features/hash/task";
import { useStoredState } from "../utils/storage";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { takeToolDropFiles } from "../utils/droppedFiles";

export type HashToolServices = Pick<typeof import("../features/hash/matching"),
  "verifyBatchHashTargets" | "parseExpectedHashSet" | "matchesTextHash" | "formatSha256Manifest" | "duplicateSha256ManifestName" | "comparableHashAlgorithms">;

const PAGE_SIZE = 50;
const MAX_HASH_TEXT_BYTES = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES = 2 * 1024 * 1024;
const verificationLabels = {
  match: "hashMatched",
  mismatch: "hashMismatch",
  ambiguous: "hashAmbiguousPath",
  missing: "hashMissingFile",
  "not-calculated": "hashNotCalculated",
  "not-listed": "hashNotListed",
} as const;

function algorithmLabel(id: string) {
  return HASH_ALGORITHMS.find((item) => item.id === id)?.label ?? id.toUpperCase();
}

function CheckStatus({ status, t }: { status: HashCheckStatus | HashFileVerification; t: (typeof copy)["zh"] }) {
  return <span className={`hash-status hash-status--${status}`}>{t[verificationLabels[status]]}</span>;
}

function focusHashLocation(target: HTMLElement | null | undefined) {
  target?.focus({ preventScroll: true });
  target?.scrollIntoView({ block: "nearest", behavior: "instant" });
}

function ManifestReview({ checks, rows, hashCase, comparableAlgorithms, onViewResult, active, t }: {
  checks: NamedHashCheck[];
  rows: VerifiedHashRow[];
  hashCase: "upper" | "lower";
  comparableAlgorithms: HashToolServices["comparableHashAlgorithms"];
  onViewResult: (position: number, returnToIssue: () => void) => void;
  active: boolean;
  t: (typeof copy)["zh"];
}) {
  const [expand, setExpand] = React.useState(false);
  const [page, setPage] = React.useState(0);
  const [issueQuery, setIssueQuery] = React.useState("");
  const [issueStatus, setIssueStatus] = React.useState<HashCheckStatus | "">("");
  const [issueFocus, setIssueFocus] = React.useState<number | null>(null);
  const [inspection, setInspection] = React.useState<{ checks: NamedHashCheck[]; check: NamedHashCheck } | null>(null);
  const [candidatePage, setCandidatePage] = React.useState(0);
  const activation = React.useRef<{ checks: NamedHashCheck[]; button: HTMLButtonElement;
    result?: { position: number; issueIndex: number } } | null>(null);
  const summaryRef = React.useRef<HTMLElement>(null);
  const issues = React.useMemo(() => checks.filter(({ status }) => status !== "match"), [checks]);
  const issueStatuses = React.useMemo(() => [...new Set(issues.map(({ status }) => status))], [issues]);
  const keyword = issueQuery.normalize("NFKC").trim().toLowerCase();
  const filteredIssues = React.useMemo(() => issues.filter(({ status, target }) =>
    (!issueStatus || status === issueStatus) && (!keyword || target.fileName.normalize("NFKC").toLowerCase().includes(keyword)
      || target.hash.toLowerCase().includes(keyword))), [issues, issueStatus, keyword]);
  const lastPage = Math.max(0, Math.ceil(filteredIssues.length / PAGE_SIZE) - 1);
  const currentPage = Math.min(page, lastPage);
  const offset = currentPage * PAGE_SIZE;
  const summary = t.hashManifestSummary.replace("{matched}", String(checks.length - issues.length)).replace("{total}", String(checks.length));
  const { viewport: issueList, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: PAGE_SIZE, rows: filteredIssues, selector: ".hash-manifest-file-link", onPageChange: setPage,
  });
  React.useLayoutEffect(() => {
    if (issueFocus === null || !active) return;
    setIssueFocus(null);
    focusHashLocation(issueList.current?.querySelector<HTMLElement>(`[data-manifest-index="${issueFocus}"]`) ?? summaryRef.current);
  }, [active, issueFocus, issueList]);
  React.useEffect(() => {
    setPage(0);
    setIssueQuery("");
    setIssueStatus("");
    setInspection(current => current?.checks === checks ? current : null);
  }, [checks]);
  React.useEffect(() => {
    if (!active) setInspection(null);
  }, [active]);
  if (!issues.length) return <p className="status-note">{summary}</p>;
  const inspected = inspection?.checks === checks ? inspection.check : null;
  const inspectionIndex = inspected ? filteredIssues.indexOf(inspected) : -1;
  const source = inspected?.rowPositions.length === 1 ? rows[inspected.rowPositions[0]] : null;
  const comparables = inspected ? comparableAlgorithms(inspected.target) : [];
  const actual = source ? comparables.flatMap(({ id, label }) => source[id] ? [[label, source[id]] as const] : []) : [];
  const openIssue = (check: NamedHashCheck, button: HTMLButtonElement) => {
    activation.current = { checks, button };
    setCandidatePage(0);
    setInspection({ checks, check });
  };
  const navigateIssueSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const inspect = event.key === "Enter" && filteredIssues.length === 1;
    if ((!inspect && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    const button = issueList.current?.querySelector<HTMLButtonElement>(".hash-manifest-file-link");
    if (!button) return;
    event.preventDefault();
    focusHashLocation(button);
    if (inspect) openIssue(filteredIssues[0], button);
  };
  const moveInspection = (delta: -1 | 1) => {
    const check = filteredIssues[inspectionIndex + delta];
    if (!check) return;
    setCandidatePage(0);
    setInspection({ checks, check });
  };
  const showResult = (position: number) => {
    if (activation.current) activation.current.result = { position, issueIndex: inspectionIndex };
    setInspection(null);
  };
  const digest = (value: string) => {
    const display = formatHashCase(value, hashCase);
    return <button type="button" className="hash-simple-digest" title={t.copy_digest} onClick={() => void copyText(display)}>{display}</button>;
  };
  return <details className="hash-manifest-review" open={expand} onToggle={(event) => setExpand(event.currentTarget.open)}>
    <summary ref={summaryRef}>{summary}</summary>
    {expand && <>
      <div className="hash-result-filters">
        <ATextField className="app-filter-input" type="search" clearable value={issueQuery} aria-label={t.hashManifestSearch} placeholder={t.hashManifestSearch}
          aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateIssueSearch}
          onChange={event => { setIssueQuery(event.currentTarget.value); setPage(0); }} />
        <ASelect className="hash-result-status-filter" value={issueStatus} aria-label={t.hashManifestFilterStatus}
          options={[{ value: "", label: t.hashAllStatuses }, ...issueStatuses.map(status => ({ value: status, label: t[verificationLabels[status]] }))]}
          onChange={(status: HashCheckStatus | "") => { setIssueStatus(status); setPage(0); }} />
        <span className="status-note" role="status">{t.hashManifestIssueCount.replace("{count}", String(filteredIssues.length)).replace("{total}", String(issues.length))}</span>
      </div>
      {filteredIssues.length ? <PagedResults t={t} label={t.hashManifestIssues} page={currentPage} pageSize={PAGE_SIZE} total={filteredIssues.length}
        scope={filteredIssues} onPageChange={setPage}>
        <ResponsiveDataTable className="hash-simple-table hash-manifest-table" headings={[t.sourceFile, t.evidenceVerification, t.hashExpectedDigest]}
          scrollRef={issueList} pagination={{ first: offset, total: filteredIssues.length }}
          rows={filteredIssues.slice(offset, offset + PAGE_SIZE).map((check, index) => ({
            key: offset + index,
            cells: [<button type="button" className="forensic-record-link hash-manifest-file-link" aria-haspopup="dialog"
              title={check.target.fileName} data-manifest-index={offset + index} aria-keyshortcuts={pagedRowShortcuts}
              onKeyDown={event => moveRowFocus(event, offset + index)}
              onClick={event => openIssue(check, event.currentTarget)}>{check.target.fileName}</button>, <CheckStatus status={check.status} t={t} />, <div className="hash-result-digest">
              {check.target.algorithm && <small>{algorithmLabel(check.target.algorithm)}</small>}
              {digest(check.target.hash)}
            </div>],
          }))} />
      </PagedResults> : <p className="status-note" role="status">{t.no_matching_entries}</p>}
    </>}
    <Modal centered open={active && inspected !== null} destroyOnHidden className="structured-value-modal hash-manifest-issue-modal"
      title={t.hashManifestEntryDetails} onCancel={() => setInspection(null)} focusTriggerAfterClose={false} afterClose={() => {
        const origin = activation.current;
        activation.current = null;
        if (!active || origin?.checks !== checks) return;
        if (origin.result) {
          const { position, issueIndex } = origin.result;
          onViewResult(position, () => {
            setExpand(true);
            setIssueQuery(issueQuery);
            setIssueStatus(issueStatus);
            const index = Math.max(0, issueIndex);
            setPage(Math.floor(index / PAGE_SIZE));
            setIssueFocus(index);
          });
        } else if (origin.button.isConnected) focusHashLocation(origin.button);
      }}
      footer={source && inspected && <AButton variant="filled" onClick={() => showResult(inspected.rowPositions[0])}>{t.hashViewFileResult}</AButton>}>
      {inspected && <div className="hash-manifest-detail">
        {filteredIssues.length > 1 && inspectionIndex >= 0 && <div className="hash-manifest-navigation" role="group" aria-label={t.hashManifestIssues}>
          <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.hashPreviousManifestIssue}
            title={t.hashPreviousManifestIssue} aria-disabled={inspectionIndex === 0} onClick={() => moveInspection(-1)} />
          <span role="status">{t.hashManifestIssuePosition.replace("{current}", String(inspectionIndex + 1)).replace("{total}", String(filteredIssues.length))}</span>
          <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.hashNextManifestIssue}
            title={t.hashNextManifestIssue} aria-disabled={inspectionIndex + 1 === filteredIssues.length} onClick={() => moveInspection(1)} />
        </div>}
        <div className="hash-manifest-source" aria-live="polite"><code>{inspected.target.fileName}</code><CheckStatus status={inspected.status} t={t} /></div>
        <section className="hash-manifest-expected" aria-label={t.hashExpectedDigest}>
          <strong>{t.hashExpectedDigest}</strong>
          <div className="hash-result-digest">
            {inspected.target.algorithm && <small>{algorithmLabel(inspected.target.algorithm)}</small>}
            {digest(inspected.target.hash)}
          </div>
        </section>
        {source && <section className="hash-manifest-actual" aria-label={t.hashCalculatedDigest}>
          <strong>{t.hashCalculatedDigest}</strong>
          <p className="status-note">{source.name} · #{source.index}</p>
          {actual.length ? actual.map(([label, value]) => <div className="hash-result-digest" key={label}>
            <small>{label}</small>{digest(value)}
          </div>) : <p className="status-note">{t.hashNotCalculated}
            {source.hashError ? ` · ${t.hashFileReadFailed} · ${source.hashError}`
              : source.sm3Skipped && comparables.some(({ id }) => id === "sm3") ? ` · ${t.hashSm3Skipped}` : ""}</p>}
        </section>}
        {inspected.status === "missing" && <p className="status-note">{t.hashManifestMissingHint}</p>}
        {inspected.status === "ambiguous" && <section aria-label={t.hashManifestCandidates}>
          <p className="status-note">{t.hashManifestAmbiguousHint}</p>
          <PagedResults t={t} label={t.hashManifestCandidates} page={candidatePage} pageSize={PAGE_SIZE} scope={inspected}
            total={inspected.rowPositions.length} onPageChange={setCandidatePage}>
            <ResponsiveDataTable className="hash-simple-table hash-manifest-candidates" headings={[t.sourceFile, t.details]}
              rows={inspected.rowPositions.slice(candidatePage * PAGE_SIZE, (candidatePage + 1) * PAGE_SIZE).map(position => ({
                key: position,
                cells: [<div className="hash-result-source">{rows[position].name}<small>#{rows[position].index}</small></div>,
                  <AButton variant="text" aria-label={`${t.hashViewFileResult} #${rows[position].index}`} onClick={() => showResult(position)}>{t.hashViewFileResult}</AButton>],
              }))} />
          </PagedResults>
        </section>}
      </div>}
    </Modal>
  </details>;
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

function rowsToCsv(rows: readonly VerifiedHashRow[], algorithms: string[], hashCase: "lower" | "upper") {
  const headers = ["name", "size", "last_modified", "match", ...algorithms, "index", "relative_path", "issue"];
  const values = rows.map((row) => [
    row.name,
    row.size,
    row.lastModified ?? "",
    row.verification?.toUpperCase().replace(/-/g, " ") ?? "",
    ...algorithms.map((algorithm) => {
      const digest = row[algorithm as keyof BatchHashRow];
      return typeof digest === "string" ? formatHashCase(digest, hashCase) : "";
    }),
    row.index,
    row.relativePath,
    row.hashError || (row.sm3Skipped ? "SM3 FILE SIZE LIMIT" : ""),
  ]);
  return [headers, ...values].map((row) => row.map(spreadsheetCsvCell).join(",")).join("\n");
}

export function HashTool({ t, services, active = true }: { t: (typeof copy)["zh"]; services: HashToolServices; active?: boolean }) {
  const { verifyBatchHashTargets, parseExpectedHashSet, matchesTextHash, formatSha256Manifest, duplicateSha256ManifestName, comparableHashAlgorithms } = services;
  const english = t.waiting === "Waiting";
  const reportActivity = React.useContext(WorkspaceActivityContext);
  const [text, setText, textReady] = useStoredState("hash.text.v2", "");
  const [mode, setMode, modeReady] = useStoredState<"file" | "text">("hash.mode.v2", "file");
  const [hashCase, setHashCase] = useStoredState<"lower" | "upper">("hash.case", "lower");
  const [selectedAlgorithms, setSelectedAlgorithms] = useStoredState<string[]>("hash.algorithms", ["sha256"]);
  const [expectedHash, setExpectedHash, expectedHashReady] = useStoredState("hash.expectedHash.v2", "");
  const [batchRows, setBatchRows] = React.useState<BatchHashRow[]>([]);
  const [selectedFiles, setSelectedFiles] = React.useState<File[]>([]);
  useWorkspaceSessionData(selectedFiles.length > 0);
  const [newBatchPending, setNewBatchPending] = React.useState(false);
  const [textHashes, setTextHashes] = React.useState<Record<string, string> | null>(null);
  const [resultAlgorithms, setResultAlgorithms] = React.useState<string[]>([]);
  const [filter, setFilter] = React.useState("");
  const [verificationFilter, setVerificationFilter] = React.useState<HashFileVerification | "">("");
  const [page, setPage] = React.useState(0);
  const [manifestOrigin, setManifestOrigin] = React.useState<{
    checks: NamedHashCheck[]; position: number; returnToIssue: () => void;
    filter: string; verificationFilter: HashFileVerification | ""; page: number; filtersCleared: boolean;
  } | null>(null);
  const [isHashing, setIsHashing] = React.useState(false);
  const [error, setError] = React.useState("");
  const [manifestNotice, setManifestNotice] = React.useState<{ message: string; error?: boolean }>();
  const [progress, setProgress] = React.useState({ done: 0, total: 0, name: "" });
  const [dragActive, setDragActive] = React.useState(false);
  const fileInputRef = React.useRef<HTMLInputElement | null>(null);
  const directoryInputRef = React.useRef<HTMLInputElement | null>(null);
  const manifestInputRef = React.useRef<HTMLInputElement | null>(null);
  const manifestRunRef = React.useRef(0);
  const lastFilesRef = React.useRef<File[]>([]);
  const abortRef = React.useRef<AbortController | null>(null);
  const textRunRef = React.useRef(0);
  const resultTargetRef = React.useRef<HTMLDivElement>(null);
  const focusAfterManifestJump = React.useRef<"result" | (() => void) | null>(null);
  const directoryInputProps = { webkitdirectory: "", directory: "" } as React.InputHTMLAttributes<HTMLInputElement> & Record<string, string>;
  const algorithms = React.useMemo(() => normalizeHashAlgorithms(selectedAlgorithms), [selectedAlgorithms]);
  const workspace = useToolWorkspace<HashWorkspace>({
    id: "hash.v1",
    version: 1,
    isValid: isHashWorkspace,
    onRestore: (stored) => {
      const value = restoreHashWorkspace(stored);
      if (lastFilesRef.current.length && (abortRef.current || value.mode !== "file")) return;
      setMode(value.mode);
      setBatchRows(value.batchRows);
      setTextHashes(value.textHashes);
      setResultAlgorithms(value.resultAlgorithms);
    }
  });
  const expectedTargets = React.useMemo(() => parseExpectedHashSet(expectedHash), [expectedHash, parseExpectedHashSet]);
  const { rows: evaluatedRows, checks: manifestChecks } = React.useMemo(() => verifyBatchHashTargets(batchRows, expectedTargets), [verifyBatchHashTargets, batchRows, expectedTargets]);
  const verificationStatuses = React.useMemo(() => Array.from(new Set(evaluatedRows.flatMap(row => row.verification ? [row.verification] : []))), [evaluatedRows]);
  const currentVerificationFilter = verificationFilter && verificationStatuses.includes(verificationFilter) ? verificationFilter : "";
  const filteredRows = React.useMemo(() => {
    const needle = filter.trim().toLowerCase();
    const index = /^#(\d+)$/.exec(needle)?.[1];
    return evaluatedRows.filter(row => {
      if (currentVerificationFilter && row.verification !== currentVerificationFilter) return false;
      return index ? row.index === Number(index) || row.name.toLowerCase().includes(needle) : row.name.toLowerCase().includes(needle);
    });
  }, [evaluatedRows, filter, currentVerificationFilter]);
  const duplicateManifestName = React.useMemo(() => duplicateSha256ManifestName(filteredRows), [duplicateSha256ManifestName, filteredRows]);
  const pageCount = Math.max(1, Math.ceil(filteredRows.length / PAGE_SIZE));
  const currentPage = Math.min(page, pageCount - 1);
  const visibleRows = React.useMemo(() => filteredRows.slice(currentPage * PAGE_SIZE, (currentPage + 1) * PAGE_SIZE), [filteredRows, currentPage]);
  const returnOrigin = manifestOrigin?.checks === manifestChecks ? manifestOrigin : null;
  const targetRow = returnOrigin ? evaluatedRows[returnOrigin.position] : undefined;
  React.useEffect(() => setManifestOrigin(current => current?.checks === manifestChecks ? current : null), [manifestChecks]);
  const displayedTextHashes = React.useMemo(() => textHashes
    ? resultAlgorithms.map((algorithm) => [algorithmLabel(algorithm), textHashes[algorithm] ? formatHashCase(textHashes[algorithm], hashCase) : "--"] as [string, string])
    : [], [hashCase, resultAlgorithms, textHashes]);
  const textTargets = React.useMemo(() => expectedTargets.filter((target) => !target.fileName), [expectedTargets]);
  const textMatched = Boolean(textHashes && matchesTextHash(textHashes, textTargets));
  const matchedFiles = evaluatedRows.filter((row) => row.matched).length;
  const selectedFileBytes = React.useMemo(() => selectedFiles.reduce((total, file) => total + file.size, 0), [selectedFiles]);
  const hasInput = Boolean(selectedFiles.length || batchRows.length || text.trim() || textHashes || expectedHash.trim() || isHashing || error || manifestNotice);
  useHomeToolDraft("hash", active, {
    ready: textReady && modeReady && expectedHashReady && workspace.hydrated,
    hasExistingWork: Boolean(selectedFiles.length || batchRows.length || text || textHashes || expectedHash || isHashing),
    apply: (draft) => {
      if (/^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64}|[a-f0-9]{128})$/i.test(draft.trim())) {
        updateExpectedHash(draft);
        changeMode("file");
      } else {
        changeMode("text");
        handleTextChange(draft);
      }
    },
  });

  React.useLayoutEffect(() => {
    const target = focusAfterManifestJump.current;
    focusAfterManifestJump.current = null;
    if (!active || !target) return;
    if (target === "result") focusHashLocation(resultTargetRef.current);
    else target();
  }, [active, returnOrigin]);

  const viewManifestResult = (position: number, returnToIssue: () => void) => {
    const row = evaluatedRows[position];
    if (!row) return;
    const visibleIndex = filteredRows.indexOf(row);
    setManifestOrigin({ checks: manifestChecks, position, returnToIssue,
      filter, verificationFilter: currentVerificationFilter, page: currentPage, filtersCleared: visibleIndex < 0 });
    if (visibleIndex < 0) {
      setFilter("");
      setVerificationFilter("");
    }
    focusAfterManifestJump.current = "result";
    setPage(Math.floor((visibleIndex < 0 ? position : visibleIndex) / PAGE_SIZE));
  };

  const returnToManifestEntry = () => {
    if (!returnOrigin) return;
    focusAfterManifestJump.current = returnOrigin.returnToIssue;
    setFilter(returnOrigin.filter);
    setVerificationFilter(returnOrigin.verificationFilter);
    setPage(returnOrigin.page);
    setManifestOrigin(null);
  };

  React.useEffect(() => {
    if (page >= pageCount) setPage(pageCount - 1);
  }, [page, pageCount]);

  React.useEffect(() => () => {
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    manifestRunRef.current += 1;
    reportActivity(null);
  }, [reportActivity]);

  const changeMode = (nextMode: "file" | "text") => {
    if (nextMode === mode) return;
    cancelHashing();
    workspace.clear();
    setMode(nextMode);
    lastFilesRef.current = [];
    setSelectedFiles([]);
    setNewBatchPending(false);
    setBatchRows([]);
    setTextHashes(null);
    setResultAlgorithms([]);
    setFilter("");
    setVerificationFilter("");
    setPage(0);
    setError("");
  };

  const queueFiles = (files: FileList | File[] | null | undefined) => {
    if (!active) return;
    const fileArray = Array.from(files ?? []);
    if (!fileArray.length) return;
    cancelHashing();
    lastFilesRef.current = fileArray;
    setSelectedFiles(fileArray);
    setNewBatchPending(true);
    setMode("file");
    setError("");
  };

  const updateExpectedHash = (value: string) => {
    manifestRunRef.current += 1;
    setManifestNotice(undefined);
    setExpectedHash(value);
  };

  const importManifest = async (file: File) => {
    const runId = ++manifestRunRef.current;
    if (file.size > MAX_MANIFEST_BYTES) {
      setManifestNotice({ message: t.hashManifestFileTooLarge, error: true });
      return;
    }
    try {
      const value = new TextDecoder("utf-8", { fatal: true }).decode(await file.arrayBuffer());
      if (runId !== manifestRunRef.current) return;
      const targets = parseExpectedHashSet(value);
      if (!targets.length || value.includes("\0")) throw new Error(t.hashManifestInvalid);
      setExpectedHash(value);
      setManifestNotice({ message: t.hashManifestLoaded.replace("{count}", String(targets.length)) });
    } catch {
      if (runId === manifestRunRef.current) setManifestNotice({ message: t.hashManifestInvalid, error: true });
    }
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
    reportActivity({ state: "running", cancel: () => {
      if (abortRef.current === controller) cancelHashing(true);
    } });
    let completion: WorkspaceActivity | null = null;
    setError("");
    const totalBytes = fileArray.reduce((total, file) => total + file.size, 0);
    setProgress({ done: 0, total: totalBytes, name: `1/${fileArray.length} · ${fileArray[0].name}` });
    try {
      const results = await hashFilesInWorker(fileArray, selected, {
        signal: controller.signal,
        onProgress: ({ loaded, total, fileIndex }) => {
          if (runId === textRunRef.current) {
            const file = fileArray[fileIndex];
            setProgress({ done: loaded, total, name: `${fileIndex + 1}/${fileArray.length} · ${fileDisplayPath(file)}` });
          }
        },
      });
      if (controller.signal.aborted || runId !== textRunRef.current) return;
      const rows = results.map(({ digests, sm3Skipped, error: hashError }, index): BatchHashRow => {
        const file = fileArray[index];
        const selectedPath = relativeFilePath(file);
        const rootSeparator = selectedPath.indexOf("/");
        const modified = new Date(file.lastModified);
        return {
          index: index + 1,
          name: selectedPath || file.name,
          ...(rootSeparator !== -1 && { relativePath: selectedPath.slice(rootSeparator + 1) }),
          size: file.size,
          lastModified: Number.isFinite(modified.getTime()) ? modified.toISOString() : "",
          ...(sm3Skipped && { sm3Skipped }),
          ...(hashError && { hashError }),
          ...digests,
        };
      });
      setBatchRows(rows);
      setNewBatchPending(false);
      setResultAlgorithms(selected);
      setFilter("");
      setVerificationFilter("");
      setPage(0);
      workspace.save({ mode: "file", batchRows: rows, textHashes: null, resultAlgorithms: selected, sha3Standard: "fips202" });
      completion = { state: "ready" };
    } catch (caught) {
      if (caught instanceof DOMException && caught.name === "AbortError") return;
      if (runId !== textRunRef.current) return;
      completion = { state: "failed" };
      setError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setIsHashing(false);
        reportActivity(completion);
        setProgress({ done: 0, total: 0, name: "" });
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
    reportActivity({ state: "running", cancel: () => {
      if (abortRef.current === controller) cancelHashing(true);
    } });
    let completion: WorkspaceActivity | null = null;
    try {
      const bytes = new TextEncoder().encode(text);
      if (bytes.byteLength > MAX_HASH_TEXT_BYTES) {
        setError(t.text_input_exceeds_the_16_mib_limit);
        completion = { state: "failed" };
        return;
      }
      const values = await hashBytesInWorker(bytes, algorithms, { signal: controller.signal });
      if (controller.signal.aborted || runId !== textRunRef.current) return;
      setTextHashes(Object.fromEntries(Object.entries(values).filter((entry): entry is [string, string] => Boolean(entry[1]))));
      setResultAlgorithms(algorithms);
      workspace.save({
        mode: "text",
        batchRows: [],
        textHashes: Object.fromEntries(Object.entries(values).filter((entry): entry is [string, string] => Boolean(entry[1]))),
        resultAlgorithms: algorithms,
        sha3Standard: "fips202",
      });
      completion = { state: "ready" };
    } catch (caught) {
      if (runId === textRunRef.current && !(caught instanceof DOMException && caught.name === "AbortError")) {
        completion = { state: "failed" };
        setError(caught instanceof Error ? caught.message : String(caught));
      }
    } finally {
      if (abortRef.current === controller) {
        abortRef.current = null;
        setIsHashing(false);
        reportActivity(completion);
      }
    }
  };

  const cancelHashing = (notify = false) => {
    const wasRunning = Boolean(abortRef.current);
    abortRef.current?.abort();
    abortRef.current = null;
    textRunRef.current += 1;
    setIsHashing(false);
    reportActivity(notify && wasRunning ? { state: "cancelled" } : null);
    setProgress({ done: 0, total: 0, name: "" });
  };

  const toggleAlgorithm = (algorithm: string) => {
    const next = algorithms.includes(algorithm)
      ? algorithms.filter((item) => item !== algorithm)
      : [...algorithms, algorithm];
    if (!next.length) return;
    cancelHashing();
    setSelectedAlgorithms(next);
  };

  const handleTextChange = (value: string) => {
    cancelHashing();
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
    setNewBatchPending(false);
    setText("");
    setBatchRows([]);
    setTextHashes(null);
    setResultAlgorithms([]);
    updateExpectedHash("");
    setFilter("");
    setVerificationFilter("");
    setPage(0);
    setError("");
    setProgress({ done: 0, total: 0, name: "" });
    workspace.clear();
  };


  return (
    <div className={`tool-grid hash-simple-workbench hash-workbench ${hasInput ? "has-hash" : "empty-hash"}`}>
      <div className="tool-panel wide-panel hash-simple-input-panel">
        <ToolPanelHeader
          title={t.hash_input}
          actions={<>
            <ASegmentedGroup className="hash-simple-mode" value={mode} selects="single">
              <ASegmentedButton value="file" onClick={() => changeMode("file")}>{t.hashFileMode}</ASegmentedButton>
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
                setDragActive(false);
                const files = takeToolDropFiles(event, true);
                if (files) queueFiles(files);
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
          <AutoTextarea className="compact-textarea hash-simple-expected" value={expectedHash} onChange={(event) => updateExpectedHash(event.currentTarget.value)} placeholder={t.expectedHashHint} />
        </label>

        <div className="button-row">
          {mode === "file" && <>
            <input className="hidden-file-input hash-manifest-input" ref={manifestInputRef} type="file" aria-hidden="true" tabIndex={-1} onChange={(event) => {
              const file = event.currentTarget.files?.[0];
              event.currentTarget.value = "";
              if (file) void importManifest(file);
            }} />
            <AButton variant="outlined" onClick={() => manifestInputRef.current?.click()}>{t.hashImportManifest}</AButton>
          </>}
          {mode === "text" && <AButton variant="filled" disabled={!text || isHashing} onClick={() => void hashText()}>{t.calculate}</AButton>}
          {mode === "file" && <AButton variant="filled" disabled={!selectedFiles.length || isHashing} onClick={() => void hashFiles()}>{t.calculate_hashes}</AButton>}
          {isHashing && <AButton variant="outlined" onClick={() => cancelHashing(true)}>{t.cancelEdit}</AButton>}
        </div>
        {isHashing && <div className="hash-simple-progress"><progress aria-label={t.calculating} max={Math.max(1, progress.total)} value={progress.done} /><span>{progress.name || t.calculating}{progress.total > 0 ? ` · ${formatBytes(progress.done)} / ${formatBytes(progress.total)}` : ""}</span></div>}
        {error && <ErrorNotice message={error} />}
        {mode === "file" && manifestNotice && (manifestNotice.error
          ? <ErrorNotice message={manifestNotice.message} />
          : <p className="status-note" role="status">{manifestNotice.message}</p>)}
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
              {resultAlgorithms.includes("sha256") && <AButton variant="text" disabled={Boolean(duplicateManifestName) || !filteredRows.some((row) => row.sha256)}
                onClick={() => downloadTextFile(`hashes-${Date.now()}.sha256`, formatSha256Manifest(filteredRows, hashCase),
                  "text/plain;charset=utf-8")}>SHA256SUM</AButton>}
            </>}
          />
          {(isHashing || newBatchPending) && <p className="status-note hash-previous-batch" role="status">{t.retainedPreviousAnalysis}</p>}
          {manifestChecks.length > 0 && <ManifestReview checks={manifestChecks} rows={evaluatedRows} hashCase={hashCase}
            comparableAlgorithms={comparableHashAlgorithms} onViewResult={viewManifestResult} active={active} t={t} />}
          {returnOrigin && <div className="hash-manifest-return">
            <AButton variant="text" onClick={returnToManifestEntry}>{t.hashBackToManifestEntry}</AButton>
            {returnOrigin.filtersCleared && !filter && !currentVerificationFilter
              && <span className="status-note" role="status">{t.hashManifestFiltersCleared}</span>}
          </div>}
          <div className="hash-result-filters">
            <ATextField className="app-filter-input" type="search" clearable value={filter} aria-label={t.hashFilterNameOrIndex} placeholder={t.hashFilterNameOrIndex}
              onChange={event => { setFilter(event.currentTarget.value); setPage(0); }} />
            {verificationStatuses.length > 0 && <ASelect className="hash-result-status-filter" value={currentVerificationFilter}
              aria-label={t.evidenceVerification}
              options={[{ value: "", label: t.hashAllStatuses }, ...verificationStatuses.map(status => ({ value: status, label: t[verificationLabels[status]] }))]}
              onChange={(status: HashFileVerification | "") => { setVerificationFilter(status); setPage(0); }} />}
            <span className="status-note" role="status">{filteredRows.length}/{evaluatedRows.length}</span>
          </div>
          {duplicateManifestName && <p className="status-note" role="status">{t.hashManifestDuplicate} <code>{duplicateManifestName}</code></p>}
          {visibleRows.length ? <PagedResults t={t} label={t.file_hashes} page={currentPage} pageSize={PAGE_SIZE}
            total={filteredRows.length} scope={filteredRows} onPageChange={setPage}>
            <ResponsiveDataTable className="hash-simple-table" pagination={{ first: currentPage * PAGE_SIZE, total: filteredRows.length }}
              headings={[t.sourceFile, t.fileSize, ...(expectedTargets.length ? [t.evidenceVerification] : []), t.hashDigests]}
              rows={visibleRows.map((row) => ({
                key: `${row.index}-${row.name}-${row.size}`,
                cells: [
                  <div className="hash-result-source" ref={targetRow === row ? resultTargetRef : undefined} tabIndex={targetRow === row ? -1 : undefined}>{row.name}
                    <small>#{row.index}{row.lastModified && ` · ${row.lastModified}`}</small>
                    {row.sm3Skipped && <small className="hash-status hash-status--not-calculated">{t.hashSm3Skipped}</small>}
                    {row.hashError && <small className="hash-status hash-status--mismatch">{t.hashFileReadFailed} · {row.hashError}</small>}
                  </div>,
                  formatBytes(row.size),
                  ...(expectedTargets.length ? [row.verification && <CheckStatus status={row.verification} t={t} />] : []),
                  <FileDigests row={row} algorithms={resultAlgorithms} hashCase={hashCase} t={t} />,
                ],
              }))} />
          </PagedResults> : <div className="empty-state">{t.no_matching_entries}</div>}
        </div>
      )}
    </div>
  );
}
