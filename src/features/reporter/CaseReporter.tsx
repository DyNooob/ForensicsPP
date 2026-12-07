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

import { AutoTextarea } from "../../components/AutoTextarea";
import { PageJump } from "../../components/PageJump";
import { copyPreparedText, copyText } from "../../utils/clipboard";
import React from "react";
import { ArrowUpOutlined, MoreOutlined } from "@ant-design/icons";
import { Dropdown, Modal } from "antd";
import type { MenuProps } from "antd";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle, ResponsiveDataTable } from "../../components/ui";
import { isCasePackageName, readCasePackageFile } from "./casePackage";
import { fingerprintEvidenceFiles } from "./evidence";
import { readCaseBundleFile } from "./importer";
import { MAX_CASE_NOTES } from "./caseLimits";
import { buildReportHtml as renderReportHtml, caseNoteDigest, caseNoteRiskLevel, caseReportSourceFiles, caseReportSummaryCards,
  caseReportTimelineEntries, caseReportToolCount, caseRiskLabel, findTimelineEvidence, reportLabels, type CaseReportTimelineEntry } from "./reportDocument";
import { runReportTask } from "./reportTask";
import type { ReportTaskMode, ReportTaskRequest, ReportTaskResult } from "./reportRender";
import { timelineTimeBasisLabel } from "./timeline";
import { selectEvidenceVerificationFiles, verifyEvidenceRegister, type EvidenceVerificationResult } from "./verification";
import { copy, type Translation } from "../../i18n";
import type { CaseEvidenceFile, CaseNote, CaseReportMeta } from "../../models";
import { downloadBlob, downloadTextFile, formatBytes, limitReportText } from "../../utils/files";
import { analysisResultSnapshots, restoreAnalysisResultSnapshots } from "../analysis/resultStore";
import { analysisCoverageLabel } from "../analysis/result";

export { buildReportMarkdown, caseNoteRiskLevel } from "./reportDocument";

export function buildReportHtml(notes: CaseNote[], t: Translation, meta?: CaseReportMeta) {
  return renderReportHtml(notes, t, meta, t.caseReporter === copy.zh.caseReporter ? "zh-CN" : "en");
}

const notesPageSize = 25;
const timelinePageSize = 100;
const evidencePageSize = 50;
const directoryInputProps = { webkitdirectory: "" } as React.InputHTMLAttributes<HTMLInputElement> & Record<string, string>;
type VerificationFilter = "all" | EvidenceVerificationResult["rows"][number]["status"];
type ReportTab = "evidence" | "report" | "integrity";
type ReportPresentation = { request: ReportTaskRequest; result: ReportTaskResult } | { request: ReportTaskRequest; error: string };
const exportModes = new Map<string, ReportTaskMode>([
  ["md", "markdown"], ["copy", "markdown"], ["html", "html"], ["print", "html"],
  ["csv", "csv"], ["json", "json"], ["bundle", "json"], ["fppcase", "fppcase"],
]);
type NoteView = { query: string; page: number; selectedId: string };
type TimelineKind = "all" | "event" | "item";
type TimelinePosition = {
  timelineKey: string;
  noteId: string;
  eventIndex: number;
  query: string;
  kind: TimelineKind;
  page: number;
  listTop: number;
  dialogTop: number;
  noteView: NoteView;
};
type SourcePosition = {
  noteId: string;
  index: number;
  registrationKey: string;
  tableTop: number;
  tableLeft: number;
  dialogTop: number;
  noteView?: NoteView;
};

function normalizedSearchText(text: string) {
  return text.normalize("NFKC").toLowerCase().replace(/\\/g, "/");
}

function searchTerms(query: string) {
  return normalizedSearchText(query).trim().replace(/^sha[- ]?256\s*:\s*/, "").split(/\s+/).filter(Boolean);
}

function timelineKey(entry: CaseReportTimelineEntry) {
  return `${entry.note.id}:${entry.eventIndex}`;
}

export function reviewLevelLabel(level: string, t: Translation) {
  if (level === "danger" || level === "warn" || level === "review") return t.riskReview;
  if (level === "info" || level === "normal") return t.riskNormal;
  return level;
}

function verificationStatusLabel(status: EvidenceVerificationResult["rows"][number]["status"] | undefined, t: Translation) {
  if (status === "match") return t.evidenceVerified;
  if (status === "mismatch") return t.evidenceMismatch;
  if (status === "missing") return t.evidenceMissing;
  if (status === "unverified") return t.evidenceUnverified;
  return "--";
}

function sanitizeReportName(value: string) {
  const cleaned = value
    .trim()
    .replace(/[^\w一-龥\-]+/g, "-")
    .replace(/-+/g, "-")
    .replace(/^-|-$/g, "");
  return cleaned || "forensicspp-report";
}

function reportBaseName(meta: CaseReportMeta) {
  const stamp = new Date().toISOString().replace(/[:.]/g, "-").replace("T", "_").slice(0, 19);
  return `${sanitizeReportName(meta.caseName)}-${stamp}`;
}

export function CaseReporter({
  notes,
  unreadableNoteCount = 0,
  meta,
  t,
  defaultExportFormat,
  onMetaChange,
  onUpdateNote,
  onDeleteNote,
  onClear,
  onImport
}: {
  notes: CaseNote[];
  unreadableNoteCount?: number;
  meta: CaseReportMeta;
  t: Translation;
  defaultExportFormat: string;
  onMetaChange: (meta: CaseReportMeta) => void;
  onUpdateNote: (id: string, patch: Partial<CaseNote>) => void;
  onDeleteNote: (id: string) => void;
  onClear: () => void;
  onImport: (bundle: { notes: CaseNote[]; meta: CaseReportMeta }) => void;
}) {
  const [modal, confirmationHolder] = Modal.useModal();
  const [query, setQuery] = React.useState("");
  const [selectedId, setSelectedId] = React.useState(notes[0]?.id ?? "");
  const [importError, setImportError] = React.useState("");
  const [skippedAnalysisRuns, setSkippedAnalysisRuns] = React.useState(0);
  const [exportError, setExportError] = React.useState("");
  const [exportBusy, setExportBusy] = React.useState(false);
  const exportRequest = React.useRef<AbortController | null>(null);
  const [notePage, setNotePage] = React.useState(0);
  const [timelinePage, setTimelinePage] = React.useState(0);
  const [timelineQuery, setTimelineQuery] = React.useState("");
  const [timelineKind, setTimelineKind] = React.useState<TimelineKind>("all");
  const registeredSources = React.useMemo(() => caseReportSourceFiles(notes), [notes]);
  const registrationKey = React.useMemo(() => JSON.stringify(registeredSources.map(({ file, note }) =>
    [note.id, file.id, file.name, file.size, file.sha256])), [registeredSources]);
  const [evidencePage, setEvidencePage] = React.useState(0);
  const [evidenceQuery, setEvidenceQuery] = React.useState("");
  const [evidenceStatus, setEvidenceStatus] = React.useState<VerificationFilter>("all");
  const [evidenceNoteId, setEvidenceNoteId] = React.useState<string | null>(null);
  const [evidenceFileScope, setEvidenceFileScope] = React.useState<CaseEvidenceFile>();
  const evidenceTableRef = React.useRef<HTMLDivElement | null>(null);
  const evidenceRegisterRef = React.useRef<HTMLDivElement | null>(null);
  const [verificationCheck, setVerificationCheck] = React.useState<{
    registrationKey: string;
    result: EvidenceVerificationResult;
  } | null>(null);
  const verification = verificationCheck?.registrationKey === registrationKey ? verificationCheck.result : null;
  const evidenceNote = evidenceNoteId ? notes.find(note => note.id === evidenceNoteId && note.evidenceFiles?.length) : undefined;
  const scopedEvidenceFile = evidenceFileScope && evidenceNote?.evidenceFiles?.includes(evidenceFileScope) ? evidenceFileScope : undefined;
  const activeEvidenceStatus = verification ? evidenceStatus : "all";
  const filteredEvidence = React.useMemo(() => {
    const terms = searchTerms(evidenceQuery);
    return registeredSources.flatMap(({ file, note }, index) => {
      const check = verification?.rows[index];
      if ((evidenceNote && evidenceNote.id !== note.id) || (scopedEvidenceFile && file !== scopedEvidenceFile)
        || (activeEvidenceStatus !== "all" && check?.status !== activeEvidenceStatus)) return [];
      if (terms.length) {
        const text = normalizedSearchText([file.name, file.sha256, check?.uploaded?.name, check?.uploaded?.sha256, note.title, note.tool].join(" "));
        if (!terms.every(term => text.includes(term))) return [];
      }
      return [{ file, note, index, check }];
    });
  }, [registeredSources, verification, evidenceNote, scopedEvidenceFile, evidenceQuery, activeEvidenceStatus]);
  const evidencePageCount = Math.max(1, Math.ceil(filteredEvidence.length / evidencePageSize));
  const currentEvidencePage = Math.min(evidencePage, evidencePageCount - 1);
  const evidenceStart = currentEvidencePage * evidencePageSize;
  const evidenceEnd = Math.min(evidenceStart + evidencePageSize, filteredEvidence.length);
  const [verificationBusy, setVerificationBusy] = React.useState(false);
  const [verificationError, setVerificationError] = React.useState("");
  const importInputRef = React.useRef<HTMLInputElement | null>(null);
  const importRequestRef = React.useRef(0);
  const importConfirmRef = React.useRef<{ destroy: () => void } | null>(null);
  const verificationInputRef = React.useRef<HTMLInputElement | null>(null);
  const verificationDirectoryRef = React.useRef<HTMLInputElement | null>(null);
  const verificationAbortRef = React.useRef<AbortController | null>(null);
  const [previewMode, setPreviewMode] = React.useState<"html" | "markdown">("html");
  const [tab, setTab] = React.useState<ReportTab>("evidence");
  const [caseInfoOpen, setCaseInfoOpen] = React.useState(!notes.length);
  const noteListRef = React.useRef<HTMLDivElement>(null);
  const noteScrollRef = React.useRef<HTMLDivElement>(null);
  const timelineScrollRef = React.useRef<HTMLDivElement>(null);
  const timelineBoxRef = React.useRef<HTMLDivElement>(null);
  const noteDetailRef = React.useRef<HTMLDivElement>(null);
  const [sourceReturn, setSourceReturn] = React.useState<SourcePosition | null>(null);
  const [timelineReturn, setTimelineReturn] = React.useState<TimelinePosition | null>(null);
  const focusAfterTabChange = React.useRef<"note" | "register" | "view-sources" | "view-event-source" | SourcePosition | TimelinePosition | null>(null);
  const snapshot = React.useMemo(() => ({ notes, meta, labels: reportLabels(t), generatedAt: new Date().toISOString(),
    lang: t.caseReporter === copy.zh.caseReporter ? "zh" as const : "en" as const }), [notes, meta, t]);
  const presentationRequest = React.useMemo<ReportTaskRequest | null>(() => notes.length && (tab === "report" || tab === "integrity")
    ? { snapshot, mode: tab === "integrity" ? "integrity" : previewMode } : null, [notes.length, snapshot, tab, previewMode]);
  const cachedIntegrity = React.useRef<{ snapshot: ReportTaskRequest["snapshot"]; result: ReportTaskResult } | null>(null);
  const [presentation, setPresentation] = React.useState<ReportPresentation | null>(null);
  const [presentationAttempt, setPresentationAttempt] = React.useState(0);
  const savedIntegrity = presentationRequest?.mode === "integrity" && cachedIntegrity.current?.snapshot === snapshot ? cachedIntegrity.current : null;
  const rendered = presentationRequest && savedIntegrity ? { request: presentationRequest, result: savedIntegrity.result }
    : presentation?.request === presentationRequest ? presentation : null;
  const html = presentationRequest?.mode === "html" && rendered && "result" in rendered && rendered.result.kind === "text" ? rendered.result.text : "";
  const [previewFile, setPreviewFile] = React.useState<{ html: string; url: string } | null>(null);
  const summaryCards = React.useMemo(() => caseReportSummaryCards(notes, t), [notes, t]);
  const needsTimeline = tab === "integrity" || timelineReturn !== null;
  const timelineEntries = React.useMemo(() => needsTimeline ? caseReportTimelineEntries(notes) : [], [notes, needsTimeline]);
  const timelineFilter = React.useMemo(() => ({ query: timelineQuery, kind: timelineKind }), [timelineQuery, timelineKind]);
  const appliedTimelineFilter = React.useDeferredValue(timelineFilter);
  const filteringTimeline = timelineFilter !== appliedTimelineFilter;
  const timelineRows = React.useMemo(() => {
    const { query, kind } = appliedTimelineFilter;
    const terms = searchTerms(query);
    if (!terms.length && kind === "all") return timelineEntries;
    return timelineEntries.filter(({ event, note, at, title, detail }) => {
      if ((kind === "event" && !event) || (kind === "item" && event)) return false;
      if (!terms.length) return true;
      const source = event ? findTimelineEvidence(note, event) : undefined;
      const text = normalizedSearchText([at, title, detail, note.title, note.tool, event?.raw, event?.sourceId,
        event?.matchingContext?.text, source?.name, source?.sha256].join(" "));
      return terms.every(term => text.includes(term));
    });
  }, [timelineEntries, appliedTimelineFilter]);
  const timelinePageCount = Math.max(1, Math.ceil(timelineRows.length / timelinePageSize));
  const currentTimelinePage = Math.min(timelinePage, timelinePageCount - 1);
  const timelineStart = currentTimelinePage * timelinePageSize;
  const timelineEnd = Math.min(timelineStart + timelinePageSize, timelineRows.length);
  const visibleNotes = React.useMemo(() => {
    const terms = searchTerms(query);
    if (!terms.length) return notes;
    return notes.filter((note) => {
      const text = normalizedSearchText([note.title, note.tool, note.description, note.route, note.sourceUrl, note.summary, note.content, note.markdown,
        ...(note.evidenceFiles ?? []).flatMap(file => [file.name, file.sha256]), caseNoteDigest(note)].join(" "));
      return terms.every(term => text.includes(term));
    });
  }, [notes, query]);
  const notePageCount = Math.max(1, Math.ceil(visibleNotes.length / notesPageSize));
  const currentPage = Math.min(notePage, notePageCount - 1);
  const pageStart = currentPage * notesPageSize;
  const pageNotes = visibleNotes.slice(pageStart, pageStart + notesPageSize);
  const selectedNote = pageNotes.find((note) => note.id === selectedId) ?? pageNotes[0] ?? null;
  const selectedDigest = selectedNote ? caseNoteDigest(selectedNote) : "";
  const selectedEvent = timelineReturn && selectedNote?.id === timelineReturn.noteId ? selectedNote.timelineEvents?.[timelineReturn.eventIndex] : undefined;
  const selectedEventEvidence = selectedNote && selectedEvent ? findTimelineEvidence(selectedNote, selectedEvent) : undefined;

  React.useEffect(() => {
    if (!selectedId || !notes.some((note) => note.id === selectedId)) setSelectedId(notes[0]?.id ?? "");
  }, [notes, selectedId]);

  React.useEffect(() => () => {
    verificationAbortRef.current?.abort();
  }, [registrationKey]);
  React.useEffect(() => () => {
    importRequestRef.current++;
    importConfirmRef.current?.destroy();
    exportRequest.current?.abort();
  }, []);

  React.useEffect(() => {
    setPresentation(null);
    if (!presentationRequest || (presentationRequest.mode === "integrity" && cachedIntegrity.current?.snapshot === presentationRequest.snapshot)) return;
    const controller = new AbortController();
    void runReportTask(presentationRequest, controller.signal).then(result => {
      if (controller.signal.aborted) return;
      if (result.kind === "integrity") cachedIntegrity.current = { snapshot: presentationRequest.snapshot, result };
      setPresentation({ request: presentationRequest, result });
    }).catch(error => {
      if (!controller.signal.aborted) setPresentation({ request: presentationRequest, error: String(error instanceof Error ? error.message : error) });
    });
    return () => controller.abort();
  }, [presentationRequest, presentationAttempt]);

  React.useEffect(() => {
    if (!html) {
      setPreviewFile(null);
      return;
    }
    const url = URL.createObjectURL(new Blob([html], { type: "text/html;charset=utf-8" }));
    setPreviewFile({ html, url });
    return () => URL.revokeObjectURL(url);
  }, [html]);

  React.useLayoutEffect(() => {
    const pending = focusAfterTabChange.current;
    if (!pending) return;
    if (typeof pending === "object" && "timelineKey" in pending && filteringTimeline) return;
    focusAfterTabChange.current = null;
    if (typeof pending === "object") {
      if ("timelineKey" in pending) {
        const list = timelineScrollRef.current;
        const row = Array.from(list?.querySelectorAll<HTMLButtonElement>("[data-timeline-key]") ?? [])
          .find(button => button.dataset.timelineKey === pending.timelineKey);
        list?.scrollTo({ top: pending.listTop });
        list?.closest(".ant-modal-body")?.scrollTo({ top: pending.dialogTop });
        const target = row ?? timelineBoxRef.current?.querySelector("input");
        target?.focus({ preventScroll: true });
        target?.scrollIntoView({ block: "nearest", inline: "nearest" });
        return;
      }
      const table = evidenceTableRef.current;
      const source = table?.querySelector<HTMLButtonElement>(`[data-source-index="${pending.index}"]`);
      if (table && source) {
        table.scrollTo({ top: pending.tableTop, left: pending.tableLeft });
        table.closest(".ant-modal-body")?.scrollTo({ top: pending.dialogTop });
        source.focus({ preventScroll: true });
        source.scrollIntoView({ block: "nearest", inline: "nearest" });
        return;
      }
    }
    const detail = noteDetailRef.current;
    const target = pending === "view-event-source" ? detail?.querySelector<HTMLElement>(".reporter-view-event-source") ?? detail
      : pending === "view-sources" ? detail?.querySelector<HTMLElement>(".reporter-view-sources") ?? detail
      : pending === "note" ? detail : evidenceRegisterRef.current;
    target?.focus({ preventScroll: true });
    target?.scrollIntoView({ block: "start" });
  }, [tab, filteringTimeline]);

  const updateMetaField = (field: keyof CaseReportMeta, value: string) => {
    onMetaChange({ ...meta, [field]: value });
  };

  const selectNote = (id: string) => {
    setSelectedId(id);
    if (window.matchMedia("(max-width: 1120px)").matches) {
      noteDetailRef.current?.focus({ preventScroll: true });
      noteDetailRef.current?.scrollIntoView({ block: "start" });
    }
  };

  const returnToNoteList = () => {
    const list = noteListRef.current;
    const target = list?.querySelector<HTMLElement>('[aria-pressed="true"]') ?? list?.querySelector("input");
    target?.focus({ preventScroll: true });
    list?.scrollIntoView({ block: "start" });
    target?.scrollIntoView({ block: "nearest" });
  };

  const clearAll = () => {
    modal.confirm({
      title: t.confirmClearTitle,
      content: t.confirmClearText,
      okText: t.clearNotes,
      cancelText: t.cancelEdit,
      okButtonProps: { danger: true },
      onOk: onClear
    });
  };

  const importBundle = async (file: File | undefined) => {
    if (!file) return;
    const request = ++importRequestRef.current;
    importConfirmRef.current?.destroy();
    importConfirmRef.current = null;
    setImportError("");
    setSkippedAnalysisRuns(0);
    try {
      const bundle = isCasePackageName(file.name) ? await readCasePackageFile(file) : await readCaseBundleFile(file);
      if (request !== importRequestRef.current) return;
      importConfirmRef.current = modal.confirm({
        title: t.importReportConfirmTitle,
        content: `${t.importReportConfirmText} (${bundle.notes.length} ${t.reportItems})`,
        okText: t.importReport,
        cancelText: t.cancelEdit,
        onOk: () => {
          if (request !== importRequestRef.current) return;
          onImport(bundle);
          const runs = bundle.analysisResults ?? [];
          const restored = restoreAnalysisResultSnapshots(runs, { replaceArchive: true });
          setSkippedAnalysisRuns(runs.length - restored);
          setQuery("");
          setNotePage(0);
          setTimelinePage(0);
          setTimelineQuery("");
          setTimelineKind("all");
          setTimelineReturn(null);
          setEvidencePage(0);
          setEvidenceQuery("");
          setEvidenceStatus("all");
          setEvidenceNoteId(null);
          setEvidenceFileScope(undefined);
          setSourceReturn(null);
          setSelectedId(bundle.notes[0]?.id ?? "");
        }
      });
    } catch (error) {
      if (request === importRequestRef.current) setImportError(error instanceof Error ? error.message : String(error));
    }
  };

  const verifySourceFiles = async (selected: File[]) => {
    if (!selected.length) return;
    const registered = registeredSources.map(({ file }) => file);
    if (!registered.length) return;
    verificationAbortRef.current?.abort();
    const controller = new AbortController();
    verificationAbortRef.current = controller;
    setVerificationBusy(true);
    setVerificationError("");
    setVerificationCheck(null);
    try {
      const selection = selectEvidenceVerificationFiles(registered, selected);
      const uploaded = await fingerprintEvidenceFiles(selection.files, { signal: controller.signal });
      if (controller.signal.aborted) return;
      const result = verifyEvidenceRegister(registered, uploaded);
      setVerificationCheck({
        registrationKey,
        result: { ...result, unregisteredCount: result.unregisteredCount + selection.unregisteredCount }
      });
    } catch (error) {
      if (!(error instanceof DOMException && error.name === "AbortError")) {
        setVerificationError(error instanceof Error ? error.message : String(error));
      }
    } finally {
      if (verificationAbortRef.current === controller) {
        verificationAbortRef.current = null;
        setVerificationBusy(false);
      }
    }
  };

  const handleVerificationInput = (event: React.ChangeEvent<HTMLInputElement>) => {
    const files = Array.from(event.currentTarget.files ?? []);
    event.currentTarget.value = "";
    void verifySourceFiles(files);
  };

  const updateEvidencePage = (page: number) => {
    setEvidencePage(page);
    evidenceTableRef.current?.scrollTo({ top: 0 });
  };

  const updateNotePage = (page: number) => {
    setNotePage(page);
    noteScrollRef.current?.scrollTo({ top: 0 });
  };

  const updateTimelinePage = (page: number) => {
    setTimelinePage(page);
    timelineScrollRef.current?.scrollTo({ top: 0 });
  };

  const restoreNoteView = (view: NoteView | undefined) => {
    if (!view) return;
    setQuery(view.query);
    setNotePage(view.page);
    setSelectedId(view.selectedId);
  };

  const selectReportTab = (next: ReportTab) => {
    if (tab === "evidence" && next !== tab && timelineReturn) {
      if (next === "integrity") {
        returnToTimeline(timelineReturn);
        return;
      }
      restoreNoteView(timelineReturn.noteView);
      setTimelineReturn(null);
    }
    if (tab === "evidence" && next !== tab && sourceReturn) {
      restoreNoteView(sourceReturn.noteView);
      setSourceReturn(null);
    }
    setTab(next);
  };

  const showNoteSources = (id: string, file?: CaseEvidenceFile) => {
    setSourceReturn(null);
    setEvidenceNoteId(id);
    setEvidenceFileScope(file);
    setEvidenceQuery("");
    setEvidenceStatus("all");
    updateEvidencePage(0);
    focusAfterTabChange.current = "register";
    setTab("integrity");
  };

  const openSourceNote = (id: string, sourceIndex?: number, focus: "note" | "view-sources" | "view-event-source" = sourceIndex === undefined ? "view-sources" : "note") => {
    const visibleIndex = visibleNotes.findIndex(note => note.id === id);
    const index = visibleIndex >= 0 ? visibleIndex : notes.findIndex(note => note.id === id);
    if (index < 0) return;
    if (sourceIndex !== undefined) {
      const table = evidenceTableRef.current;
      setSourceReturn({ noteId: id, index: sourceIndex, registrationKey,
        tableTop: table?.scrollTop ?? 0, tableLeft: table?.scrollLeft ?? 0,
        dialogTop: table?.closest(".ant-modal-body")?.scrollTop ?? 0,
        ...(visibleIndex < 0 ? { noteView: { query, page: currentPage, selectedId } } : {}) });
    }
    if (visibleIndex < 0) setQuery("");
    updateNotePage(Math.floor(index / notesPageSize));
    setSelectedId(id);
    focusAfterTabChange.current = focus;
    setTab("evidence");
  };

  const openTimelineNote = (entry: CaseReportTimelineEntry) => {
    const list = timelineScrollRef.current;
    setSourceReturn(null);
    setTimelineReturn({ timelineKey: timelineKey(entry), noteId: entry.note.id, eventIndex: entry.eventIndex,
      query: timelineQuery, kind: timelineKind, page: currentTimelinePage, listTop: list?.scrollTop ?? 0,
      dialogTop: list?.closest(".ant-modal-body")?.scrollTop ?? 0,
      noteView: { query, page: currentPage, selectedId: selectedNote?.id ?? selectedId } });
    openSourceNote(entry.note.id, undefined, "note");
  };

  function returnToTimeline(position: TimelinePosition) {
    restoreNoteView(position.noteView);
    setTimelineQuery(position.query);
    setTimelineKind(position.kind);
    setTimelinePage(position.page);
    setTimelineReturn(null);
    setSourceReturn(null);
    focusAfterTabChange.current = position;
    setTab("integrity");
  }

  const returnToSource = (position: SourcePosition) => {
    const index = registrationKey === position.registrationKey
      ? filteredEvidence.findIndex(row => row.index === position.index && row.note.id === position.noteId) : -1;
    restoreNoteView(position.noteView);
    setSourceReturn(null);
    if (index >= 0) setEvidencePage(Math.floor(index / evidencePageSize));
    focusAfterTabChange.current = index >= 0 ? position : "register";
    setTab("integrity");
  };

  const exportMenuItems: MenuProps["items"] = [
    { key: "md", label: t.exportReport },
    { key: "html", label: t.exportReportHtml },
    { key: "print", label: t.printReport },
    { key: "copy", label: t.copyReportMarkdown },
    { type: "divider" },
    { key: "json", label: t.exportReportJson },
    { key: "bundle", label: t.exportReportBundle },
    { key: "fppcase", className: "reporter-case-package-action", label: t.exportCasePackage },
    { key: "csv", label: t.exportNotesCsv }
  ];

  const runExport = async (key: string) => {
    const mode = exportModes.get(key);
    if (!mode || !notes.length || exportRequest.current) return;
    setExportError("");
    const name = reportBaseName(meta);
    const printWindow = key === "print" ? window.open("about:blank", "_blank") : null;
    if (key === "print" && !printWindow) {
      setExportError(t.reportPopupBlocked);
      return;
    }
    if (printWindow) {
      printWindow.opener = null;
      printWindow.document.title = t.caseReporter;
      printWindow.document.body.textContent = t.reportPreparing;
    }
    const controller = new AbortController();
    exportRequest.current = controller;
    setExportBusy(true);
    try {
      const request = { snapshot, mode, analysisResults: mode === "json" || mode === "fppcase" ? analysisResultSnapshots() : undefined };
      const task = runReportTask(request, controller.signal);
      if (key === "copy") {
        await copyPreparedText(task.then(result => {
          controller.signal.throwIfAborted();
          if (result.kind !== "text") throw new Error("Missing report text");
          return result.text;
        }));
        return;
      }
      const result = await task;
      controller.signal.throwIfAborted();
      if (result.kind === "package") downloadBlob(`${name}.fppcase`, result.blob);
      else if (result.kind === "text") {
        if (printWindow) {
          if (printWindow.closed) return;
          const url = URL.createObjectURL(new Blob([result.text], { type: "text/html;charset=utf-8" }));
          setTimeout(() => URL.revokeObjectURL(url), 60000);
          printWindow.location.replace(url);
        } else if (mode === "markdown") downloadTextFile(`${name}.md`, result.text);
        else if (mode === "html") downloadTextFile(`${name}.html`, result.text, "text/html;charset=utf-8");
        else if (mode === "csv") downloadTextFile(`${name}-notes.csv`, result.text, "text/csv;charset=utf-8");
        else downloadTextFile(`${name}${key === "bundle" ? "-bundle" : ""}.json`, result.text, "application/json;charset=utf-8");
      } else throw new Error("Missing report export");
    } catch (error) {
      printWindow?.close();
      if (!controller.signal.aborted) setExportError(error instanceof Error ? error.message : String(error));
    } finally {
      if (exportRequest.current === controller) {
        exportRequest.current = null;
        setExportBusy(false);
      }
    }
  };
  const onExportClick: MenuProps["onClick"] = ({ key }) => void runExport(key);

  const presentationStatus = () => rendered && "error" in rendered ? (
    <div className="reporter-render-status" role="alert">
      <span>{t.reportPreparationFailed} · {rendered.error}</span>
      <AButton variant="text" onClick={() => { setPresentation(null); setPresentationAttempt(attempt => attempt + 1); }}>{t.retryTool}</AButton>
    </div>
  ) : <div className="reporter-render-status" role="status">{t.reportPreparing}</div>;

  const primaryExportLabel = defaultExportFormat === "html" ? t.exportReportHtml
    : defaultExportFormat === "json" ? t.exportReportJson
    : defaultExportFormat === "csv" ? t.exportNotesCsv
    : t.exportReport;

  const reviewCount = notes.filter((note) => caseNoteRiskLevel(note) === "review").length;
  const toolCount = caseReportToolCount(notes);

  return (
    <>
        {confirmationHolder}
        <p className="reporter-header-stats">{notes.length} {t.evidenceItems} · {toolCount} {t.uniqueTools}{reviewCount ? ` · ${reviewCount} ${t.riskReview}` : ""}</p>

        <div className="reporter-toolbar">
          <div className="reporter-toolbar-left">
            <input ref={importInputRef} className="hidden-file-input" type="file" accept="application/json,.json,.fppcase,application/vnd.forensicspp.case+zip" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void importBundle(file); }} />
            <AButton variant="outlined" onClick={() => importInputRef.current?.click()}>{t.importReport}</AButton>
            <AButton variant="outlined" disabled={!notes.length && !unreadableNoteCount} onClick={clearAll}>{t.clearNotes}</AButton>
          </div>
          <AButton variant="filled" disabled={!notes.length || exportBusy} onClick={() => void runExport(defaultExportFormat)}>{primaryExportLabel}</AButton>
          <Dropdown placement="bottomRight" menu={{ items: exportMenuItems, onClick: onExportClick }} trigger={["click"]} disabled={!notes.length || exportBusy}>
            <AButton variant="outlined" icon={<MoreOutlined aria-hidden="true" />} aria-label={t.exportMenu} title={t.exportMenu} />
          </Dropdown>
          {exportBusy && <div className="reporter-render-status reporter-export-status">
            <span role="status">{t.reportPreparingExport}</span>
            <AButton variant="text" onClick={() => exportRequest.current?.abort()}>{t.reportCancelExport}</AButton>
          </div>}
        </div>

        {importError && <div className="empty-state error-state reporter-import-error" role="alert">{importError}</div>}
        {skippedAnalysisRuns > 0 && <div className="empty-state reporter-import-notice" role="status">
          {t.reportSkippedAnalysisRuns.replace("{count}", String(skippedAnalysisRuns))}
        </div>}
        {exportError && <div className="empty-state error-state reporter-import-error" role="alert">{t.reportExportFailed} · {exportError}</div>}
        {unreadableNoteCount > 0 && <div className="empty-state reporter-recovery-notice" role="status">
          {t.reportUnreadableNotes.replace("{count}", String(unreadableNoteCount))}
        </div>}
        {notes.length >= MAX_CASE_NOTES && <div className="empty-state" role="status">{t.reportCapacityReached.replace("{limit}", String(MAX_CASE_NOTES))}</div>}

        <div className="reporter-caseinfo">
          <button type="button" className="reporter-caseinfo-toggle" aria-expanded={caseInfoOpen} onClick={() => setCaseInfoOpen((open) => !open)}>
            <PanelTitle title={t.reportMeta} />
            <span className={`reporter-chevron${caseInfoOpen ? " open" : ""}`} aria-hidden="true" />
          </button>
          {caseInfoOpen && (
            <div className="reporter-meta-grid">
              <label>{t.caseName}<input value={meta.caseName} onChange={(event) => updateMetaField("caseName", event.target.value)} /></label>
              <label>{t.examiner}<input value={meta.examiner} onChange={(event) => updateMetaField("examiner", event.target.value)} /></label>
              <label>{t.organization}<input value={meta.organization} onChange={(event) => updateMetaField("organization", event.target.value)} /></label>
              <label>{t.evidenceId}<input value={meta.evidenceId} onChange={(event) => updateMetaField("evidenceId", event.target.value)} /></label>
              <label>{t.timezone}<input value={meta.timezone} onChange={(event) => updateMetaField("timezone", event.target.value)} /></label>
              <label>{t.classification}<input value={meta.classification} onChange={(event) => updateMetaField("classification", event.target.value)} /></label>
              <label className="reporter-meta-wide">{t.reportRemarks}<AutoTextarea value={meta.remarks} onChange={(event) => updateMetaField("remarks", event.target.value)} /></label>
            </div>
          )}
        </div>

        {notes.length ? (
          <div className="reporter-stat-strip">
            {summaryCards.map((card) => (
              <div className={`reporter-stat ${card.tone}`} key={card.label}>
                <strong>{card.value}</strong>
                <span>{card.label}</span>
              </div>
            ))}
          </div>
        ) : null}

        {notes.length ? (
          <>
            <div className="reporter-tabs">
              <ASegmentedGroup value={tab} selects="single">
                <ASegmentedButton value="evidence" onClick={() => selectReportTab("evidence")}>{t.tabEvidence}</ASegmentedButton>
                <ASegmentedButton value="report" onClick={() => selectReportTab("report")}>{t.tabReport}</ASegmentedButton>
                <ASegmentedButton value="integrity" onClick={() => selectReportTab("integrity")}>{t.tabIntegrity}</ASegmentedButton>
              </ASegmentedGroup>
            </div>

            {tab === "evidence" && (
              <div className="reporter-evidence-layout">
                <div className="reporter-notes-panel" ref={noteListRef}>
                  <div className="reporter-section-head">
                    <PanelTitle title={t.reportItems} />
                    <input type="search" value={query} onChange={(event) => {
                      setQuery(event.target.value);
                      updateNotePage(0);
                      if (sourceReturn?.noteView) setSourceReturn({ ...sourceReturn, noteView: undefined });
                    }} placeholder={t.reportNoteSearchHint} aria-label={t.searchNotes} />
                  </div>
                  <div className="reporter-notes" ref={noteScrollRef}>
                    {pageNotes.map((note) => {
                      const risk = caseNoteRiskLevel(note);
                      return (
                        <button
                          className={`reporter-note-card ${risk}${selectedNote?.id === note.id ? " active" : ""}`}
                          key={note.id}
                          type="button"
                          aria-pressed={selectedNote?.id === note.id}
                          onClick={() => selectNote(note.id)}
                        >
                          <div className="reporter-note-card-head">
                            <strong>{note.title}</strong>
                            <em>{caseRiskLabel(risk, t)}</em>
                          </div>
                          <span>{note.tool} · {note.route ?? "--"} · {note.createdAt}</span>
                          <p>{note.summary || note.content}</p>
                        </button>
                      );
                    })}
                    {!visibleNotes.length && <div className="empty-state">{t.noNotes}</div>}
                  </div>
                  {visibleNotes.length > notesPageSize && <div className="button-row reporter-note-pages">
                    <span role="status">{pageStart + 1}–{pageStart + pageNotes.length} / {visibleNotes.length}</span>
                    <AButton disabled={currentPage === 0} onClick={() => updateNotePage(currentPage - 1)}>{t.previous}</AButton>
                    <AButton disabled={currentPage + 1 >= notePageCount} onClick={() => updateNotePage(currentPage + 1)}>{t.next}</AButton>
                    <PageJump t={t} page={currentPage} pageCount={notePageCount} scope={query} onPageChange={updateNotePage} />
                  </div>}
                </div>
                <div className="reporter-detail-panel" ref={noteDetailRef} tabIndex={-1} role="region" aria-label={t.selectedNote}>
                  {timelineReturn && <div>
                    <AButton variant="text" icon={<ArrowUpOutlined aria-hidden="true" />} onClick={() => returnToTimeline(timelineReturn)}>{t.reportBackToTimeline}</AButton>
                  </div>}
                  {sourceReturn && selectedNote?.id === sourceReturn.noteId && <div>
                    <AButton variant="text" icon={<ArrowUpOutlined aria-hidden="true" />} onClick={() => returnToSource(sourceReturn)}>{t.reportBackToSourceResult}</AButton>
                  </div>}
                  <div className="reporter-detail-return">
                    <AButton variant="text" icon={<ArrowUpOutlined aria-hidden="true" />} onClick={returnToNoteList}>{t.reportBackToItems}</AButton>
                  </div>
                  <div className="reporter-section-head">
                    <PanelTitle title={t.selectedNote} />
                    <div className="button-row compact-buttons">
                      {selectedNote?.evidenceFiles?.length ? <AButton variant="outlined" className="reporter-view-sources" onClick={() => showNoteSources(selectedNote.id)}>{t.reportViewSources}</AButton> : null}
                      <AButton variant="outlined" disabled={!selectedNote} onClick={() => selectedNote && void copyText(selectedNote.markdown || selectedNote.content)}>{t.copyNote}</AButton>
                      <AButton variant="outlined" disabled={!selectedNote} onClick={() => selectedNote && onDeleteNote(selectedNote.id)}>{t.deleteNote}</AButton>
                    </div>
                  </div>
                  {selectedNote ? (
                    <>
                      {selectedEvent && <section className="reporter-timeline-event">
                        <div className="reporter-section-head">
                          <PanelTitle title={t.reportRecordedEvent} />
                          {selectedEventEvidence && <AButton variant="outlined" className="reporter-view-event-source"
                            onClick={() => showNoteSources(selectedNote.id, selectedEventEvidence)}>{t.reportViewEventSource}</AButton>}
                        </div>
                        <InfoTable rows={[
                          [t.time, selectedEvent.iso || "--"],
                          [t.raw_value, selectedEvent.raw || "--"],
                          [t.sourceFile, selectedEventEvidence?.name || selectedEvent.source || "--"],
                          ...(selectedEvent.sourceId ? [[t.reportEventSourceId, selectedEvent.sourceId] as [string, string]] : []),
                          [t.line, selectedEvent.column == null ? String(selectedEvent.line) : `${selectedEvent.line}:${selectedEvent.column}`],
                          ...(selectedEvent.timeBasis ? [[t.timeline_basis, timelineTimeBasisLabel(selectedEvent.timeBasis, t)] as [string, string]] : []),
                        ]} />
                        {selectedEvent.contextTruncated && <p className="status-note">{t.timeline_context_excerpt}</p>}
                        {selectedEvent.context && <pre className="structured-full-value reporter-timeline-event-context" tabIndex={0}>{selectedEvent.context}</pre>}
                      </section>}
                      <label className="reporter-title-edit">
                        {t.noteTitle}
                        <input value={selectedNote.title} onChange={(event) => onUpdateNote(selectedNote.id, { title: event.target.value })} />
                      </label>
                      <InfoTable rows={[
                        [t.sourceRole, selectedNote.tool],
                        [t.riskLevel, caseRiskLabel(caseNoteRiskLevel(selectedNote), t)],
                        [t.lastUpdated, selectedNote.createdAt],
                        ["Route", selectedNote.route ?? "--"],
                        ["Source URL", selectedNote.sourceUrl ?? "--"],
                        [t.sourceFiles, selectedNote.evidenceFiles?.map((file) => file.name).join(", ") || "--"],
                        [t.timelineEvents, String(selectedNote.timelineEvents?.length ?? 0)],
                        ...(selectedNote.coverage ? [[t.analysisCoverage, analysisCoverageLabel(selectedNote.coverage, t)] as [string, string]] : []),
                        [t.noteContentHash, selectedDigest]
                      ]} />
                      <AutoTextarea
                        className="reporter-note-content"
                        value={selectedNote.markdown || selectedNote.content}
                        onChange={(event) => {
                          const value = event.target.value;
                          onUpdateNote(selectedNote.id, {
                            markdown: value,
                            content: value,
                            summary: limitReportText(value.replace(/\s+/g, " "), 420),
                            contentSha256: undefined
                          });
                        }}
                        aria-label={t.selectedNote}
                      />
                    </>
                  ) : (
                    <div className="empty-state">{t.noNotes}</div>
                  )}
                </div>
              </div>
            )}

            {tab === "report" && (
              <div className="reporter-report-tab">
                <div className="reporter-preview-toolbar">
                  <ASegmentedGroup value={previewMode} selects="single">
                    <ASegmentedButton value="html" onClick={() => setPreviewMode("html")}>{t.previewHtml}</ASegmentedButton>
                    <ASegmentedButton value="markdown" onClick={() => setPreviewMode("markdown")}>{t.previewMarkdown}</ASegmentedButton>
                  </ASegmentedGroup>
                  <AButton variant="outlined" disabled={exportBusy} onClick={() => void runExport("print")}>{t.printReport}</AButton>
                </div>
                {previewMode === "html" ? (
                  html && previewFile?.html === html ? <iframe className="reporter-preview-frame" title={t.reportPreview} src={previewFile.url} sandbox="allow-same-origin" />
                    : presentationStatus()
                ) : (
                  rendered && "result" in rendered && rendered.result.kind === "text"
                    ? <textarea className="reporter-markdown" rows={12} value={rendered.result.text} readOnly aria-label={t.previewMarkdown} />
                    : presentationStatus()
                )}
              </div>
            )}

            {tab === "integrity" && (
              <div className="reporter-integrity-tab">
                <div className="reporter-integrity-grid">
                  <div className="reporter-integrity-box">
                    <PanelTitle title={t.reportIntegrity} />
                    {rendered && "result" in rendered && rendered.result.kind === "integrity"
                      ? <InfoTable rows={rendered.result.rows} /> : presentationStatus()}
                  </div>
                  <div className="reporter-timeline-box" ref={timelineBoxRef}>
                    <div className="reporter-section-head reporter-timeline-filters">
                      <PanelTitle title={t.reportTimeline} />
                      <input type="search" aria-label={t.reportSearchTimeline} placeholder={t.reportSearchTimeline} value={timelineQuery}
                        onChange={event => { setTimelineQuery(event.target.value); updateTimelinePage(0); }} />
                      <ASelect aria-label={t.reportTimelineKind} value={timelineKind} onChange={(kind: TimelineKind) => {
                        setTimelineKind(kind);
                        updateTimelinePage(0);
                      }} options={[
                        { value: "all", label: t.reportTimelineAll }, { value: "event", label: t.reportRecordedEvent },
                        { value: "item", label: t.reportItemAdded },
                      ]} />
                    </div>
                    {(timelineQuery.trim() || timelineKind !== "all") && <p className="status-note" role="status">{timelineRows.length.toLocaleString()}/{timelineEntries.length.toLocaleString()}</p>}
                    <div className="reporter-timeline-list" ref={timelineScrollRef} aria-busy={filteringTimeline} inert={filteringTimeline}>
                      {timelineRows.slice(timelineStart, timelineEnd).map(row => (
                        <button type="button" className={`reporter-timeline-row ${row.risk}`} key={timelineKey(row)} data-timeline-key={timelineKey(row)}
                          aria-label={`${t.reportOpenSourceItem.replace("{name}", () => row.note.title || row.tool)} · ${row.at}${row.event ? ` · ${limitReportText(row.title, 120)}` : ""}`}
                          onClick={() => openTimelineNote(row)}>
                          <span>{row.at}</span>
                          <strong title={row.title}>{row.title}</strong>
                          <em>{row.event ? t.reportRecordedEvent : t.reportItemAdded} · {row.detail || row.tool}</em>
                        </button>
                      ))}
                      {!timelineRows.length && <div className="empty-state">{t.no_matching_entries}</div>}
                    </div>
                    {timelineRows.length > timelinePageSize && <div className="button-row reporter-note-pages">
                      <span role="status">{timelineStart + 1}–{timelineEnd} / {timelineRows.length}</span>
                      <AButton disabled={currentTimelinePage === 0} onClick={() => updateTimelinePage(currentTimelinePage - 1)}>{t.previous}</AButton>
                      <AButton disabled={currentTimelinePage + 1 >= timelinePageCount} onClick={() => updateTimelinePage(currentTimelinePage + 1)}>{t.next}</AButton>
                      <PageJump t={t} page={currentTimelinePage} pageCount={timelinePageCount} scope={timelineRows} onPageChange={updateTimelinePage} />
                    </div>}
                  </div>
                </div>
                <div className="reporter-evidence-box" ref={evidenceRegisterRef} tabIndex={-1} role="region" aria-label={t.evidenceRegister}>
                  {evidenceNote && <AButton variant="text" icon={<ArrowUpOutlined aria-hidden="true" />}
                    onClick={() => { setSourceReturn(null); openSourceNote(evidenceNote.id, undefined, scopedEvidenceFile ? "view-event-source" : "view-sources"); }}>{t.reportBackToSourceItem}</AButton>}
                  <div className="reporter-section-head">
                    <PanelTitle title={t.evidenceRegister} />
                    <input ref={verificationInputRef} className="hidden-file-input" type="file" multiple aria-hidden="true" tabIndex={-1} onChange={handleVerificationInput} />
                    <input ref={verificationDirectoryRef} className="hidden-file-input" type="file" multiple aria-hidden="true" tabIndex={-1} {...directoryInputProps} onChange={handleVerificationInput} />
                    <div className="button-row compact-buttons" aria-busy={verificationBusy}>
                      <AButton variant="outlined" disabled={!registeredSources.length || verificationBusy} onClick={() => verificationInputRef.current?.click()}>{t.verifyEvidence}</AButton>
                      <AButton variant="outlined" disabled={!registeredSources.length || verificationBusy} onClick={() => verificationDirectoryRef.current?.click()}>{t.verifyEvidenceFolder}</AButton>
                    </div>
                    {verificationBusy && <span role="status">{t.verifyingEvidence}</span>}
                  </div>
                  {registeredSources.length ? (
                    <>
                      <div className="reporter-evidence-filters reporter-section-head">
                        <input type="search" aria-label={t.reportFindSources} placeholder={t.reportFindSources}
                          value={evidenceQuery} onChange={event => { setEvidenceQuery(event.target.value); updateEvidencePage(0); }} />
                        {verification && <ASelect aria-label={t.evidenceVerification} value={activeEvidenceStatus}
                          options={[
                            { value: "all", label: t.reportAllVerificationStatuses },
                            ...(["match", "mismatch", "missing", "unverified"] as const).map(value => ({ value, label: verificationStatusLabel(value, t) })),
                          ]}
                          onChange={(value: VerificationFilter) => { setEvidenceStatus(value); updateEvidencePage(0); }} />}
                        {evidenceNote && <AButton className="reporter-evidence-scope" variant="text"
                          aria-label={t.reportClearSourceItem} onClick={() => { setEvidenceNoteId(null); setEvidenceFileScope(undefined); updateEvidencePage(0); }}>
                          {scopedEvidenceFile?.name || evidenceNote.title || evidenceNote.tool} ×
                        </AButton>}
                        {(evidenceQuery.trim() || activeEvidenceStatus !== "all" || evidenceNote) &&
                          <span role="status" className="reporter-evidence-count">{t.evidenceFilteredCount
                            .replace("{count}", String(filteredEvidence.length)).replace("{total}", String(registeredSources.length))}</span>}
                      </div>
                      {filteredEvidence.length > 0 ? (
                        <>
                          <ResponsiveDataTable
                            label={t.evidenceRegister}
                            scrollClassName="reporter-evidence-table"
                            scrollRef={evidenceTableRef}
                            headings={[t.sourceFile, t.sourceBytes, t.sourceHash, t.reportItems,
                              ...(verification ? [t.evidenceComparedFile] : []), t.evidenceVerification]}
                            pagination={{ first: evidenceStart, total: filteredEvidence.length }}
                            rows={filteredEvidence.slice(evidenceStart, evidenceEnd).map(({ file, note, index, check }) => {
                              const noteLabel = note.title || note.tool;
                              return {
                                key: `${note.id}:${index}`,
                                cells: [
                                  <span>{file.name}</span>,
                                  formatBytes(file.size),
                                  <code>{file.sha256 || "--"}</code>,
                                  <AButton className="reporter-source-note" variant="text" title={note.tool}
                                    data-source-index={index}
                                    aria-label={t.reportOpenSourceItem.replace("{name}", () => noteLabel)}
                                    onClick={() => openSourceNote(note.id, index)}>{noteLabel}</AButton>,
                                  ...(verification ? [check?.uploaded?.name ?? "--"] : []),
                                  <span className="reporter-evidence-status" data-status={check?.status}>{verificationStatusLabel(check?.status, t)}</span>
                                ]
                              };
                            })}
                          />
                          {filteredEvidence.length > evidencePageSize && (
                            <div className="button-row reporter-note-pages">
                              <span role="status">{evidenceStart + 1}–{evidenceEnd} / {filteredEvidence.length}</span>
                              <AButton disabled={currentEvidencePage === 0} onClick={() => updateEvidencePage(currentEvidencePage - 1)}>{t.previous}</AButton>
                              <AButton disabled={currentEvidencePage + 1 >= evidencePageCount} onClick={() => updateEvidencePage(currentEvidencePage + 1)}>{t.next}</AButton>
                              <PageJump t={t} page={currentEvidencePage} pageCount={evidencePageCount}
                                scope={filteredEvidence} onPageChange={updateEvidencePage} />
                            </div>
                          )}
                        </>
                      ) : <div className="empty-state">{t.evidenceNoMatches}</div>}
                    </>
                  ) : <div className="empty-state">{t.noSourceFiles}</div>}
                  {verification && <div className="reporter-verification-summary">
                    <span>{t.evidenceVerified}: {verification.matchedCount}</span>
                    <span>{t.evidenceMismatch}: {verification.mismatchCount}</span>
                    <span>{t.evidenceMissing}: {verification.missingCount}</span>
                    {verification.unverifiedCount > 0 && <span>{t.evidenceUnverified}: {verification.unverifiedCount}</span>}
                    {verification.unregisteredCount > 0 && <span>{t.evidenceUnregistered}: {verification.unregisteredCount}</span>}
                  </div>}
                  {verificationError && <div className="empty-state error-state">{verificationError}</div>}
                </div>
              </div>
            )}
          </>
        ) : (
          <div className="empty-state reporter-empty">{t.noNotes}</div>
        )}
    </>
  );
}
