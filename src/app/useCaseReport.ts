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
import { getToolTitle as resolveToolTitle, tools } from "../config/app";
import type { ToolDefinition, ToolId } from "../config/app";
import { copy } from "../i18n";
import { useStoredState } from "../utils/storage";
import { compactReportText, defaultCaseReportMeta, isBooleanValue, isCaseReportMetaValue, isStringValue } from "../utils/appGuards";
import type { CaseNote, CaseReportMeta, Lang } from "../models";
import { fingerprintEvidenceFile, fingerprintEvidenceFiles, rememberedEvidenceFiles } from "../features/reporter/evidence";
import { rememberedTimelineEvents } from "../features/reporter/timeline";
import { currentWorkspaceAnalysisResult, currentAnalysisSourceFiles, subscribeAnalysisResult } from "../features/analysis/resultStore";
import { analysisResultText, envelopeReportMarkdown } from "../features/analysis/result";
import { MAX_CASE_NOTES } from "../features/reporter/caseLimits";
import { recoverStoredCaseNotes } from "../features/reporter/importer";
import { toolToShareUrl } from "../core/routeAdapter";

function getToolTitle(tool: ToolDefinition, lang: Lang) {
  return resolveToolTitle(tool, lang, copy[lang]);
}

export function useCaseReport({
  activeTool,
  active,
  lang,
  setReporterOpen,
  setToolLinkMessage,
}: {
  activeTool: ToolId;
  active: ToolDefinition;
  lang: Lang;
  setReporterOpen: React.Dispatch<React.SetStateAction<boolean>>;
  setToolLinkMessage: React.Dispatch<React.SetStateAction<string>>;
}) {
  const t = copy[lang];
  const [reportAddBusy, setReportAddBusy] = React.useState(false);
  const reportAddAbortRef = React.useRef<AbortController | null>(null);
  const [storedNotes, setStoredCaseNotes, notesHydrated] = useStoredState<unknown[]>("report.notes", [], Array.isArray);
  const { notes: caseNotes, unreadable } = React.useMemo(() => recoverStoredCaseNotes(storedNotes), [storedNotes]);
  const notesRef = React.useRef(caseNotes);
  const unreadableRef = React.useRef(unreadable);
  React.useLayoutEffect(() => {
    notesRef.current = caseNotes;
    unreadableRef.current = unreadable;
  }, [caseNotes, unreadable]);
  const setCaseNotes = React.useCallback<React.Dispatch<React.SetStateAction<CaseNote[]>>>((update) => {
    const next = typeof update === "function" ? update(notesRef.current) : update;
    notesRef.current = next;
    if (typeof update !== "function") unreadableRef.current = [];
    setStoredCaseNotes(unreadableRef.current.length ? [...next, ...unreadableRef.current] : next);
  }, [setStoredCaseNotes]);
  const [caseReportMeta, setCaseReportMeta] = useStoredState<CaseReportMeta>("report.meta", defaultCaseReportMeta(), isCaseReportMetaValue);
  const [defaultExportFormat, setDefaultExportFormat] = useStoredState("app.defaultExportFormat", "md", isStringValue);
  const [autoSaveEvidence, setAutoSaveEvidence] = useStoredState("app.autoSaveEvidence", false, isBooleanValue);
  const capacityMessage = t.reportCapacityReached.replace("{limit}", String(MAX_CASE_NOTES));
  const appendNote = React.useCallback((note: CaseNote) => {
    if (note.analysisResultId && notesRef.current.some((existing) => existing.analysisResultId === note.analysisResultId)) return;
    if (notesRef.current.length >= MAX_CASE_NOTES) {
      setToolLinkMessage(capacityMessage);
      return;
    }
    setCaseNotes((current) => [note, ...current]);
  }, [capacityMessage, setCaseNotes, setToolLinkMessage]);
  React.useEffect(() => () => {
    reportAddAbortRef.current?.abort();
  }, []);

  const addCurrentToolToReport = async () => {
    if (reportAddBusy) return;
    if (!notesHydrated) {
      setToolLinkMessage(t.reportNotesLoading);
      return;
    }
    if (activeTool === "home") {
      setReporterOpen(true);
      return;
    }
    const toolView = Array.from(document.querySelectorAll<HTMLElement>(".tool-retained-view"))
      .find((element) => element.dataset.toolId === activeTool);
    const structuredResult = currentWorkspaceAnalysisResult(activeTool);
    if ((structuredResult && notesRef.current.some((note) => note.analysisResultId === structuredResult.id)) ||
      notesRef.current.length >= MAX_CASE_NOTES) {
      setReporterOpen(true);
      return;
    }
    const structuredContent = structuredResult ? compactReportText(analysisResultText(structuredResult, t)) : "";
    const domContent = compactReportText(toolView?.innerText || toolView?.textContent || "");
    const content = structuredContent || domContent;
    const hasFilledControl = Boolean(toolView && Array.from(toolView.querySelectorAll<HTMLInputElement | HTMLTextAreaElement>(
      'input:not([type="file"]), textarea'
    )).some((control) => control.value.trim()));
    const hasLoadedFile = Boolean(toolView && Array.from(toolView.querySelectorAll<HTMLInputElement>('input[type="file"]'))
      .some((control) => Boolean(control.files?.length)));
    const hasRenderedOutput = Boolean(toolView && Array.from(toolView.querySelectorAll<HTMLElement>(
      "table tbody tr, pre, code, img, .tool-result, .result-panel, [data-report-output]"
    )).some((element) => {
      const rect = element.getBoundingClientRect();
      return !element.hidden && rect.width > 0 && rect.height > 0 && (element.textContent?.trim() || element.tagName === "IMG");
    }));
    if (!content || (!structuredResult && !hasFilledControl && !hasLoadedFile && !hasRenderedOutput)) {
      setReporterOpen(true);
      return;
    }
    setReportAddBusy(true);
    reportAddAbortRef.current?.abort();
    const controller = new AbortController();
    reportAddAbortRef.current = controller;
    const timelineEvents = structuredResult?.timeline ?? (toolView ? rememberedTimelineEvents(toolView) : []);
    try {
      const options = { signal: controller.signal };
      const evidenceFiles = [];
      if (structuredResult) {
        const files = currentAnalysisSourceFiles(activeTool, structuredResult);
        for (const [index, source] of structuredResult.source.entries()) {
          const file = files[index];
          const sha256 = source.sha256 || (file ? (await fingerprintEvidenceFile(file, options)).sha256 : undefined);
          evidenceFiles.push({ ...source, ...(sha256 ? { sha256 } : {}) });
        }
      } else if (toolView) {
        const selectedFiles = Array.from(toolView.querySelectorAll<HTMLInputElement>('input[type="file"]'))
          .flatMap((input) => Array.from(input.files ?? []));
        evidenceFiles.push(...await fingerprintEvidenceFiles([...selectedFiles, ...rememberedEvidenceFiles(toolView)], options));
      }
      if (controller.signal.aborted) return;
      const createdAt = new Date().toISOString();
      const note: CaseNote = {
        id: `${activeTool}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        tool: getToolTitle(active, lang),
        title: structuredResult?.summary.title || `${getToolTitle(active, lang)} · ${createdAt.slice(0, 10)}`,
        content,
        summary: structuredResult?.summary.text || content.replace(/\s+/g, " ").slice(0, 420),
        markdown: structuredResult
          ? envelopeReportMarkdown(structuredResult, t)
          : ["```text", content, "```"].join("\n"),
        description: t[active.desc],
        route: `#${activeTool}`,
        sourceUrl: window.location.href,
        ...(structuredResult?.run.runId ? { analysisRunId: structuredResult.run.runId } : {}),
        ...(structuredResult ? { analysisResultId: structuredResult.id } : {}),
        ...(structuredResult?.coverage ? { coverage: structuredResult.coverage } : {}),
        ...(structuredResult?.limitations.length ? { limitations: structuredResult.limitations } : {}),
        ...(evidenceFiles.length ? { evidenceFiles } : {}),
        ...(timelineEvents.length ? { timelineEvents } : {}),
        ...(structuredResult?.findings.length ? { findings: structuredResult.findings } : {}),
        ...(structuredResult?.indicators.length ? { indicators: structuredResult.indicators } : {}),
        ...(structuredResult?.artifacts.length ? { artifacts: structuredResult.artifacts } : {}),
        createdAt
      };
      appendNote(note);
      setReporterOpen(true);
    } catch (caught) {
      if (!(caught instanceof DOMException && caught.name === "AbortError")) {
        setToolLinkMessage(t.reportAddFailed);
      }
    } finally {
      if (reportAddAbortRef.current === controller) {
        reportAddAbortRef.current = null;
        setReportAddBusy(false);
      }
    }
  };

  const updateCaseNote = (id: string, patch: Partial<CaseNote>) => {
    setCaseNotes((current) => current.map((note) => note.id === id ? { ...note, ...patch } : note));
  };
  const deleteCaseNote = (id: string) => {
    setCaseNotes((current) => current.filter((note) => note.id !== id));
  };
  const cancelReportAdd = () => {
    reportAddAbortRef.current?.abort();
    reportAddAbortRef.current = null;
    setReportAddBusy(false);
  };
  const clearCaseNotes = () => {
    cancelReportAdd();
    setCaseNotes([]);
  };
  React.useEffect(() => {
    if (!autoSaveEvidence || !notesHydrated) return;
    const unsubscribe = subscribeAnalysisResult("*", (resultToolId, origin) => {
      if (origin !== "workspace") return;
      const result = currentWorkspaceAnalysisResult(resultToolId);
      const runId = result?.run.runId;
      if (!result || !runId || notesRef.current.some((note) => note.analysisResultId === result.id)) return;
      const resultTool = tools.find((tool) => tool.id === resultToolId);
      if (!resultTool) return;
      const createdAt = new Date().toISOString();
      const note: CaseNote = {
        id: `${resultToolId}-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
        tool: getToolTitle(resultTool, lang),
        title: result.summary.title,
        content: analysisResultText(result, t),
        summary: result.summary.text,
        markdown: envelopeReportMarkdown(result, t),
        description: t[resultTool.desc],
        route: `#${resultToolId}`,
        sourceUrl: toolToShareUrl(resultToolId, window.location.origin),
        analysisRunId: runId,
        analysisResultId: result.id,
        ...(result.coverage ? { coverage: result.coverage } : {}),
        ...(result.limitations.length ? { limitations: result.limitations } : {}),
        ...(result.source.length ? { evidenceFiles: result.source.map((file) => ({ ...file })) } : {}),
        ...(result.timeline.length ? { timelineEvents: result.timeline } : {}),
        ...(result.findings.length ? { findings: result.findings } : {}),
        ...(result.indicators.length ? { indicators: result.indicators } : {}),
        ...(result.artifacts.length ? { artifacts: result.artifacts } : {}),
        createdAt
      };
      appendNote(note);
    });
    return unsubscribe;
  }, [appendNote, autoSaveEvidence, lang, notesHydrated, t]);

  return {
    reportAddBusy,
    cancelReportAdd,
    caseNotes,
    unreadableCaseNoteCount: unreadable.length,
    setCaseNotes,
    caseReportMeta,
    setCaseReportMeta,
    defaultExportFormat,
    setDefaultExportFormat,
    autoSaveEvidence,
    setAutoSaveEvidence,
    addCurrentToolToReport,
    updateCaseNote,
    deleteCaseNote,
    clearCaseNotes,
  };
}
