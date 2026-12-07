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
import { EntropyChart } from "../components/EntropyChart";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, InfoTable, PanelTitle, ResponsiveDataTable, ToolFactGrid, ToolPanelHeader } from "../components/ui";
import { analyzerTargetLabel } from "../core/analyzerRouting";
import { describeEvidenceFile } from "../core/evidence/identity";
import { evidenceReaderFromBlob, type EvidenceReader } from "../core/evidence/reader";
import { buildDerivedEvidenceFile, dispatchToolHandoff, subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import type { ToolNavigationOptions } from "../app/useToolNavigation";
import { createManagedTask, useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { appVersion, type ToolId } from "../config/app";
import { clearAnalysisResult, currentWorkspaceAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import {
  buildFirmwareManifest, firmwareManifestObject, materializeFirmwareObject,
  type FirmwareAnalysisSession, type FirmwareObject
} from "../features/firmware/analyzer";
import { FirmwareBytePreview, type FirmwarePreviewTarget } from "../features/firmware/BytePreview";
import type { FirmwareWorkerProgress, FirmwareWorkerRequest } from "../features/firmware/firmware.worker";
import { copy } from "../i18n";
import type { CaseEvidenceFile } from "../models";
import { parseByteOffset } from "../utils/binary";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const MAX_ACTION_BYTES = 256 * 1024 * 1024;
const OBJECTS_PER_PAGE = 40;
type ObjectOrigin = "all" | FirmwareObject["origin"];
type ReturnPosition = {
  trigger: HTMLElement;
  host: HTMLElement | null;
  scrollTop: number;
  directory?: { id: string; filter: string; origin: ObjectOrigin; page: number; scrollTop: number; scrollLeft: number };
};

function firmwareObjectName(source: string, object: FirmwareObject) {
  const locator = object.origin === "signature" ? `0x${object.offset.toString(16).toUpperCase()}` : object.id;
  return `${source}-${locator}.${object.extension || "bin"}`;
}

export function FirmwareAnalyzerTool({
  t,
  active = true,
  setActiveTool
}: {
  t: (typeof copy)["zh"];
  active?: boolean;
  setActiveTool?: (tool: ToolId, options?: ToolNavigationOptions) => void;
}) {
  const english = t.waiting === "Waiting";
  const rt = useToolRuntime("firmware", active, { background: true });
  const [objectTasks] = React.useState(createManagedTask);
  const [session, setSession] = React.useState<FirmwareAnalysisSession | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const [progress, setProgress] = React.useState({ loaded: 0, total: 0, phase: "scan" as "scan" | "resolve" | "recursive" });
  const [filter, setFilter] = React.useState("");
  const [origin, setOrigin] = React.useState<ObjectOrigin>("all");
  const [objectPage, setObjectPage] = React.useState(0);
  const [inspection, setInspection] = React.useState<{ target: FirmwarePreviewTarget; key: number } | null>(null);
  const [sourceContext, setSourceContext] = React.useState<{ offset: number; returnTo: ReturnPosition } | null>(null);
  const [pendingReturn, setPendingReturn] = React.useState<ReturnPosition | null>(null);
  const [busyObjectId, setBusyObjectId] = React.useState("");
  const [objectError, setObjectError] = React.useState("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const readerRef = React.useRef<EvidenceReader | null>(null);
  const returnPosition = React.useRef<ReturnPosition | null>(null);
  const objectControllerRef = React.useRef<AbortController | null>(null);
  const previewRef = React.useRef<HTMLDivElement>(null);
  const focusPreview = React.useRef(false);
  const loading = rt.status === "running";
  const cancelled = rt.status === "cancelled";
  const error = rt.error?.error ?? "";
  useWorkspaceSessionData(Boolean(session || rt.retry));

  React.useEffect(() => () => objectTasks.abortAll(), [active, objectTasks]);

  const resetObjectView = () => {
    objectTasks.abortAll();
    objectControllerRef.current = null;
    returnPosition.current = null;
    focusPreview.current = false;
    setFilter("");
    setOrigin("all");
    setObjectPage(0);
    setInspection(null);
    setSourceContext(null);
    setPendingReturn(null);
    setBusyObjectId("");
    setObjectError("");
  };

  const clear = () => {
    rt.reset();
    readerRef.current = null;
    resetObjectView();
    setSession(null);
    setOpeningFile("");
    clearAnalysisResult("firmware");
    if (inputRef.current) inputRef.current.value = "";
  };

  const publish = React.useCallback((file: File, evidence: CaseEvidenceFile, next: FirmwareAnalysisSession, startedAt: string, completedAt: string) => {
    const analysis = next.analysis;
    publishAnalysisResult("firmware", {
      schemaVersion: "1",
      id: `firmware-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      analyzer: { id: "firmware", version: appVersion },
      source: [{ ...evidence, sha256: analysis.sha256 }],
      run: { startedAt, completedAt, parameters: { chunkSize: analysis.chunkSize, recursive: analysis.recursive, localOnly: true } },
      summary: {
        title: t.firmware_embedded_file_analysis,
        text: english
          ? `${analysis.objects.length} object(s) identified across ${Object.keys(analysis.categories).length} forensic categories.`
          : `识别 ${analysis.objects.length} 个对象，覆盖 ${Object.keys(analysis.categories).length} 类取证结构。`,
        metrics: [
          { label: t.source_sha_256, value: analysis.sha256 },
          { label: t.objects, value: String(analysis.objects.length) },
          { label: t.filesystems, value: String(analysis.categories.Filesystem ?? 0) },
          { label: t.executables, value: String(analysis.categories.Executable ?? 0) }
        ]
      },
      findings: [
        ...analysis.warnings.map((detail) => ({ level: "warn", title: t.firmware_scan_limitation, detail })),
        ...analysis.entropy.filter((block) => block.classification === "very-high").slice(0, 64).map((block) => ({ level: "warn", title: t.very_high_entropy_region, detail: `0x${block.offset.toString(16).toUpperCase()} - 0x${block.endOffset.toString(16).toUpperCase()} · ${block.entropy.toFixed(4)} bits/byte` }))
      ],
      indicators: [],
      artifacts: analysis.objects.slice(0, 5000).map(object => ({
        id: object.id, label: object.label, kind: "embedded-file",
        offset: object.origin === "signature" ? object.offset : undefined,
        path: object.virtualPath, entryNumber: object.entryNumber,
        size: object.size, sha256: object.sha256, mime: object.mime, extension: object.extension,
        parentId: object.parentId, depth: object.depth, confidence: object.confidence
      })),
      timeline: [],
      coverage: { status: "structural" },
      limitations: [
        ...(analysis.objects.some((object) => object.extent === "heuristic" || object.extent === "unknown") ? [{ code: "FIRMWARE_BOUNDARY_CONFIDENCE", detail: t.heuristic_unresolved_carve_boundaries_require_independent_verification }] : []),
        ...(analysis.warnings.some((warning) => warning.includes("recursive expansion")) ? [{ code: "FIRMWARE_RECURSION_BUDGET", detail: t.recursive_container_expansion_is_budgeted_remaining_carved_containers_can_be_sent_to_their_analyzers_individually }] : [])
      ],
      data: { counts: analysis.counts, categories: analysis.categories, architectures: analysis.architectures, interestingPaths: analysis.interestingPaths, timings: analysis.timings, manifestSchema: "forensicspp.firmware-manifest/v1" }
    }, [file]);
  }, [english, t]);

  const handleFile = async (file?: File, derived?: CaseEvidenceFile) => {
    if (!file || !active) return;
    rt.cancel();
    setOpeningFile(file.name);
    setProgress({ loaded: 0, total: 0, phase: "scan" });
    let reqId = 0;
    const startedAt = new Date().toISOString();
    try {
      const next = await rt.run(
        async ({ signal, requestId }) => {
          reqId = requestId;
          if (!file.size) throw new Error(t.emptyAnalysisInput);
          return runWorkerTask<FirmwareWorkerRequest, FirmwareAnalysisSession, FirmwareWorkerProgress>({
            createWorker: () => new Worker(new URL("../features/firmware/firmware.worker.ts", import.meta.url), { type: "module" }),
            request: { file },
            signal,
            timeoutMs: 15 * 60_000,
            onProgress: ({ loaded, total, phase }) => {
              rt.commit(reqId, () => setProgress({ loaded, total, phase }));
            }
          });
        },
        { stage: "firmware scan", recovery: file.size ? "retry" : "reset", retry: () => void handleFile(file, derived) }
      );
      rt.commit(reqId, () => {
        resetObjectView();
        readerRef.current = evidenceReaderFromBlob(file);
        setSession(next);
        publish(file, derived ?? describeEvidenceFile(file), next, startedAt, new Date().toISOString());
        const first = next.analysis.objects[0];
        setInspection({ key: 0, target: first ? { kind: "object", object: first } : { kind: "source", offset: 0 } });
      });
    } catch {
      // rt.error already carries ToolErrorInfo; UI renders rt.error?.error
    }
  };

  const handleFileRef = React.useRef(handleFile);
  handleFileRef.current = handleFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("firmware");
      if (handoff) {
        const derived = handoff.lineage ? buildDerivedEvidenceFile(handoff, handoff.file) : undefined;
        void handleFileRef.current(handoff.file, derived);
      }
    };
    consume();
    return subscribeToolHandoff("firmware", consume);
  }, [active]);

  const target = inspection?.target;
  const selected = target?.kind === "object" ? target.object : null;
  const objectLabels = React.useMemo(() => ({
    extent: { exact: t.firmwareExtentExact, structural: t.firmwareExtentStructural, heuristic: t.firmwareExtentHeuristic,
      repaired: t.firmwareExtentRepaired, unknown: t.unknown },
    confidence: { low: t.firmwareConfidenceLow, medium: t.firmwareConfidenceMedium, high: t.firmwareConfidenceHigh },
  }), [t]);
  const indexedObjects = React.useMemo(() => (session?.analysis.objects ?? []).map(object => ({
    object,
    text: [object.label, object.virtualPath, object.architecture, object.sha256, object.analyzer, object.extension, object.extent,
      objectLabels.extent[object.extent], objectLabels.confidence[object.confidence],
      object.origin === "signature" ? `0x${object.offset.toString(16)}` : undefined].join(" ").normalize("NFKC").toLowerCase(),
  })), [objectLabels, session]);
  const visibleObjects = React.useMemo(() => {
    const q = filter.normalize("NFKC").trim().toLowerCase();
    const offset = q.startsWith("0x") ? parseByteOffset(q, Number.MAX_SAFE_INTEGER) : null;
    return indexedObjects.flatMap(({ object, text }) => {
      if (origin !== "all" && object.origin !== origin) return [];
      const matches = offset === null ? text.includes(q)
        : object.origin === "signature" && (object.offset === offset || (object.offset < offset && offset < object.endOffset));
      return matches ? [object] : [];
    });
  }, [filter, indexedObjects, origin]);

  const objectPages = Math.max(1, Math.ceil(visibleObjects.length / OBJECTS_PER_PAGE));
  const currentObjectPage = Math.min(objectPage, objectPages - 1);
  const objectStart = currentObjectPage * OBJECTS_PER_PAGE;
  const { viewport: objectList, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentObjectPage, pageSize: OBJECTS_PER_PAGE, rows: visibleObjects, selector: "[data-firmware-object]", onPageChange: setObjectPage,
  });
  const originLabels = { all: t.firmwareAllOrigins, signature: t.firmwareSignatureOrigin,
    "archive-entry": t.firmwareArchiveOrigin, decompressed: t.firmwareDecompressedOrigin };

  const inspect = (next: FirmwarePreviewTarget, trigger: HTMLElement) => {
    const host = trigger.closest<HTMLElement>(".tool-body");
    returnPosition.current = {
      trigger, host, scrollTop: host?.scrollTop ?? 0,
      ...(next.kind === "object" ? { directory: { id: next.object.id, filter, origin, page: currentObjectPage,
        scrollTop: objectList.current?.scrollTop ?? 0, scrollLeft: objectList.current?.scrollLeft ?? 0 } } : {}),
    };
    focusPreview.current = true;
    setSourceContext(null);
    setInspection(previous => ({ target: next, key: (previous?.key ?? 0) + 1 }));
  };

  const openSourceContext = (offset: number, trigger: HTMLElement) => {
    const host = trigger.closest<HTMLElement>(".tool-body");
    focusPreview.current = true;
    setSourceContext({ offset, returnTo: { trigger, host, scrollTop: host?.scrollTop ?? 0 } });
  };

  React.useLayoutEffect(() => {
    if (!focusPreview.current) return;
    focusPreview.current = false;
    previewRef.current?.focus({ preventScroll: true });
    previewRef.current?.scrollIntoView({ block: "start", behavior: "instant" });
  }, [inspection, sourceContext]);
  const returnToSelection = () => {
    if (sourceContext) {
      setPendingReturn(sourceContext.returnTo);
      setSourceContext(null);
      return;
    }
    const position = returnPosition.current;
    if (!position) return;
    if (position.directory) {
      setFilter(position.directory.filter);
      setOrigin(position.directory.origin);
      setObjectPage(position.directory.page);
    }
    setPendingReturn(position);
  };
  React.useLayoutEffect(() => {
    if (!pendingReturn) return;
    const { directory, host, scrollTop, trigger } = pendingReturn;
    const button = directory ? objectList.current?.querySelector<HTMLElement>(`[data-firmware-object="${CSS.escape(directory.id)}"]`) : trigger;
    if (directory) objectList.current?.scrollTo({ top: directory.scrollTop, left: directory.scrollLeft, behavior: "instant" });
    host?.scrollTo({ top: scrollTop, behavior: "instant" });
    button?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    button?.focus({ preventScroll: true });
    setPendingReturn(null);
  }, [objectList, pendingReturn]);

  const materialize = React.useCallback(async (object: FirmwareObject) => {
    const reader = readerRef.current;
    if (!session || !reader || objectControllerRef.current || object.size <= 0 || object.size > MAX_ACTION_BYTES) return null;
    const controller = objectTasks.register();
    objectControllerRef.current = controller;
    const sourceResult = currentWorkspaceAnalysisResult("firmware");
    setBusyObjectId(object.id);
    setObjectError("");
    try {
      const bytes = await materializeFirmwareObject(reader, session, object, controller.signal);
      if (controller.signal.aborted || readerRef.current !== reader) return null;
      if (!bytes) {
        setObjectError(t.firmware_preview_unavailable);
        return null;
      }
      return { bytes, filename: firmwareObjectName(session.analysis.name, object), sourceResult };
    } catch (caught) {
      if (!controller.signal.aborted && readerRef.current === reader) {
        setObjectError(caught instanceof Error ? caught.message : String(caught));
      }
      return null;
    } finally {
      objectTasks.release(controller);
      if (objectControllerRef.current === controller) {
        objectControllerRef.current = null;
        setBusyObjectId("");
      }
    }
  }, [session, objectTasks, t.firmware_preview_unavailable]);

  const downloadObject = React.useCallback(async (object: FirmwareObject) => {
    const result = await materialize(object);
    if (!result) return;
    downloadBlob(result.filename, new Blob([result.bytes.slice()], { type: object.mime || "application/octet-stream" }));
  }, [materialize]);

  const analyzeObject = React.useCallback(async (object: FirmwareObject, sourceTrigger: HTMLElement) => {
    if (!setActiveTool) return;
    const result = await materialize(object);
    if (!result) return;
    const { bytes, filename, sourceResult } = result;
    const sourceEvidenceId = sourceResult?.source[0]?.id;
    dispatchToolHandoff({
      sourceTool: "firmware",
      targetTool: object.analyzer,
      label: `${object.label} · ${object.virtualPath}`,
      file: new File([bytes.slice()], filename, { type: object.mime || "application/octet-stream" }),
      lineage: sourceEvidenceId ? {
        sourceEvidenceId, sourceRunId: sourceResult?.run.runId, sourceResultId: sourceResult?.id,
        artifactId: object.id, artifactType: "embedded-file", artifactLabel: object.label
      } : undefined
    });
    setActiveTool(object.analyzer, { sourceTrigger });
  }, [materialize, setActiveTool]);

  const exportManifest = React.useCallback(() => {
    if (!session) return;
    const manifest = JSON.stringify(buildFirmwareManifest(session.analysis), null, 2);
    downloadBlob(`${session.analysis.name}.firmware-manifest.json`, new Blob([manifest], { type: "application/json" }));
  }, [session]);

  const objectActions = (object: FirmwareObject) => {
    const disabled = object.size <= 0 || object.size > MAX_ACTION_BYTES || Boolean(busyObjectId) ||
      (object.origin !== "signature" && !session?.retained.has(object.id));
    return <div className="button-row compact-buttons">
      <AButton variant="text" disabled={disabled} onClick={event => { event.stopPropagation(); void downloadObject(object); }}>{t.extract}</AButton>
      <AButton variant="text" disabled={disabled || !setActiveTool} onClick={event => { event.stopPropagation(); void analyzeObject(object, event.currentTarget); }}>
        {t.analyze} → {analyzerTargetLabel(object.analyzer, english)}
      </AButton>
    </div>;
  };

  const phaseLabel = progress.phase === "scan"
    ? (t.scanning_signatures_entropy_sha_256)
    : progress.phase === "resolve"
      ? (t.resolving_object_boundaries)
      : (t.recursive_container_analysis);
  const progressPercent = progress.total ? Math.min(100, progress.loaded / progress.total * 100) : undefined;
  const progressLabel = progressPercent === undefined ? phaseLabel : `${phaseLabel} · ${progressPercent.toFixed(1)}%`;

  return (
    <div className="tool-grid firmware-workbench">
      <div className="tool-panel wide-panel firmware-source-panel">
        <PanelTitle title={t.firmware} />
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".bin,.img,.rom,.fw,.trx,.chk,.ubi,.ubifs,.squashfs,.jffs2,.tar,.gz,.zip,.apk,*/*" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleFile(file); }} />
        <button type="button" className="desktop-drop-zone" onClick={() => inputRef.current?.click()} onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
          const file = takeToolDropFiles(event)?.[0];
          if (file) void handleFile(file);
        }}>
          <strong>{session?.analysis.name ?? (t.open_firmware_raw_image)}</strong>
          <span>{session ? `${formatBytes(session.analysis.size)} · SHA-256 ${session.analysis.sha256.slice(0, 16)}…` : (t.streaming_signature_scan_boundary_resolution_entropy_map_recursive_container_expansion_and_analyzer_handoff)}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="outlined" disabled={!session} onClick={exportManifest}>{t.export_manifest}</AButton>
          <AButton variant="text" disabled={!session && !loading && !error && !cancelled} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress percent={progressPercent} label={phaseLabel} />}
        <FileOpenFeedback fileName={openingFile} currentName={session?.analysis.name} loading={loading} cancelled={cancelled} error={error}
          progress={progressLabel} onCancel={rt.cancel} onRetry={rt.retry} t={t} />
      </div>

      {session && <>
        <div className="tool-panel wide-panel">
          <ToolPanelHeader title={t.firmware_triage} subtitle={`${session.analysis.objects.length}${session.analysis.truncated ? "+" : ""} ${t.objects_2}`} />
          <ToolFactGrid copyLabel={t.copy} items={[
            { label: "SHA-256", value: session.analysis.sha256.slice(0, 24) + "…", copyValue: session.analysis.sha256 },
            { label: t.filesystems, value: String(session.analysis.categories.Filesystem ?? 0) },
            { label: t.executables, value: String(session.analysis.categories.Executable ?? 0) },
            { label: t.containers, value: String(session.analysis.categories.Container ?? 0) },
            { label: t.databases, value: String(session.analysis.categories.Database ?? 0) },
            { label: t.recursive, value: session.analysis.recursive ? (t.automatic) : (t.selective) }
          ]} />
          <InfoTable rows={[
            [t.architectures, Object.entries(session.analysis.architectures).map(([key, value]) => `${key}: ${value}`).join(" · ") || "--"],
            [t.categories, Object.entries(session.analysis.categories).map(([key, value]) => `${key}: ${value}`).join(" · ") || "--"],
            [t.chunk_size, formatBytes(session.analysis.chunkSize)],
            [t.scan_time, `${(session.analysis.timings.scanMs / 1000).toFixed(2)} s`],
            [t.resolve_time, `${(session.analysis.timings.resolveMs / 1000).toFixed(2)} s`],
            [t.recursive_time, `${(session.analysis.timings.recursiveMs / 1000).toFixed(2)} s`],
            [t.total_time, `${(session.analysis.timings.totalMs / 1000).toFixed(2)} s`],
            [t.interesting_paths, String(session.analysis.interestingPaths.length)]
          ]} />
          {session.analysis.warnings.map((warning, index) => <WarningNotice text={warning} key={`${warning}-${index}`} />)}
          {session.analysis.interestingPaths.length > 0 && <details className="firmware-interesting"><summary>{english ? `Interesting expanded paths (${session.analysis.interestingPaths.length})` : `关注的展开路径 (${session.analysis.interestingPaths.length})`}</summary><pre>{session.analysis.interestingPaths.join("\n")}</pre></details>}
        </div>

        <div className="tool-panel wide-panel firmware-entropy-panel">
          <ToolPanelHeader title={t.entropy_map} subtitle={t.click_a_block_to_preview_its_bytes}
            actions={<AButton variant="outlined" onClick={event => inspect({ kind: "source", offset: 0 }, event.currentTarget)}>{t.firmwareBrowseSource}</AButton>} />
          <EntropyChart blocks={session.analysis.entropy} label={t.firmware_entropy_map} t={t}
            selectedOffset={target?.kind === "source" ? target.offset : undefined}
            onSelect={(offset, trigger) => inspect({ kind: "source", offset }, trigger)} />
        </div>

        <div className="tool-panel wide-panel firmware-object-panel">
          <ToolPanelHeader title={t.embedded_objects} subtitle={`${visibleObjects.length.toLocaleString()} / ${session.analysis.objects.length.toLocaleString()} · ${t.offsets_are_source_relative_for_signature_hits_expanded_entries_use_virtual_paths}`}
            actions={<AButton variant="outlined" disabled={!visibleObjects.length} onClick={() => downloadJsonFile("firmware-filtered-objects.json", {
              source: session.analysis.name, sha256: session.analysis.sha256, truncated: session.analysis.truncated,
              objects: visibleObjects.map(firmwareManifestObject)
            })}>{t.exportJson}</AButton>} />
          <div className="firmware-object-filters">
            <input className="text-input" type="search" value={filter} onChange={event => { setFilter(event.currentTarget.value); setObjectPage(0); }}
              aria-label={t.firmwareObjectSearch} placeholder={t.firmwareObjectSearchPlaceholder} aria-keyshortcuts="ArrowDown Enter"
              onKeyDown={event => {
                if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229 || event.repeat
                  || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
                const first = objectList.current?.querySelector<HTMLButtonElement>("[data-firmware-object]");
                if (!first) return;
                if (event.key === "ArrowDown") {
                  event.preventDefault();
                  first.focus();
                } else if (event.key === "Enter" && visibleObjects.length === 1) {
                  event.preventDefault();
                  inspect({ kind: "object", object: visibleObjects[0] }, first);
                }
              }} />
            <select className="text-input" aria-label={t.firmwareObjectOrigin} value={origin}
              onChange={event => { setOrigin(event.currentTarget.value as ObjectOrigin); setObjectPage(0); }}>
              {(Object.keys(originLabels) as ObjectOrigin[]).map(value => <option key={value} value={value}>{originLabels[value]}</option>)}
            </select>
          </div>
          {objectError && <ErrorNotice message={objectError} />}
          {visibleObjects.length ? <PagedResults t={t} label={t.embedded_objects} page={currentObjectPage} pageSize={OBJECTS_PER_PAGE}
            total={visibleObjects.length} scope={visibleObjects} onPageChange={setObjectPage} className="firmware-object-pager">
            <ResponsiveDataTable label={t.embedded_objects} scrollClassName="firmware-object-scroll" scrollRef={objectList}
              headings={[t.object, t.offset_path, t.fileSize, t.boundary, t.identifyConfidence, t.architecture, "SHA-256", t.commandGroupActions]}
              pagination={{ first: objectStart, total: visibleObjects.length }}
              rows={visibleObjects.slice(objectStart, objectStart + OBJECTS_PER_PAGE).map((object, index) => ({
                key: object.id, selected: selected?.id === object.id,
                cells: [
                  <div className="firmware-object-title">
                    <AButton variant="text" title={object.virtualPath} data-firmware-object={object.id}
                      aria-label={`${object.label} · ${object.virtualPath}`} aria-pressed={selected?.id === object.id}
                      aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, objectStart + index)}
                      onClick={event => inspect({ kind: "object", object }, event.currentTarget)}>{object.label}</AButton>
                    <small>{originLabels[object.origin]}</small>
                  </div>,
                  object.origin === "signature" ? `0x${object.offset.toString(16).toUpperCase()}` : object.virtualPath,
                  formatBytes(object.size), <span title={object.detail}>{objectLabels.extent[object.extent]}</span>, objectLabels.confidence[object.confidence],
                  object.architecture || "--", <span title={object.sha256}>{object.sha256 ? object.sha256.slice(0, 14) + "…" : "--"}</span>,
                  objectActions(object),
                ],
              }))} />
          </PagedResults> : <div className="empty-state" role="status">{t.no_matching_entries}</div>}
        </div>

        <div className="tool-panel wide-panel firmware-preview-panel" ref={previewRef} tabIndex={-1} onKeyDown={event => {
          if (event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
            || (!sourceContext && !returnPosition.current)) return;
          const control = event.target;
          if (control instanceof HTMLElement && (control.isContentEditable || control.closest("input, textarea, select"))) return;
          event.preventDefault();
          event.stopPropagation();
          returnToSelection();
        }}>
          <ToolPanelHeader title={t.hex_context}
            subtitle={sourceContext ? session.analysis.name : selected?.virtualPath ?? session.analysis.name}
            actions={<>
              {(sourceContext || returnPosition.current) && <AButton variant="text" className="firmware-preview-return" aria-keyshortcuts="Escape" onClick={returnToSelection}>
                {sourceContext ? t.firmwareBackToObject : returnPosition.current?.directory ? t.backToResultRow : t.firmwareBackToMap}
              </AButton>}
              {selected && !sourceContext && objectActions(selected)}
            </>} />
          {inspection && readerRef.current && <div className="firmware-byte-scope" hidden={Boolean(sourceContext)}>
            <FirmwareBytePreview key={inspection.key} reader={readerRef.current}
              session={session} target={inspection.target} active={active} t={t}
              sourceAction={selected?.origin === "signature" ? { label: t.firmwareViewInSource, onOpen: openSourceContext } : undefined} />
          </div>}
          {sourceContext && readerRef.current && <div className="firmware-byte-scope">
            <FirmwareBytePreview reader={readerRef.current} session={session} target={{ kind: "source", offset: sourceContext.offset }} active={active} t={t} />
          </div>}
          {selected && !sourceContext && <InfoTable rows={[
            [t.object, selected.label],
            [t.virtual_path, selected.virtualPath],
            [t.analyzer, analyzerTargetLabel(selected.analyzer, english)],
            [t.boundary_evidence, selected.detail]
          ]} />}
        </div>
      </>}
    </div>
  );
}
