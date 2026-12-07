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
import { ErrorNotice, FileOpenFeedback, FindingCard } from "../components/AnalysisNotice";
import { localizeAnalysisText, sortFindings } from "../core/analysisPresentation";
import React from "react";
import { EntropyChart } from "../components/EntropyChart";
import { EntropyDetails } from "../features/entropy/EntropyDetails";
import { BinaryStringsResults } from "../features/strings/BinaryStringsResults";
import type { BinaryStringsResult } from "../features/strings/binaryStrings";
import { YaraResults } from "../features/yara/YaraResults";
import { YaraBatchPanel } from "../features/yara/YaraBatchPanel";
import { MAX_YARA_SAMPLE_BYTES } from "../features/yara/analyzer";
import type { YaraWorkerRequest } from "../features/yara/yara.worker";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { AButton, AInputNumber, ALinearProgress, ASegmentedButton, ASegmentedGroup, InfoTable, PanelTitle, ResponsiveDataTable } from "../components/ui";
import { copy } from "../i18n";
import type { CaseEvidenceFile, EntropyAnalysis, FileAnalysis, FileEmbeddedSignature, YaraScanResult } from "../models";
import { analyzerForArtifact, analyzerTargetLabel } from "../core/analyzerRouting";
import { useToolRuntime, type ToolRuntimeRunTask } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { useToolWorkspace } from "../utils/useToolWorkspace";
import { evidenceReaderFromBlob, readEvidenceFully } from "../core/evidence/reader";
import { describeEvidenceFile } from "../core/evidence/identity";
import { clearAnalysisResult, currentWorkspaceAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { appVersion, type ToolId } from "../config/app";
import { runWorkerTask } from "../utils/workerTask";
import type { BinaryWorkerRequest, BinaryWorkerResult } from "../features/file/file.worker";
import type { StringsWorkerRequest } from "../workers/strings.worker";
import { isBinaryWorkspace, MAX_BINARY_BYTES, MAX_PERSISTED_BINARY_BYTES, persistableBinaryAnalysis, type BinaryWorkspace } from "../features/file/binaryWorkspace";
import { BinaryRangeExport } from "../features/file/BinaryRangeExport";
import { findHexMatchInBytes, type HexMatch, type HexSearchDirection } from "../features/file/hexSearch";
import { INSTANT_HEX_SEARCH_BYTES, searchLoadedBytes } from "../features/file/searchLoadedBytes";
import { buildDerivedEvidenceFile, dispatchToolHandoff, subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import type { ToolNavigationOptions } from "../app/useToolNavigation";
import { useStoredState } from "../utils/storage";
import { takeToolDropFiles } from "../utils/droppedFiles";

type HexRow = { offset: number; hex: string; ascii: string };
type HexSearchOutcome = (HexMatch & { direction: HexSearchDirection }) | "missing" | "cancelled";
const DEFAULT_HEX_VIEW_LENGTH = 512;
const DEFAULT_ENTROPY_BLOCK_BYTES = 1024;
const MIN_ENTROPY_BLOCK_BYTES = 64;
const MAX_ENTROPY_BLOCK_BYTES = 1024 * 1024;

function normalizeEntropyBlockSize(value: number | null) {
  return value !== null && Number.isSafeInteger(value)
    ? Math.min(MAX_ENTROPY_BLOCK_BYTES, Math.max(MIN_ENTROPY_BLOCK_BYTES, value))
    : DEFAULT_ENTROPY_BLOCK_BYTES;
}

function highlightedBytes(text: string, start: number, end: number) {
  return <>{text.slice(0, start)}<mark className="binary-hex-match">{text.slice(start, end)}</mark>{text.slice(end)}</>;
}

function embeddedArtifactId(payload: FileEmbeddedSignature, index: number) {
  return `embedded-${index}-${payload.offset}`;
}

function embeddedSourceOffset(payload: FileEmbeddedSignature) {
  if (payload.sourceOffset !== undefined) return payload.sourceOffset;
  return payload.origin && payload.origin !== "signature" ? null : payload.offset;
}

function embeddedLocation(payload: FileEmbeddedSignature) {
  const offset = embeddedSourceOffset(payload);
  return offset === null ? payload.virtualPath ?? "--" : `0x${offset.toString(16).toUpperCase()}`;
}

function embeddedFileName(source: string, payload: FileEmbeddedSignature, index: number) {
  const offset = embeddedSourceOffset(payload);
  const suffix = offset === null ? "" : `-0x${offset.toString(16).toUpperCase()}`;
  return `${source || "binary"}-embedded-${index + 1}${suffix}.${payload.extension}`;
}

function useBinaryWorker<Result>(active: boolean) {
  const { run, commit, reset, status, error } = useToolRuntime("binary", active);
  const [result, setResult] = React.useState<Result | null>(null);
  const clear = () => {
    reset();
    setResult(null);
  };
  const execute = async (task: ToolRuntimeRunTask<Result>) => {
    clear();
    let requestId = 0;
    try {
      const next = await run(context => {
        requestId = context.requestId;
        return task(context);
      });
      commit(requestId, () => setResult(next));
    } catch {
      // The runtime owns cancellation and any error for this analysis.
    }
  };
  return { result, busy: status === "running", error: error?.error ?? "", clear, execute };
}

function analyzeBinaryBytes(bytes: ArrayBuffer, name: string, signal: AbortSignal) {
  return runWorkerTask<BinaryWorkerRequest, BinaryWorkerResult>({
    createWorker: () => new Worker(new URL("../features/file/file.worker.ts", import.meta.url), { type: "module" }),
    request: {
      bytes, name, size: bytes.byteLength,
      options: { includeHash: false, includeSideEvidence: false, includeEmbeddedHashes: false }
    },
    transfer: [bytes], signal, timeoutMs: 180_000
  });
}

export type BinaryToolServices = {
  binaryHexDumpRows: (bytes: Uint8Array, start: number, length: number, width?: number) => HexRow[];
  parseByteOffset: (value: string, max: number) => number | null;
  yaraRuleTemplates: Array<{ id: string; label: string; rule: string }>;
};

export function BinaryTool({ t, services, active = true, setActiveTool }: { t: (typeof copy)["zh"]; services: BinaryToolServices; active?: boolean; setActiveTool?: (tool: ToolId, options?: ToolNavigationOptions) => void }) {
  const { binaryHexDumpRows, parseByteOffset } = services;
  const english = t.waiting === "Waiting";
  const [analysis, setAnalysis] = React.useState<FileAnalysis | null>(null);
  const [bytes, setBytes] = React.useState<Uint8Array>(() => new Uint8Array());
  const [fileName, setFileName] = React.useState("");
  const [offsetInput, setOffsetInput] = React.useState("0");
  const [offset, setOffset] = React.useState(0);
  const hexOffsetFeedbackId = React.useId();
  const hexPatternFeedbackId = React.useId();
  const [hexSearch, setHexSearch] = React.useState("");
  const [hexOutcome, setHexOutcome] = React.useState<HexSearchOutcome | null>(null);
  const lastHexMatch = React.useRef<number | null>(null);
  const hexRuntime = useToolRuntime("binary", active);
  const hexBusy = hexRuntime.status === "running";
  const [viewLength, setViewLength] = React.useState(DEFAULT_HEX_VIEW_LENGTH);
  const sourceRuntime = useToolRuntime("binary", active, { background: true });
  const [attempt, setAttempt] = React.useState<{ file: File; evidence: CaseEvidenceFile; hexOffset?: number } | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const loading = sourceRuntime.status === "running";
  const cancelled = sourceRuntime.status === "cancelled";
  const error = sourceRuntime.error?.error ?? "";
  const [restoredSnapshot, setRestoredSnapshot] = React.useState(false);
  const [isDropActive, setDropActive] = React.useState(false);
  const [binaryPage, setBinaryPage] = React.useState<"overview" | "hex" | "structure" | "strings" | "entropy" | "yara" | "embedded">(() => {
    if (typeof window === "undefined") return "overview";
    const legacy = window.location.hash.replace(/^#/, "").toLowerCase();
    if (legacy === "strings") return "strings";
    if (legacy === "entropy") return "entropy";
    if (legacy === "yara") return "yara";
    return "overview";
  });
  const strings = useBinaryWorker<BinaryStringsResult>(active);
  const [savedStringMinLength, setStringMinLength] = useStoredState("strings.minLength", 5);
  const stringMinLength = Number.isSafeInteger(savedStringMinLength) ? Math.max(3, Math.min(128, savedStringMinLength)) : 5;
  const entropy = useBinaryWorker<EntropyAnalysis>(active);
  const [storedEntropyBlockSize, setEntropyBlockSize] = useStoredState("entropy.blockSize", DEFAULT_ENTROPY_BLOCK_BYTES);
  const entropyBlockSize = normalizeEntropyBlockSize(storedEntropyBlockSize);
  const minimumEntropyBlockSize = Math.max(MIN_ENTROPY_BLOCK_BYTES, Math.ceil(bytes.length / 4096));
  const effectiveEntropyBlockSize = Math.max(entropyBlockSize, minimumEntropyBlockSize);
  const yara = useBinaryWorker<YaraScanResult>(active);
  const [yaraRules, setYaraRules] = useStoredState("binary.yara.rules.v1", services.yaraRuleTemplates[0]?.rule ?? "");
  const [yaraInputError, setYaraInputError] = React.useState("");
  const [hasOpenedYara, setHasOpenedYara] = React.useState(false);
  const yaraEditorRef = React.useRef<HTMLTextAreaElement>(null);
  const [yaraStart, setYaraStart] = React.useState("0");
  const [yaraLength, setYaraLength] = React.useState(MAX_YARA_SAMPLE_BYTES);
  const rawYaraStart = yaraStart.trim();
  const yaraOffset = /^(?:0x[0-9a-f]+|\d+)$/i.test(rawYaraStart) ? Number(rawYaraStart) : NaN;
  const validYaraStart = Number.isSafeInteger(yaraOffset) && yaraOffset >= 0 && yaraOffset < bytes.length;
  const yaraSampleLength = validYaraStart ? Math.min(yaraLength, bytes.length - yaraOffset) : 0;
  React.useEffect(() => {
    if (binaryPage === "yara") setHasOpenedYara(true);
  }, [binaryPage]);
  React.useEffect(() => {
    if (!active || typeof window === "undefined") return;
    const legacy = window.location.hash.replace(/^#/, "").toLowerCase();
    if (legacy === "strings") setBinaryPage("strings");
    else if (legacy === "entropy") setBinaryPage("entropy");
    else if (legacy === "yara") setBinaryPage("yara");
    else if (legacy === "fileid") setBinaryPage("overview");
  }, [active]);

  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const hexPanelRef = React.useRef<HTMLDivElement | null>(null);
  const hexScrollRef = React.useRef<HTMLDivElement | null>(null);
  const stringsPanelRef = React.useRef<HTMLDivElement>(null);
  const [stringOrigin, setStringOrigin] = React.useState<{
    trigger: HTMLElement;
    scroll: { element: HTMLElement; top: number; left: number }[];
  } | null>(null);
  const restoreStringOrigin = React.useRef<typeof stringOrigin>(null);
  React.useLayoutEffect(() => {
    if (binaryPage !== "strings" || !restoreStringOrigin.current) return;
    const { trigger, scroll } = restoreStringOrigin.current;
    restoreStringOrigin.current = null;
    for (const { element, top, left } of scroll) element.scrollTo({ top, left, behavior: "instant" });
    const target = trigger.isConnected ? trigger : stringsPanelRef.current;
    target?.focus({ preventScroll: true });
  }, [binaryPage]);
  const evidenceRef = React.useRef<CaseEvidenceFile | null>(null);
  const { clear: clearWorkspace, save: saveWorkspace, state: workspaceState } = useToolWorkspace<BinaryWorkspace>({
    id: "binary",
    version: 2,
    isValid: isBinaryWorkspace,
    onRestore: (restored) => {
      setAnalysis(restored.analysis);
      setBytes(restored.bytes);
      setFileName(restored.fileName);
      const restoredOffset = parseByteOffset(restored.offsetInput, Math.max(0, restored.analysis.size - 1)) ?? 0;
      setOffset(restoredOffset);
      setOffsetInput(String(restoredOffset));
      setViewLength(Math.round(restored.viewLength));
      evidenceRef.current = restored.source ?? null;
      setRestoredSnapshot(true);
    }
  });
  const sessionSummary = React.useMemo(() => analysis ? persistableBinaryAnalysis(analysis) : null, [analysis]);
  useWorkspaceSessionData(Boolean(attempt || (analysis && (workspaceState !== "saved" || bytes.byteLength > MAX_PERSISTED_BINARY_BYTES))));
  React.useEffect(() => {
    if (!sessionSummary) return;
    saveWorkspace({
      analysis: sessionSummary,
      bytes: bytes.byteLength <= MAX_PERSISTED_BINARY_BYTES ? bytes : new Uint8Array(),
      fileName, offsetInput: String(offset), viewLength,
      source: evidenceRef.current ?? undefined
    });
  }, [bytes, fileName, offset, saveWorkspace, sessionSummary, viewLength]);
  const metadataOnly = Boolean(analysis?.size && !bytes.byteLength);
  const storageNotice = metadataOnly ? t.binary_metadata_only
    : analysis && analysis.size > MAX_PERSISTED_BINARY_BYTES ? t.binary_source_current_session : "";
  const requestedOffset = parseByteOffset(offsetInput, bytes.length - 1);
  const offsetInvalid = bytes.length > 0 && requestedOffset === null;
  const offsetPending = requestedOffset !== offset;
  const visibleByteCount = Math.min(viewLength, Math.max(0, bytes.length - offset));
  const cleanHexSearch = hexSearch.normalize("NFKC").replace(/\s/g, "");
  const validHexSearch = /^(?:[a-f\d]{2}){1,64}$/i.test(cleanHexSearch);
  const invalidHexPattern = Boolean(hexSearch.trim()) && !validHexSearch;
  const resetHexSearch = () => {
    hexRuntime.reset();
    lastHexMatch.current = null;
    setHexOutcome(null);
  };
  const moveHexCursor = (nextOffset: number, input = String(nextOffset)) => {
    resetHexSearch();
    setOffsetInput(input);
    setOffset(nextOffset);
  };
  const openHexAt = (offset: number, trigger?: HTMLElement) => {
    setStringOrigin(trigger ? {
      trigger, scroll: [".binary-string-source-list", ".table-scroll", ".tool-body"].flatMap(selector => {
        const element = trigger.closest<HTMLElement>(selector);
        return element ? [{ element, top: element.scrollTop, left: element.scrollLeft }] : [];
      }),
    } : null);
    moveHexCursor(offset);
    setBinaryPage("hex");
    requestAnimationFrame(() => hexPanelRef.current?.focus());
  };
  const backToStringResults = () => {
    restoreStringOrigin.current = stringOrigin;
    setStringOrigin(null);
    setBinaryPage("strings");
  };

  const applyHexMatch = (match: HexMatch | null, direction: HexSearchDirection) => {
    lastHexMatch.current = match?.offset ?? null;
    setHexOutcome(match ? { ...match, direction } : "missing");
    if (match) {
      setOffset(match.offset);
      setOffsetInput(String(match.offset));
      hexScrollRef.current?.scrollTo({ top: 0, behavior: "instant" });
    }
  };
  const findHex = async (direction: HexSearchDirection) => {
    const pairs = cleanHexSearch.match(/../g);
    if (!validHexSearch || !pairs || !bytes.length || offsetPending || hexBusy) return;
    const pattern = Uint8Array.from(pairs, part => Number.parseInt(part, 16));
    const start = lastHexMatch.current == null ? offset : lastHexMatch.current + (direction === "previous" ? -1 : 1);
    setHexOutcome(null);
    if (bytes.length <= INSTANT_HEX_SEARCH_BYTES) {
      applyHexMatch(findHexMatchInBytes(bytes, pattern, start, direction), direction);
      return;
    }

    let requestId = 0;
    try {
      const result = await hexRuntime.run(context => {
        requestId = context.requestId;
        return searchLoadedBytes(bytes, pattern, start, direction, context.signal);
      });
      hexRuntime.commit(requestId, () => applyHexMatch(result, direction));
    } catch {
      // The Hex panel owns its search errors and cancellation.
    }
  };
  const cancelHexSearch = () => {
    hexRuntime.cancel();
    setHexOutcome("cancelled");
  };
  let hexMatchNotice = "";
  if (hexOutcome === "missing") hexMatchNotice = t.no_matching_entries;
  else if (hexOutcome === "cancelled") hexMatchNotice = t.binary_hex_cancelled;
  else if (hexOutcome) {
    const offsetLabel = `0x${hexOutcome.offset.toString(16).toUpperCase()}`;
    const wrappedLabel = hexOutcome.direction === "previous" ? t.binary_hex_wrapped_to_end : t.binary_hex_wrapped;
    hexMatchNotice = hexOutcome.wrapped ? `${offsetLabel} · ${wrappedLabel}` : offsetLabel;
  }
  const hexRows = React.useMemo(() => binaryPage === "hex" ? binaryHexDumpRows(bytes, offset, viewLength) : [],
    [binaryHexDumpRows, binaryPage, bytes, offset, viewLength]);
  const hexMatch = typeof hexOutcome === "object" ? hexOutcome : null;
  const hexMatchLength = cleanHexSearch.length / 2;
  React.useLayoutEffect(() => {
    hexScrollRef.current?.scrollTo({ top: 0 });
  }, [binaryPage, offset]);

  const copyMatchingBytes = () => {
    if (!hexMatch) return;
    const matched = bytes.subarray(hexMatch.offset, hexMatch.offset + hexMatchLength);
    void copyText(Array.from(matched, byte => byte.toString(16).padStart(2, "0").toUpperCase()).join(" "));
  };

  const publishBinaryRun = (file: File, evidence: CaseEvidenceFile, nextAnalysis: FileAnalysis, startedAt: string) => {
    const completedAt = new Date().toISOString();
    const detectedType = nextAnalysis.binaryRows.find(([key]) => key === "Format")?.[1]
      ?? nextAnalysis.rows.find(([key]) => key === "Detected Type")?.[1]
      ?? "Unknown";
    const artifactIds = new Map(nextAnalysis.embeddedSignatures.flatMap((payload, index) =>
      payload.objectKey ? [[payload.objectKey, embeddedArtifactId(payload, index)] as const] : []));
    publishAnalysisResult("binary", {
      schemaVersion: "1",
      id: `binary-${Date.now()}-${Math.random().toString(36).slice(2, 8)}`,
      analyzer: { id: "binary", version: appVersion },
      source: [evidence],
      run: { startedAt, completedAt, parameters: { fullBufferAnalysis: true, maxBytes: MAX_BINARY_BYTES } },
      summary: {
        title: t.binary_firmware_analysis,
        text: english
          ? `${detectedType}; ${nextAnalysis.embeddedSignatures.length} embedded object(s) detected.`
          : `${detectedType}；检测到 ${nextAnalysis.embeddedSignatures.length} 个嵌入对象。`,
        metrics: [
          { label: t.sourceFile, value: file.name },
          { label: t.fileSize, value: formatBytes(file.size) },
          { label: t.detected_type, value: detectedType },
          { label: t.embedded_objects, value: String(nextAnalysis.embeddedSignatures.length) }
        ]
      },
      findings: nextAnalysis.findings.map((finding) => ({ level: finding.level, title: finding.title, detail: finding.detail })),
      indicators: nextAnalysis.stringAnalysis.iocs.slice(0, 500).map((ioc) => ({
        type: ioc.type,
        value: ioc.value,
        normalized: ioc.normalized,
        source: file.name,
        context: ioc.context
      })),
      artifacts: [...(nextAnalysis.trailerBytes.length ? [{
        id: "file-trailer",
        label: t.trailerData,
        kind: "file-trailer",
        offset: file.size - nextAnalysis.trailerBytes.length,
        size: nextAnalysis.trailerBytes.length,
        extension: "bin",
        mime: "application/octet-stream"
      }] : []), ...nextAnalysis.embeddedSignatures.map((payload, index) => ({
        id: embeddedArtifactId(payload, index),
        label: payload.label,
        kind: "embedded-file",
        offset: embeddedSourceOffset(payload) ?? undefined,
        path: payload.virtualPath,
        entryNumber: payload.entryNumber,
        size: payload.size,
        sha256: payload.sha256 || undefined,
        mime: payload.mime,
        extension: payload.extension,
        parentId: payload.parentKey ? artifactIds.get(payload.parentKey) : undefined,
        depth: payload.depth,
        confidence: payload.confidence
      }))],
      timeline: nextAnalysis.stringAnalysis.timeline.slice(0, 1000).map(({ iso, local, raw, format, line, source, context, epochMs }) => ({
        iso, local, raw, format, line, source, context, ...(epochMs == null ? {} : { epochMs })
      })),
      coverage: { status: "structural" },
      limitations: [
        { code: "BINARY_FULL_BUFFER_LIMIT", detail: t.the_current_structural_analyzer_reads_files_up_to_128_mib_into_memory_the_new_evidencereader_layer_is_ready_for_future_random_access_analyzers },
        ...(nextAnalysis.embeddedSignatures.some((payload) => payload.extent === "heuristic" || payload.extent === "unknown")
          ? [{ code: "CARVER_HEURISTIC_EXTENT", detail: t.some_embedded_object_boundaries_are_heuristic_or_unresolved_and_must_be_verified_before_evidentiary_use }]
          : [])
      ],
      data: { detectedType, rows: nextAnalysis.rows, binaryRows: nextAnalysis.binaryRows, trailerRows: nextAnalysis.trailerRows, sectionCount: nextAnalysis.sections.length }
    }, [file]);
  };

  const handleFile = async (file: File | undefined, handoffEvidence?: CaseEvidenceFile, hexOffset?: number) => {
    if (!file || !active) return;
    sourceRuntime.cancel();
    const evidence: CaseEvidenceFile = handoffEvidence ?? {
      ...describeEvidenceFile(file),
      source: "upload",
      verification: "unverified"
    };
    setDropActive(false);
    setOpeningFile(evidence.name);
    const oversized = file.size > MAX_BINARY_BYTES;
    setAttempt(oversized ? null : { file, evidence, hexOffset });
    try {
      await sourceRuntime.run(async ({ signal, requestId }) => {
        if (oversized) throw new Error(t.file_exceeds_the_128_mib_browser_analysis_limit);
        const startedAt = new Date().toISOString();
        const input = await readEvidenceFully(evidenceReaderFromBlob(file), { signal });
        // A fresh file read owns its buffer. The worker returns it for the hex view.
        const inputBuffer = input.buffer instanceof ArrayBuffer && input.byteOffset === 0 && input.byteLength === input.buffer.byteLength
          ? input.buffer : input.slice().buffer;
        const { analysis: nextAnalysis, bytes: sourceBuffer } = await analyzeBinaryBytes(inputBuffer, file.name, signal);
        sourceRuntime.commit(requestId, () => {
          const nextBytes = new Uint8Array(sourceBuffer);
          resetHexSearch();
          setStringOrigin(null);
          strings.clear();
          entropy.clear();
          yara.clear();
          setYaraInputError("");
          setYaraStart("0");
          setYaraLength(MAX_YARA_SAMPLE_BYTES);
          setBinaryPage("overview");
          setRestoredSnapshot(false);
          setOffset(0);
          setOffsetInput("0");
          setViewLength(DEFAULT_HEX_VIEW_LENGTH);
          evidenceRef.current = evidence;
          setBytes(nextBytes);
          setFileName(file.name);
          setAnalysis(nextAnalysis);
          setAttempt(null);
          publishBinaryRun(file, evidence, nextAnalysis, startedAt);
          if (hexOffset !== undefined && hexOffset >= 0 && hexOffset < nextBytes.length) openHexAt(hexOffset);
        });
      }, { recovery: oversized ? "reset" : "retry" });
    } catch {
      // The source runtime owns cancellation and file-read errors.
    }
  };

  const restoreEmbeddedDownloads = async () => {
    if (!restoredSnapshot || !bytes.byteLength || loading) return;
    setOpeningFile(fileName);
    setAttempt(null);
    const startedAt = new Date().toISOString();
    try {
      await sourceRuntime.run(async ({ signal, requestId }) => {
        // The current workspace keeps its bytes and remains usable while recovery runs.
        const { analysis: restored } = await analyzeBinaryBytes(bytes.slice().buffer, fileName, signal);
        sourceRuntime.commit(requestId, () => {
          const source = evidenceRef.current;
          const modified = Date.parse(source?.lastModified ?? "");
          const file = new File([bytes as Uint8Array<ArrayBuffer>], fileName, {
            type: source?.type,
            lastModified: Number.isFinite(modified) ? modified : 0
          });
          const evidence: CaseEvidenceFile = source ?? {
            ...describeEvidenceFile(file),
            source: "unknown",
            verification: "unverified"
          };
          evidenceRef.current = evidence;
          setAnalysis(restored);
          setRestoredSnapshot(false);
          publishBinaryRun(file, evidence, restored, startedAt);
        });
      });
    } catch {
      // Keep the cached summary and let the user retry recovery.
    }
  };

  const handleFileRef = React.useRef(handleFile);
  handleFileRef.current = handleFile;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("binary");
      if (handoff) {
        const evidence = handoff.lineage
          ? buildDerivedEvidenceFile(handoff, handoff.file)
          : { ...describeEvidenceFile(handoff.file), source: "handoff" as const, verification: "unverified" as const };
        void handleFileRef.current(handoff.file, evidence);
      }
    };
    consume();
    return subscribeToolHandoff("binary", consume);
  }, [active]);

  const clear = () => {
    sourceRuntime.reset();
    setOpeningFile("");
    setAttempt(null);
    resetHexSearch();
    setStringOrigin(null);
    evidenceRef.current = null;
    clearWorkspace();
    clearAnalysisResult("binary");
    setAnalysis(null);
    setBinaryPage(page => page === "yara" ? page : "overview");
    strings.clear();
    entropy.clear();
    yara.clear();
    setYaraInputError("");
    setYaraStart("0");
    setYaraLength(MAX_YARA_SAMPLE_BYTES);
    setBytes(new Uint8Array());
    setFileName("");
    setOffset(0);
    setOffsetInput("0");
    setViewLength(DEFAULT_HEX_VIEW_LENGTH);
    setRestoredSnapshot(false);
    setDropActive(false);
    if (inputRef.current) inputRef.current.value = "";
  };

  const runStringsAnalysis = () => {
    if (!bytes.length || strings.busy) return;
    void strings.execute(({ signal }) => {
      const workerBytes = bytes.slice();
      return runWorkerTask<StringsWorkerRequest, BinaryStringsResult>({
        createWorker: () => new Worker(new URL("../workers/strings.worker.ts", import.meta.url), { type: "module" }),
        request: { bytes: workerBytes, minLength: stringMinLength, binarySource: fileName || "binary" },
        transfer: [workerBytes.buffer], signal, timeoutMs: 120_000
      });
    });
  };
  const changeStringMinLength = (value: number | null) => {
    const minimum = value !== null && Number.isSafeInteger(value) ? Math.max(3, Math.min(128, value)) : 5;
    if (minimum !== stringMinLength) strings.clear();
    setStringMinLength(minimum);
  };

  const runEntropyAnalysis = () => {
    if (!bytes.length || entropy.busy) return;
    void entropy.execute(({ signal }) => {
      const workerBytes = bytes.slice();
      return runWorkerTask<{ bytes: Uint8Array; blockSize: number }, EntropyAnalysis>({
        createWorker: () => new Worker(new URL("../workers/entropy.worker.ts", import.meta.url), { type: "module" }),
        request: { bytes: workerBytes, blockSize: effectiveEntropyBlockSize },
        transfer: [workerBytes.buffer], signal, timeoutMs: 120_000
      });
    });
  };
  const changeEntropyBlockSize = (value: number | null) => {
    const nextBlockSize = normalizeEntropyBlockSize(value);
    if (Math.max(nextBlockSize, minimumEntropyBlockSize) !== effectiveEntropyBlockSize) entropy.clear();
    setEntropyBlockSize(nextBlockSize);
  };

  const clearYaraResult = () => {
    yara.clear();
    setYaraInputError("");
  };
  const changeYaraRules = (ruleText: string) => {
    if (ruleText === yaraRules) return;
    if (yara.busy || yara.result || yara.error || yaraInputError) clearYaraResult();
    setYaraRules(ruleText);
  };
  const openYaraSource = ({ start, end }: { start: number; end: number }) => {
    const editor = yaraEditorRef.current;
    if (!editor) return;
    const offset = (position: number) => yaraRules.slice(0, position).replace(/\r\n?/g, "\n").length;
    revealTextareaSelection(editor, offset(start), offset(end));
  };

  const runYaraScan = () => {
    if (!yaraSampleLength || !yaraRules.trim() || yara.busy) return;
    if (new TextEncoder().encode(yaraRules).byteLength > 2 * 1024 * 1024) {
      setYaraInputError(t.yara_rules_are_limited_to_2_mib);
      return;
    }
    setYaraInputError("");
    void yara.execute(({ signal }) => {
      const sample = bytes.slice(yaraOffset, yaraOffset + yaraSampleLength);
      return runWorkerTask<YaraWorkerRequest, YaraScanResult>({
        createWorker: () => new Worker(new URL("../features/yara/yara.worker.ts", import.meta.url), { type: "module" }),
        request: {
          ruleText: yaraRules, data: sample.buffer, name: fileName || "binary",
          sample: { sourceBytes: bytes.length, sampleOffset: yaraOffset }
        },
        transfer: [sample.buffer], signal, timeoutMs: 20_000
      });
    });
  };

  const downloadByteRange = (start: number, length: number) => {
    if (!length || start < 0 || start + length > bytes.length) return;
    const slice = bytes.buffer instanceof ArrayBuffer
      ? new Uint8Array(bytes.buffer, bytes.byteOffset + start, length)
      : bytes.slice(start, start + length);
    downloadBlob(`${fileName || "binary"}-0x${start.toString(16).toUpperCase()}-${length}.bin`, new Blob([slice], { type: "application/octet-stream" }));
  };

  const downloadTrailer = () => {
    if (!analysis?.trailerBytes.length) return;
    const copy = analysis.trailerBytes.slice();
    downloadBlob(`${fileName || "binary"}-trailer.bin`, new Blob([copy.buffer], { type: "application/octet-stream" }));
  };

  const downloadEmbedded = (payload: FileEmbeddedSignature, index: number) => {
    const copy = payload.bytes.slice();
    downloadBlob(embeddedFileName(fileName, payload, index), new Blob([copy.buffer], { type: payload.mime }));
  };

  const analyzeEmbedded = (payload: FileEmbeddedSignature, index: number, sourceTrigger: HTMLElement) => {
    if (!payload.bytes.length || !setActiveTool) return;
    const targetTool = analyzerForArtifact(payload);
    const copy = payload.bytes.slice();
    const name = embeddedFileName(fileName, payload, index);
    const sourceResult = currentWorkspaceAnalysisResult("binary");
    const sourceEvidenceId = sourceResult?.source[0]?.id ?? evidenceRef.current?.id;
    dispatchToolHandoff({
      sourceTool: "binary",
      targetTool,
      label: `${payload.label} · ${embeddedLocation(payload)}`,
      file: new File([copy.buffer], name, { type: payload.mime || "application/octet-stream" }),
      lineage: sourceEvidenceId ? {
        sourceEvidenceId,
        sourceRunId: sourceResult?.run.runId,
        sourceResultId: sourceResult?.id,
        artifactId: embeddedArtifactId(payload, index),
        artifactType: "embedded-file",
        artifactLabel: payload.label
      } : undefined
    });
    setActiveTool(targetTool, { sourceTrigger });
  };

  const rowValue = (key: string) => analysis?.rows.find(([label]) => label === key)?.[1] ?? "--";
  const parsedFormat = analysis?.binaryRows.find(([key]) => key === "Format")?.[1] ?? "";
  const primaryType = parsedFormat || rowValue("Detected Type");
  const sourcePath = evidenceRef.current?.name || fileName;
  const summaryRows: Array<[string, string]> = analysis ? [
    [t.name, rowValue("Name")],
    [t.fileSize, rowValue("Size")],
    [t.componentType, primaryType],
    [t.extension, rowValue("Extension")],
    [t.extension_match, rowValue("Extension match")],
    [t.entropyValue, rowValue("Entropy")],
    [t.content, rowValue("Content profile")],
    [t.embeddedSignatures, rowValue("Embedded payloads")]
  ] : [];
  const sectionColumns = React.useMemo(() => analysis?.sections.length ? Array.from(new Set(analysis.sections.flatMap((section) => Object.keys(section)))) : [], [analysis?.sections]);
  const structuralFindings = React.useMemo(() => (analysis?.findings ?? []).filter((finding) => !/side evidence|IOC|timestamp|strings/i.test(`${finding.title} ${finding.detail}`)), [analysis?.findings]);
  const savedStrings = analysis?.stringAnalysis;
  const effectiveStrings = strings.result ?? (savedStrings && (savedStrings.items.length || savedStrings.iocs.length || savedStrings.timeline.length)
    ? savedStrings : null);

  return (
    <div className={`tool-grid binary-workbench ${analysis ? "has-binary" : "empty-binary"}`}>
      <div className="tool-panel wide-panel binary-source-panel">
        <PanelTitle title={t.binary_source} />
        {analysis && <div className="tool-source-file binary-source-file"><strong>{sourcePath}</strong><span>{primaryType} · {formatBytes(analysis.size)}</span></div>}
        <input ref={inputRef} type="file" aria-hidden="true" tabIndex={-1} onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void handleFile(file); }} />
        <div
          className={`desktop-drop-zone ${isDropActive ? "active" : ""}`}
          role="button"
          tabIndex={0}
          onClick={() => inputRef.current?.click()}
          onKeyDown={(event) => {
            if (event.key === "Enter" || event.key === " ") {
              event.preventDefault();
              inputRef.current?.click();
            }
          }}
          onDragOver={(event) => {
            event.preventDefault();
            setDropActive(true);
          }}
          onDragLeave={() => setDropActive(false)}
          onDrop={(event) => {
            setDropActive(false);
            const file = takeToolDropFiles(event)?.[0];
            if (file) void handleFile(file);
          }}
        >
          <strong>{sourcePath || t.dropFileTitle}</strong>
          <span>{analysis ? `${primaryType} · ${formatBytes(analysis.size)}` : t.dropFileHint}</span>
        </div>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>
          {!analysis && binaryPage !== "yara" && <AButton variant="outlined" onClick={() => setBinaryPage("yara")}>{t.yara_batch_title}</AButton>}
          <AButton variant="text" disabled={!analysis && !error && !loading && !cancelled} onClick={clear}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {storageNotice && <div className="tool-storage-note" role="status">{storageNotice}</div>}
        {workspaceState === "failed" && analysis && <div className="tool-storage-note" role="status">{t.binary_workspace_not_saved}</div>}
        <FileOpenFeedback fileName={openingFile} currentName={sourcePath} loading={loading} cancelled={cancelled} error={error}
          onCancel={sourceRuntime.cancel} onRetry={attempt && (cancelled || sourceRuntime.error?.recovery === "retry")
            ? () => void handleFile(attempt.file, attempt.evidence, attempt.hexOffset) : undefined} t={t} />
      </div>

      {analysis && (
        <>
          <ASegmentedGroup className="binary-page-tabs wide-panel" value={binaryPage} selects="single" aria-label={t.binary_workbench_pages}>
            <ASegmentedButton value="overview" onClick={() => setBinaryPage("overview")}>{t.overview}</ASegmentedButton>
            <ASegmentedButton value="hex" onClick={() => setBinaryPage("hex")}>Hex</ASegmentedButton>
            <ASegmentedButton value="structure" onClick={() => setBinaryPage("structure")}>{t.structure}</ASegmentedButton>
            <ASegmentedButton value="strings" onClick={() => setBinaryPage("strings")}>{t.strings_ioc}</ASegmentedButton>
            <ASegmentedButton value="entropy" onClick={() => setBinaryPage("entropy")}>{t.entropyValue}</ASegmentedButton>
            <ASegmentedButton value="yara" onClick={() => setBinaryPage("yara")}>YARA</ASegmentedButton>
            <ASegmentedButton value="embedded" onClick={() => setBinaryPage("embedded")}>{t.embedded}</ASegmentedButton>
          </ASegmentedGroup>
          {binaryPage === "overview" && <div className="tool-panel wide-panel binary-summary-panel">
            <PanelTitle title={t.binaryInfo} />
            <InfoTable rows={summaryRows} />
            {analysis.signatures.length > 0 && <>
              <PanelTitle title={t.matched_signatures} />
              <ResponsiveDataTable scrollClassName="binary-data-scroll" headings={[t.signature, t.stringOffset, t.extensions]}
                rows={analysis.signatures.map((signature) => ({
                  key: `${signature.label}-${signature.offset}`,
                  cells: [signature.label,
                    <AButton variant="text" onClick={() => openHexAt(signature.offset)}>0x{signature.offset.toString(16).toUpperCase()}</AButton>,
                    signature.extensions.map((item) => `.${item}`).join(", ")],
                }))} />
            </>}
          </div>}

          {binaryPage === "hex" && <div className="tool-panel wide-panel binary-hex-panel" ref={hexPanelRef} tabIndex={-1} aria-label={t.hex_viewer}>
            <div className="panel-heading-row">
              <PanelTitle title={t.hex_viewer} />
              <div className="button-row compact-buttons">
                {stringOrigin && <AButton variant="outlined" onClick={backToStringResults}>{t.binary_strings_back_to_results}</AButton>}
                <AButton variant="text" disabled={!hexRows.length || offsetPending} onClick={() => void copyText(hexRows.map((row) => `${row.offset.toString(16).padStart(8, "0").toUpperCase()}  ${row.hex.padEnd(47)}  ${row.ascii}`).join("\n"))}>{t.copy}</AButton>
                <AButton variant="text" disabled={!hexRows.length || offsetPending} onClick={() => downloadByteRange(offset, visibleByteCount)}>{t.save_slice}</AButton>
              </div>
            </div>
            <form className="button-row compact-buttons binary-hex-search" onSubmit={(event) => { event.preventDefault(); void findHex("next"); }}>
              <label className="stack-label">{t.binaryFindHex}<input className="text-input" value={hexSearch} maxLength={191}
                aria-invalid={invalidHexPattern} aria-describedby={invalidHexPattern ? hexPatternFeedbackId : undefined}
                onKeyDown={event => {
                  if (event.key !== "Enter" || !event.shiftKey || event.nativeEvent.isComposing) return;
                  event.preventDefault();
                  void findHex("previous");
                }}
                onChange={(event) => { resetHexSearch(); setHexSearch(event.currentTarget.value); }} placeholder="4D 5A" /></label>
              <AButton disabled={!validHexSearch || !bytes.length || offsetPending || hexBusy} aria-keyshortcuts="Shift+Enter"
                onClick={() => void findHex("previous")}>{t.previous_match}</AButton>
              <AButton htmlType="submit" disabled={!validHexSearch || !bytes.length || offsetPending || hexBusy}>{t.next_match}</AButton>
              {hexBusy && <AButton variant="text" onClick={cancelHexSearch}>{t.binary_hex_cancel}</AButton>}
              {hexMatch && <AButton variant="text" onClick={copyMatchingBytes}>{t.binary_hex_copy_match}</AButton>}
              {hexMatch && <AButton variant="text" onClick={() => downloadByteRange(hexMatch.offset, hexMatchLength)}>{t.binary_hex_save_match}</AButton>}
              <span role="status">{hexBusy ? t.binary_hex_searching : hexMatchNotice}</span>
            </form>
            {invalidHexPattern && <p id={hexPatternFeedbackId} className="analysis-text-warn">{t.binary_hex_invalid_pattern}</p>}
            {hexRuntime.error && <ErrorNotice message={hexRuntime.error.error} english={english} />}
            <form className="binary-hex-controls" onSubmit={event => {
              event.preventDefault();
              if (requestedOffset !== null) moveHexCursor(requestedOffset, offsetInput.trim());
            }}>
              <label><span>{t.stringOffset}</span><input className="text-input" value={offsetInput} maxLength={32}
                aria-invalid={offsetInvalid} aria-describedby={offsetInvalid ? hexOffsetFeedbackId : undefined}
                onChange={(event) => { resetHexSearch(); setOffsetInput(event.currentTarget.value); }}
                onKeyDown={event => {
                  if (event.key === "Escape" && offsetPending) {
                    event.stopPropagation();
                    setOffsetInput(String(offset));
                  }
                }} placeholder="0 or 0x100" /></label>
              <label><span>{t.stringLength}</span><AInputNumber min={16} max={4096} step={16} precision={0}
                value={viewLength} onChange={(value) => setViewLength(Math.min(4096, Math.max(16, Math.round(value ?? DEFAULT_HEX_VIEW_LENGTH))))} /></label>
              <AButton variant="outlined" htmlType="submit" disabled={requestedOffset === null || !offsetPending}>{t.binary_hex_go_to_offset}</AButton>
            </form>
            {offsetInvalid && <p id={hexOffsetFeedbackId} className="analysis-text-warn" role="status">
              {t.binary_hex_offset_range.replace("{last}", String(bytes.length - 1))}
            </p>}
            {visibleByteCount > 0 ? <>
              <div className="button-row compact-buttons binary-hex-navigation">
                <span className="tool-storage-note" role="status">{t.binary_hex_visible_range
                  .replace("{start}", `0x${offset.toString(16).toUpperCase()}`)
                  .replace("{end}", `0x${(offset + visibleByteCount - 1).toString(16).toUpperCase()}`)
                  .replace("{count}", visibleByteCount.toLocaleString())}</span>
                <AButton variant="text" disabled={offset === 0} onClick={() => moveHexCursor(0)}>{t.binary_hex_first_window}</AButton>
                <AButton variant="outlined" disabled={offset === 0}
                  onClick={() => moveHexCursor(Math.max(0, offset - viewLength))}>{t.binary_hex_previous_window}</AButton>
                <AButton variant="outlined" disabled={offset + visibleByteCount >= bytes.length}
                  onClick={() => moveHexCursor(offset + viewLength)}>{t.binary_hex_next_window}</AButton>
                <AButton variant="text" disabled={offset + visibleByteCount >= bytes.length}
                  onClick={() => moveHexCursor(Math.max(0, bytes.length - viewLength))}>{t.binary_hex_last_window}</AButton>
              </div>
              <BinaryRangeExport t={t} source={bytes} offset={offset} visibleLength={visibleByteCount} parseOffset={parseByteOffset}
                onSave={downloadByteRange} />
              <ResponsiveDataTable className="binary-hex-table" scrollClassName="binary-hex-scroll" scrollRef={hexScrollRef}
                label={t.hex_viewer} headings={[t.stringOffset, "Hex", "ASCII"]}
                rows={hexRows.map((row) => {
                  const start = hexMatch ? Math.max(0, hexMatch.offset - row.offset) : 0;
                  const end = hexMatch ? Math.min(row.ascii.length, hexMatch.offset + hexMatchLength - row.offset) : 0;
                  return { key: row.offset, cells: [
                    <code>{row.offset.toString(16).padStart(8, "0").toUpperCase()}</code>,
                    <code>{end > start ? highlightedBytes(row.hex, start * 3, end * 3 - 1) : row.hex}</code>,
                    <code>{end > start ? highlightedBytes(row.ascii, start, end) : row.ascii}</code>,
                  ] };
                })} />
            </> : <div className="empty-state">{metadataOnly ? t.binary_metadata_only : t.binary_hex_empty}</div>}
          </div>}

          {binaryPage === "structure" && analysis.binaryRows.length ? (
            <div className="tool-panel wide-panel binary-structure-panel">
              <PanelTitle title={t.format_structure} />
              <InfoTable rows={analysis.binaryRows.map(([label, value]) => [localizeAnalysisText(label, english), localizeAnalysisText(value, english)])} />
            </div>
          ) : null}

          {binaryPage === "structure" && analysis.sections.length ? (
            <div className="tool-panel wide-panel binary-sections-panel">
              <PanelTitle title={t.sectionTable} />
              <ResponsiveDataTable scrollClassName="binary-data-scroll" headings={sectionColumns}
                rows={analysis.sections.map((section, index) => ({
                  key: index, cells: sectionColumns.map((column) => section[column] ?? "--"),
                }))} />
            </div>
          ) : null}

          {binaryPage === "embedded" && restoredSnapshot && bytes.byteLength > 0 &&
            (analysis.embeddedSignatures.some(item => item.size > 0) || analysis.trailerPreview) && (
              <div className="tool-panel wide-panel">
                <p className="tool-storage-note">{t.binary_restore_downloads_hint}</p>
                <AButton variant="outlined" disabled={loading} onClick={() => void restoreEmbeddedDownloads()}>
                  {t.binary_restore_downloads}
                </AButton>
              </div>
          )}

          {binaryPage === "embedded" && !analysis.embeddedSignatures.length && !analysis.trailerPreview && (
            <div className="tool-panel wide-panel"><div className="empty-state">{t.binary_no_embedded}</div></div>
          )}

          {binaryPage === "embedded" && analysis.embeddedSignatures.length ? (
            <div className="tool-panel wide-panel binary-embedded-panel">
              <PanelTitle title={t.embeddedSignatures} />
              <div className="table-scroll compact-scroll">
                <table className="data-table responsive-data-table">
                  <thead><tr><th>{t.componentType}</th><th>{t.location_path}</th><th>{t.fileSize}</th><th>{t.origin}</th><th>{t.boundary}</th><th>{t.identifyConfidence}</th><th>{t.preview}</th><th>{t.commandGroupActions}</th></tr></thead>
                  <tbody>{analysis.embeddedSignatures.map((payload, index) => (
                    <tr key={embeddedArtifactId(payload, index)}>
                      <td><span className="responsive-data-label">{t.componentType}</span><span>{payload.label}
                        {payload.repaired && <span className="repaired-badge" title={payload.repairNote}>{t.repaired}</span>}
                      </span></td>
                      <td><span className="responsive-data-label">{t.location_path}</span><span>{embeddedLocation(payload)}</span></td>
                      <td><span className="responsive-data-label">{t.fileSize}</span><span>{formatBytes(payload.size)}</span></td>
                      <td><span className="responsive-data-label">{t.origin}</span><span>{payload.origin ?? "signature"}</span></td>
                      <td title={payload.detail ? localizeAnalysisText(payload.detail, english) : undefined}>
                        <span className="responsive-data-label">{t.boundary}</span>
                        <span>{payload.extent ?? "--"}</span>
                        {payload.extent === "unknown" && payload.detail && <div className="tool-storage-note">{localizeAnalysisText(payload.detail, english)}</div>}
                      </td>
                      <td><span className="responsive-data-label">{t.identifyConfidence}</span><span>{payload.confidence ?? "--"}</span></td>
                      <td><span className="responsive-data-label">{t.preview}</span>
                        {payload.preview.length > 80 ? (
                          <details className="embedded-preview-shell">
                            <summary className="embedded-preview-summary">{payload.preview.slice(0, 80)}…</summary>
                            <pre className="mono-block embedded-preview-full">{payload.preview}</pre>
                          </details>
                        ) : <span>{payload.preview || "--"}</span>}
                      </td>
                      <td><span className="responsive-data-label">{t.commandGroupActions}</span>
                        <div className="button-row compact-buttons">
                          <AButton variant="text" disabled={!payload.bytes.length} onClick={() => downloadEmbedded(payload, index)}>{payload.bytes.length || restoredSnapshot ? t.download : t.guarded}</AButton>
                          <AButton variant="text" disabled={!payload.bytes.length || !setActiveTool} onClick={event => analyzeEmbedded(payload, index, event.currentTarget)}>
                            {t.analyze} → {analyzerTargetLabel(analyzerForArtifact(payload), english)}
                          </AButton>
                        </div>
                      </td>
                    </tr>
                  ))}</tbody>
                </table>
              </div>
            </div>
          ) : null}

          {binaryPage === "embedded" && analysis.trailerPreview ? (
            <div className="tool-panel wide-panel binary-trailer-panel">
              <div className="panel-heading-row"><PanelTitle title={t.trailerData} /><AButton variant="text" disabled={!analysis.trailerBytes.length} onClick={downloadTrailer}>{t.download}</AButton></div>
              <InfoTable rows={analysis.trailerRows} />
              <AutoTextarea className="single-textarea compact-textarea" value={analysis.trailerPreview || "--"} readOnly />
            </div>
          ) : null}

          {(binaryPage === "strings" || effectiveStrings) && <div className="tool-panel wide-panel binary-strings-panel"
            ref={stringsPanelRef} tabIndex={-1} aria-label={t.strings_ioc_timeline} hidden={binaryPage !== "strings"}>
            <PanelTitle title={t.strings_ioc_timeline} />
            <div className="button-row compact-buttons binary-strings-scan-controls">
              <label className="stack-label">{t.binary_strings_minimum}
                <AInputNumber min={3} max={128} precision={0} value={stringMinLength} onChange={changeStringMinLength} />
              </label>
              <AButton variant="filled" disabled={strings.busy || !bytes.length} onClick={runStringsAnalysis}>
                {strings.busy ? t.scanning : strings.result ? t.rescan : t.scan_full_file}
              </AButton>
              {strings.busy && <AButton variant="text" onClick={strings.clear}>{t.binary_strings_cancel}</AButton>}
            </div>
            {strings.busy && <ALinearProgress />}
            {strings.error && <ErrorNotice message={strings.error} />}
            {!effectiveStrings && !strings.busy && <p className="tool-storage-note">{t.binary_strings_scan_hint}</p>}
            {effectiveStrings && <BinaryStringsResults
              key={strings.result ? "scan" : "saved"}
              data={effectiveStrings} coverage={strings.result?.coverage}
              sourceName={fileName} sourceBytes={analysis.size} savedScope={analysis.sideEvidenceScope}
              t={t} onSelect={bytes.length ? openHexAt : undefined} />}
          </div>}

          {(binaryPage === "entropy" || entropy.result) && <div className="tool-panel wide-panel binary-entropy-panel" hidden={binaryPage !== "entropy"}>
            <div className="panel-heading-row"><PanelTitle title={t.entropy_analysis} /></div>
            <div className="button-row compact-buttons binary-entropy-analysis-controls">
              <label className="stack-label">{t.blockSize}
                <AInputNumber min={MIN_ENTROPY_BLOCK_BYTES} max={MAX_ENTROPY_BLOCK_BYTES}
                  step={64} precision={0} value={entropyBlockSize} onChange={changeEntropyBlockSize} />
              </label>
              <AButton variant="filled" disabled={entropy.busy || !bytes.length} onClick={runEntropyAnalysis}>
                {entropy.busy ? t.analyzing : entropy.result ? t.recalculate : t.analyze_entropy}
              </AButton>
            </div>
            {effectiveEntropyBlockSize > entropyBlockSize && (
              <p className="tool-storage-note">{t.entropy_minimum_for_file.replace("{size}", formatBytes(effectiveEntropyBlockSize))}</p>
            )}
            {entropy.busy && <ALinearProgress />}
            {entropy.error && <ErrorNotice message={entropy.error} />}
            {!entropy.result && !entropy.busy && <div className="empty-state">{t.detailed_entropy_is_calculated_on_demand_so_opening_binary_workbench_does_not_scan_the_file_twice}</div>}
            {entropy.result && <>
              <InfoTable rows={entropy.result.rows.map(([label, value]) => [
                label === "High entropy blocks" ? t.entropy_blocks_above_high
                  : label === "Very high entropy blocks" ? t.entropy_blocks_above_very_high : label,
                value
              ])} />
              <AButton variant="outlined" onClick={() => downloadJsonFile("binary-entropy.json", entropy.result)}>{t.exportJson}</AButton>
              <EntropyChart blocks={entropy.result.blocks} label={t.entropy_map} t={t} onSelect={openHexAt} />
              <EntropyDetails analysis={entropy.result} t={t} onSelect={openHexAt} />
            </>}
          </div>}

          {binaryPage === "overview" && structuralFindings.length ? (
            <div className="tool-panel wide-panel binary-findings-panel">
              <PanelTitle title={t.structure_notes} />
              <div className="finding-list">{sortFindings(structuralFindings).map((finding) => <FindingCard finding={finding} key={`${finding.title}-${finding.detail}`} />)}</div>
            </div>
          ) : null}
        </>
      )}

      {(hasOpenedYara || binaryPage === "yara") && <div className="tool-panel wide-panel binary-yara-panel" hidden={binaryPage !== "yara"}>
        <div className="panel-heading-row"><PanelTitle title="YARA" /><div className="button-row compact-buttons">{services.yaraRuleTemplates.map((template) => <AButton key={template.id} variant="text" onClick={() => changeYaraRules(template.rule)}>{template.label}</AButton>)}</div></div>
        <AutoTextarea ref={yaraEditorRef} className="single-textarea yara-simple-editor" aria-label={t.yaraRules} value={yaraRules} onChange={(event) => changeYaraRules(event.target.value)} placeholder={t.paste_yara_rules} />
        {bytes.length > 0 && <details className="binary-yara-range">
          <summary>{t.yara_sample_settings}</summary>
          <div className="button-row compact-buttons">
            <label className="stack-label">{t.yara_sample_start}
              <input className="text-input" value={yaraStart} maxLength={32} aria-invalid={Boolean(bytes.length && !validYaraStart)}
                aria-label={t.yara_sample_start} placeholder="0 or 0x100"
                onChange={event => { clearYaraResult(); setYaraStart(event.currentTarget.value); }} />
            </label>
            <label className="stack-label">{t.yara_sample_length}
              <AInputNumber min={1} max={MAX_YARA_SAMPLE_BYTES} precision={0} step={1024} value={yaraLength}
                aria-label={t.yara_sample_length}
                onChange={value => {
                  const next = Math.max(1, Math.min(MAX_YARA_SAMPLE_BYTES, value ?? MAX_YARA_SAMPLE_BYTES));
                  if (next !== yaraLength) clearYaraResult();
                  setYaraLength(next);
                }} />
            </label>
          </div>
          <p className="tool-storage-note">{t.yara_sample_coordinate_hint}</p>
        </details>}
        {bytes.length > 0 && !validYaraStart && <p className="tool-storage-note" role="status">{t.yara_sample_invalid_start}</p>}
        {yaraSampleLength > 0 && yaraSampleLength < bytes.length && <p className="tool-storage-note">
          {t.yara_sample_preview.replace("{scanned}", yaraSampleLength.toLocaleString()).replace("{size}", bytes.length.toLocaleString())}
        </p>}
        {bytes.length > 0 && <div className="action-row">
          <AButton variant="filled" disabled={yara.busy || !yaraSampleLength || !yaraRules.trim()} onClick={runYaraScan}>
            {yara.busy ? t.scanning : t.scan_current_file}
          </AButton>
          {yara.busy && <AButton variant="text" onClick={clearYaraResult}>{t.binary_strings_cancel}</AButton>}
        </div>}
        {yara.busy && <ALinearProgress />}
        {(yaraInputError || yara.error) && <ErrorNotice message={yaraInputError || yara.error} />}
        {yara.result && <YaraResults result={yara.result} t={t} onSelect={openHexAt} onOpenSource={openYaraSource} />}
        <YaraBatchPanel rules={yaraRules} t={t} active={active && binaryPage === "yara"} onOpenSource={openYaraSource}
          onOpenOffset={(file, offset) => void handleFile(file, undefined, offset)} />
      </div>}
    </div>
  );
}
