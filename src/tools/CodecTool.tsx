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

import { useHomeToolDraft } from "../app/useHomeToolDraft";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData, useWorkspaceDirtyState } from "../core/runtime/workspaceActivity";
import { copyText } from "../utils/clipboard";
import { ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AutoTextarea, revealTextareaSelection } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ASelect, ATextField, ToolPanelHeader } from "../components/ui";
import { SampleButton } from "../components/SampleButton";
import { copy } from "../i18n";
import { downloadBlob, downloadTextFile } from "../utils/files";
import { decodeTextWithBom } from "../utils/textEncoding";
import { useStoredState } from "../utils/storage";
import { CodecInputError } from "../features/codec/constants";
import { codecCharsetLabels, encodeBytesAsBase64, isCodecByteFormat, isCodecCharset, readCodecBytes, type CodecCharset } from "../features/codec/byteFormats";
import type { QuickDecodeCandidate, QuickDecodeResult } from "../features/codec/quickDecode";
import { TextInspectionPanel } from "../features/codec/TextInspectionPanel";
import type { CharacterOccurrence, CodecTextInspection } from "../features/codec/textInspection";

import { runWorkerTask } from "../utils/workerTask";
import type { InspectTextRequest, InspectTextResponse, QuickDecodeRequest, QuickDecodeResponse, TransformTextRequest, TransformTextResponse } from "../features/codec/quickDecode.worker";

type CodecFormat = {
  id: string;
  label: string;
  forward: string;
  reverse: string;
  group: "basic" | "text" | "classic";
};

type DirectOperation = {
  id: string;
  label: string;
  group: "detect" | "charset" | "text";
};

const MAX_CODEC_FILE_BYTES = 16 * 1024 * 1024;
const MAX_CODEC_INPUT_BYTES = 2 * 1024 * 1024;
const BACKGROUND_CODEC_INPUT_BYTES = 64 * 1024;
const CANDIDATES_PER_PAGE = 4;
const MAX_CODEC_HISTORY_STEPS = 8;
const MAX_CODEC_HISTORY_TEXT_UNITS = 8 * 1024 * 1024;
const createCodecWorker = () => new Worker(new URL("../features/codec/quickDecode.worker.ts", import.meta.url), { type: "module" });
type ImportMode = "text" | "hex" | "base64";
type CodecTask = "quick" | "inspect" | "manual" | "import";
type CodecStage = {
  input: string;
  output: string;
  quickResult: QuickDecodeResult | null;
  selectedCandidate: number;
  candidatePage: number;
  candidateQuery: string;
  sourceCandidate: number | null;
  inspection: CodecTextInspection | null;
};
type CodecHistory = { previous: CodecStage[]; next: CodecStage[] };
const emptyCodecHistory: CodecHistory = { previous: [], next: [] };

function rememberCodecStage(stages: CodecStage[], stage: CodecStage) {
  const size = ({ input, output, quickResult }: CodecStage) =>
    input.length + output.length + (quickResult?.candidates.reduce((total, item) => total + item.value.length, 0) ?? 0);
  let remaining = MAX_CODEC_HISTORY_TEXT_UNITS - size(stage);
  const retained = [stage];
  for (let index = stages.length - 1; index >= 0 && retained.length < MAX_CODEC_HISTORY_STEPS; index--) {
    remaining -= size(stages[index]);
    if (remaining < 0) break;
    retained.push(stages[index]);
  }
  return retained.reverse();
}

function matchesCodecOption(query: string, option?: { value?: unknown; label?: unknown }) {
  const compact = (value: string) => value.normalize("NFKD").toLowerCase().replace(/[^\p{L}\p{N}]+/gu, "");
  const needle = compact(query);
  return compact(String(option?.label ?? "")).includes(needle) || compact(String(option?.value ?? "")).includes(needle);
}

export type CodecToolServices = {
  transformText: (operation: string, input: string, key?: string, charset?: CodecCharset) => string;
};

export function CodecTool({ t, services, active = true, onDirtyChange }: {
  t: (typeof copy)["zh"]; services: CodecToolServices; active?: boolean; onDirtyChange?: (dirty: boolean) => void;
}) {
  const [input, setInput, inputReady] = useStoredState("codec.input.v2", "");
  const [output, setOutput, outputReady] = useStoredState("codec.output.v2", "");
  const [operation, setOperation] = useStoredState("codec.operation", "urle");
  const [selectedFormat, setSelectedFormat] = useStoredState("codec.selectedFormat", "url");
  const [charset, setCharset] = useStoredState<CodecCharset>("codec.charset", "utf-8", isCodecCharset);
  const [directOperation, setDirectOperation] = useStoredState("codec.directOperation", "autocodec");
  const [error, setError] = React.useState("");
  const [shift, setShift] = React.useState("3");
  const [letterKey, setLetterKey] = React.useState("");
  const [rails, setRails] = React.useState("3");
  const [columns, setColumns] = React.useState("4");
  const hasCustomParameters = shift !== "3" || letterKey.length > 0 || rails !== "3" || columns !== "4";
  useWorkspaceDirtyState(hasCustomParameters, onDirtyChange);
  const [quickResult, setQuickResult] = React.useState<QuickDecodeResult | null>(null);
  const [selectedCandidate, setSelectedCandidate] = React.useState(0);
  const [candidatePage, setCandidatePage] = React.useState(0);
  const [candidateQuery, setCandidateQuery] = React.useState("");
  const [inspection, setInspection] = React.useState<CodecTextInspection | null>(null);
  const [history, setHistory] = React.useState(emptyCodecHistory);
  useWorkspaceSessionData(Boolean(quickResult || inspection || history.previous.length || history.next.length));
  const { status: taskStatus, run: runTask, commit: commitTask, reset: resetTask, cancel: cancelTask } =
    useToolRuntime("codec", active, { background: true });
  const [taskKind, setTaskKind] = React.useState<CodecTask | null>(null);
  const task = taskStatus === "running" ? taskKind : null;
  const readingFile = task === "import";
  const english = t.waiting === "Waiting";
  const fileInputRef = React.useRef<HTMLInputElement>(null);
  const binaryInputRef = React.useRef<HTMLInputElement>(null);
  const binaryModeRef = React.useRef<Exclude<ImportMode, "text">>("hex");
  const textInputRef = React.useRef<HTMLTextAreaElement>(null);
  const textOutputRef = React.useRef<HTMLTextAreaElement>(null);
  const outputPanelRef = React.useRef<HTMLDivElement>(null);
  const candidateSection = React.useRef<HTMLElement>(null);
  const candidateHeading = React.useRef<HTMLElement>(null);
  const candidateOrigin = React.useRef<{ result: QuickDecodeResult; index: number } | null>(null);
  const candidateFocus = React.useRef<{ index: number; fromHistory: boolean } | null>(null);
  const candidatesId = React.useId();

  const focusCandidate = React.useCallback((index: number) => {
    const button = candidateSection.current?.querySelector<HTMLButtonElement>(`button[data-candidate-index="${index}"]`);
    if (!button) return false;
    button.closest("li")?.scrollIntoView({ block: "center", inline: "nearest" });
    button.focus({ preventScroll: true });
    return true;
  }, []);

  const focusCandidateSearch = React.useCallback(() => {
    const target = candidateSection.current?.querySelector<HTMLInputElement>(".codec-candidate-search input") ?? candidateHeading.current;
    target?.scrollIntoView({ block: "start" });
    target?.focus({ preventScroll: true });
  }, []);

  React.useLayoutEffect(() => {
    const target = candidateFocus.current;
    if (!active || !target) return;
    candidateFocus.current = null;
    if (focusCandidate(target.index)) return;
    if (target.fromHistory) textInputRef.current?.focus();
    else focusCandidateSearch();
  }, [active, candidatePage, candidateQuery, focusCandidate, focusCandidateSearch, quickResult]);
  const formats = React.useMemo<CodecFormat[]>(() => [
    { id: "url", label: "URL", forward: "urle", reverse: "urld", group: "basic" },
    { id: "base64", label: "Base64", forward: "b64e", reverse: "b64d", group: "basic" },
    { id: "base64url", label: "Base64URL", forward: "b64ue", reverse: "b64ud", group: "basic" },
    { id: "hex", label: "Hex", forward: "hex", reverse: "unhex", group: "basic" },
    { id: "binary", label: t.binaryBase, forward: "bin", reverse: "unbin", group: "basic" },
    { id: "octal", label: t.codecOctal, forward: "oct", reverse: "unoct", group: "basic" },
    { id: "decimal", label: t.codecDecimal, forward: "dec", reverse: "undec", group: "basic" },
    { id: "base32", label: "Base32", forward: "base32e", reverse: "base32d", group: "basic" },
    { id: "base32hex", label: "Base32Hex", forward: "base32hexe", reverse: "base32hexd", group: "basic" },
    { id: "base45", label: "Base45", forward: "base45e", reverse: "base45d", group: "basic" },
    { id: "base58", label: "Base58", forward: "base58e", reverse: "base58d", group: "basic" },
    { id: "ascii85", label: "Ascii85 (Base85)", forward: "ascii85e", reverse: "ascii85d", group: "basic" },
    { id: "z85", label: "Z85", forward: "z85e", reverse: "z85d", group: "basic" },
    { id: "base91", label: "Base91", forward: "base91e", reverse: "base91d", group: "basic" },
    { id: "emoji-base100", label: "Base100", forward: "emoji100e", reverse: "emoji100d", group: "basic" },
    { id: "base100", label: t.codecLegacyBase100, forward: "base100e", reverse: "base100d", group: "basic" },
    { id: "uuencode", label: "UUencode", forward: "uue", reverse: "uud", group: "basic" },
    { id: "xxencode", label: "XXencode", forward: "xxe", reverse: "xxd", group: "basic" },
    { id: "morse", label: t.codecMorse, forward: "morsee", reverse: "morsed", group: "basic" },
    { id: "unicode", label: "Unicode", forward: "unicode", reverse: "ununicode", group: "text" },
    { id: "codepoints", label: t.codecCodePoints, forward: "codepointse", reverse: "codepointsd", group: "text" },
    { id: "urlform", label: t.codecUrlForm, forward: "urlforme", reverse: "urlformd", group: "text" },
    { id: "quoted-printable", label: "Quoted-Printable", forward: "qpe", reverse: "qpd", group: "text" },
    { id: "escape", label: "Escape", forward: "escapee", reverse: "escaped", group: "text" },
    { id: "html", label: "HTML Entity", forward: "html", reverse: "unhtml", group: "text" },
    { id: "html-decimal", label: t.codecHtmlDecimal, forward: "htmldecimale", reverse: "unhtml", group: "text" },
    { id: "html-hex", label: t.codecHtmlHex, forward: "htmlhexe", reverse: "unhtml", group: "text" },
    { id: "shellcode", label: "Shellcode", forward: "shell", reverse: "unshell", group: "text" },
    { id: "zero-width", label: t.codecZeroWidth, forward: "zwe", reverse: "zwd", group: "text" },
    { id: "caesar", label: t.codecCaesar, forward: "caesare", reverse: "caesard", group: "classic" },
    { id: "vigenere", label: t.codecVigenere, forward: "vigeneree", reverse: "vigenered", group: "classic" },
    { id: "rot13", label: "ROT13", forward: "rot13", reverse: "rot13", group: "classic" },
    { id: "rot5", label: "ROT5", forward: "rot5", reverse: "rot5", group: "classic" },
    { id: "rot18", label: "ROT18", forward: "rot18", reverse: "rot18", group: "classic" },
    { id: "rot47", label: "ROT47", forward: "rot47", reverse: "rot47", group: "classic" },
    { id: "atbash", label: "Atbash", forward: "atbash", reverse: "atbash", group: "classic" },
    { id: "railfence", label: t.codecRailFence, forward: "railfencee", reverse: "railfenced", group: "classic" },
    { id: "scytale", label: t.codecScytale, forward: "scytalee", reverse: "scytaled", group: "classic" },
    { id: "bacon", label: t.codecBacon, forward: "bacone", reverse: "bacond", group: "classic" },
    { id: "a1z26", label: "A1Z26", forward: "a1z26e", reverse: "a1z26d", group: "classic" },
    { id: "polybius", label: t.codecPolybius, forward: "polybiuse", reverse: "polybiusd", group: "classic" },
    { id: "tap", label: t.codecTap, forward: "tape", reverse: "tapd", group: "classic" },
    { id: "nato", label: t.codecNato, forward: "natoe", reverse: "natod", group: "classic" },
    { id: "keyboard", label: t.codecKeyboard, forward: "qwee", reverse: "qwed", group: "classic" }
  ], [t]);
  const directOperations = React.useMemo<DirectOperation[]>(() => [
    { id: "detectjs", label: t.detectObfuscation, group: "detect" },
    { id: "gb18030d", label: "GB18030 Decode", group: "charset" },
    { id: "gbkd", label: "GBK Decode", group: "charset" },
    { id: "big5d", label: "Big5 Decode", group: "charset" },
    { id: "shiftjisd", label: "Shift_JIS Decode", group: "charset" },
    { id: "euckrd", label: "EUC-KR Decode", group: "charset" },
    { id: "utf16led", label: "UTF-16LE Decode", group: "charset" },
    { id: "utf16bed", label: "UTF-16BE Decode", group: "charset" },
    { id: "iso88591d", label: "ISO-8859-1 Decode", group: "charset" },
    { id: "windows1252d", label: "Windows-1252 Decode", group: "charset" },
    { id: "utf8hex", label: "UTF-8 → bytes", group: "charset" },
    { id: "utf16lehex", label: "UTF-16LE → bytes", group: "charset" },
    { id: "windows1252hex", label: "Windows-1252 → bytes", group: "charset" },
    { id: "rot13", label: "ROT13", group: "text" },
    { id: "reverse", label: t.reverse, group: "text" },
    { id: "upper", label: t.uppercase, group: "text" },
    { id: "lower", label: t.lowercase, group: "text" },
    { id: "markchars", label: t.codecMarkCharacters, group: "text" },
    { id: "stripzwsp", label: t.codecRemoveZeroSpace, group: "text" },
    { id: "stripspace", label: t.codecStripWhitespace, group: "text" },
    { id: "striplines", label: t.codecStripLines, group: "text" },
    { id: "newlineaspace", label: t.codecLinesToSpaces, group: "text" },
    { id: "uniquechars", label: t.codecUniqueChars, group: "text" },
    { id: "flipbits", label: t.codecFlipBits, group: "text" },
    { id: "nfkc", label: t.codecNormalize, group: "text" }
  ], [t]);
  const activeFormat = formats.find((item) => item.id === selectedFormat) ?? formats[0];
  const activeDirectOperation = directOperations.find((item) => item.id === directOperation) ?? directOperations[0];
  const preferDecode = formats.some((item) => item.reverse === operation);
  const hasContent = Boolean(input || output);
  const transposition = activeFormat.id === "railfence" || activeFormat.id === "scytale" ? activeFormat.id : undefined;
  const keyField = activeFormat.id === "caesar" ? { label: t.codecCaesarShift, value: shift, onChange: setShift }
    : transposition === "railfence" ? { label: t.codecRailKey, value: rails, onChange: setRails }
    : transposition === "scytale" ? { label: t.codecWidthKey, value: columns, onChange: setColumns }
    : activeFormat.id === "vigenere" ? { label: t.codecLetterKey, value: letterKey, onChange: setLetterKey }
    : undefined;
  const showCharset = isCodecByteFormat(activeFormat.reverse);
  const message = (caught: unknown) => caught instanceof CodecInputError ? t[caught.messageKey] : caught instanceof Error ? caught.message : String(caught);

  const runCodecTask = async <T,>(kind: CodecTask, work: (signal: AbortSignal) => Promise<T>, publish: (result: T) => void) => {
    resetTask();
    setTaskKind(kind);
    setError("");
    try {
      await runTask(async ({ signal, requestId }) => {
        try {
          const result = await work(signal);
          commitTask(requestId, () => publish(result));
        } catch (caught) {
          if (!signal.aborted) commitTask(requestId, () => setError(message(caught)));
          throw caught;
        }
      }, { stage: kind });
    } catch {
      // The runtime already reports errors and cancellations to the workspace.
    }
  };

  const run = async (nextOperation: string) => {
    if (!input || readingFile || !active) return;
    if (nextOperation === "markchars") setSelectedCandidate(-1);
    else setQuickResult(null);
    if (nextOperation === activeFormat.forward || nextOperation === activeFormat.reverse) setOperation(nextOperation);
    const size = input.length > MAX_CODEC_INPUT_BYTES ? input.length : new TextEncoder().encode(input).byteLength;
    if (size > MAX_CODEC_INPUT_BYTES) {
      resetTask();
      setOutput("");
      setError(t.input_is_limited_to_2_mib_for_this_operation);
      return;
    }
    const key = keyField?.value;
    const outputCharset = isCodecByteFormat(nextOperation) ? charset : undefined;
    if (size >= BACKGROUND_CODEC_INPUT_BYTES) {
      setOutput("");
      await runCodecTask("manual", async (signal) => {
        const response = await runWorkerTask<TransformTextRequest, TransformTextResponse>({
          createWorker: createCodecWorker,
          request: { input, operation: nextOperation, key, charset: outputCharset },
          signal, timeoutMs: 20_000,
        });
        if ("messageKey" in response) throw new CodecInputError(response.messageKey);
        return response.output;
      }, setOutput);
      return;
    }
    resetTask();
    try {
      setOutput(services.transformText(nextOperation, input, key, outputCharset));
      setError("");
    } catch (caught) {
      setOutput("");
      setError(message(caught));
    }
  };

  const runQuickDecode = async (source = input, fromHome = false) => {
    if (!source.trim() || (!fromHome && readingFile) || !active) return;
    await runCodecTask("quick", async (signal) => {
      const response = await runWorkerTask<QuickDecodeRequest, QuickDecodeResponse>({
        createWorker: createCodecWorker,
        request: { input: source, key: fromHome ? "" : letterKey.trim(), transposition: !fromHome && transposition ? { format: transposition, value: keyField!.value } : undefined },
        signal, timeoutMs: 20_000,
      });
      if ("messageKey" in response) throw new CodecInputError(response.messageKey);
      return response.result;
    }, (result) => {
      setQuickResult(result);
      setSelectedCandidate(result.decision === "decoded" ? 0 : -1);
      setCandidatePage(0);
      setCandidateQuery("");
      setOutput(result.decision === "decoded" ? result.candidates[0].value : "");
    });
  };

  const runTextInspection = async (source = input, fromHome = false) => {
    if (!source || (!fromHome && readingFile) || !active) return;
    if (source.length > MAX_CODEC_INPUT_BYTES || new TextEncoder().encode(source).byteLength > MAX_CODEC_INPUT_BYTES) {
      setError(t.input_is_limited_to_2_mib_for_this_operation);
      return;
    }
    await runCodecTask("inspect", async (signal) => {
      const response = await runWorkerTask<InspectTextRequest, InspectTextResponse>({
        createWorker: createCodecWorker, request: { input: source, inspect: true }, signal, timeoutMs: 20_000,
      });
      return response.inspection;
    }, setInspection);
  };

  const updateInput = (nextInput: string) => {
    candidateOrigin.current = null;
    candidateFocus.current = null;
    setInput(nextInput);
    setOutput("");
    setError("");
    setQuickResult(null);
    setInspection(null);
  };

  const startInputSession = (nextInput: string) => {
    setHistory(emptyCodecHistory);
    updateInput(nextInput);
  };

  const captureStage = (): CodecStage => ({
    input, output, quickResult, selectedCandidate, candidatePage: currentCandidatePage, candidateQuery, inspection,
    sourceCandidate: candidateOrigin.current?.result === quickResult ? candidateOrigin.current.index : null,
  });

  const applyToInput = (value: string, sourceCandidate: number | null = null) => {
    if (value !== input) {
      const stage = { ...captureStage(), sourceCandidate };
      setHistory(current => ({ previous: rememberCodecStage(current.previous, stage), next: [] }));
      resetTask();
      updateInput(value);
    }
    textInputRef.current?.focus();
  };

  const navigateHistory = (direction: "previous" | "next") => {
    const stage = history[direction].at(-1);
    if (!stage) return;
    const opposite = direction === "previous" ? "next" : "previous";
    const remaining = history[direction].slice(0, -1);
    const retained = rememberCodecStage(history[opposite], captureStage());
    setHistory(direction === "previous" ? { previous: remaining, next: retained } : { previous: retained, next: remaining });
    resetTask();
    updateInput(stage.input);
    setOutput(stage.output);
    setQuickResult(stage.quickResult);
    setSelectedCandidate(stage.selectedCandidate);
    setCandidatePage(stage.candidatePage);
    setCandidateQuery(stage.candidateQuery);
    setInspection(stage.inspection);
    if (stage.quickResult && stage.sourceCandidate !== null) {
      candidateOrigin.current = { result: stage.quickResult, index: stage.sourceCandidate };
      candidateFocus.current = { index: stage.sourceCandidate, fromHistory: true };
    } else {
      textInputRef.current?.focus();
    }
  };

  const resetParameters = () => {
    resetTask();
    setShift("3");
    setLetterKey("");
    setRails("3");
    setColumns("4");
    setError("");
    setOutput("");
    setQuickResult(null);
  };

  const selectCharacter = ({ textareaOffset, units }: CharacterOccurrence) => {
    const field = textInputRef.current;
    if (!field) return;
    revealTextareaSelection(field, textareaOffset, textareaOffset + units);
  };

  useHomeToolDraft("codec", active, {
    ready: inputReady && outputReady,
    hasExistingWork: Boolean(input || output || quickResult || inspection || task || history.previous.length || history.next.length),
    apply: (source, action) => {
      resetTask();
      startInputSession(source);
      if (action === "quickDecode") void runQuickDecode(source, true);
      if (action === "inspectText") void runTextInspection(source, true);
    },
  });
  const openFile = async (file?: File, mode: ImportMode = "text") => {
    if (!file || !active) return;
    const encodedSize = mode === "hex" ? Math.max(0, file.size * 3 - 1) : Math.ceil(file.size / 3) * 4;
    if (mode !== "text" && encodedSize > MAX_CODEC_INPUT_BYTES) {
      resetTask();
      setError(t.codecBinaryImportLimit);
      return;
    }
    if (file.size > MAX_CODEC_FILE_BYTES) {
      resetTask();
      setError(t.the_file_exceeds_the_16_mib_limit);
      return;
    }
    await runCodecTask("import", async (signal) => {
      const bytes = new Uint8Array(await file.arrayBuffer());
      signal.throwIfAborted();
      return mode === "hex" ? Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join(" ")
        : mode === "base64" ? encodeBytesAsBase64(bytes) : decodeTextWithBom(bytes, true);
    }, (value) => {
      startInputSession(value);
      if (mode !== "text") {
        setSelectedFormat(mode);
        setOperation(mode === "hex" ? "unhex" : "b64d");
      }
    });
  };

  const openBinaryFile = (mode: Exclude<ImportMode, "text">) => {
    binaryModeRef.current = mode;
    binaryInputRef.current?.click();
  };

  const downloadDecodedBytes = () => {
    if (!isCodecByteFormat(activeFormat.reverse)) return;
    if (input.length > MAX_CODEC_INPUT_BYTES) {
      setError(t.input_is_limited_to_2_mib_for_this_operation);
      return;
    }
    try {
      const bytes = readCodecBytes(activeFormat.reverse, input);
      downloadBlob(`decoded-${activeFormat.id}.bin`, new Blob([bytes.slice()], { type: "application/octet-stream" }));
      setError("");
    } catch (caught) { setError(message(caught)); }
  };

  const swap = () => {
    applyToInput(output);
    setOutput(input);
  };
  const formatGroups = { basic: t.codecBasic, text: t.codecText, classic: t.codecClassic };
  const directGroupLabels = { detect: t.codecFormat, charset: t.codecCharset, text: t.text_operations };
  const canRun = Boolean(input) && !readingFile;
  const reasonLabels = {
    words: t.codecSignalWords, letterPatterns: t.codecSignalPatterns, chinese: t.codecSignalChinese,
    structured: t.codecSignalStructure, bom: t.codecSignalBom,
    utf16Pattern: t.codecSignalUtf16Pattern, charsetGuess: t.codecSignalCharsetGuess
  };
  const methodLabels = React.useMemo<Readonly<Record<string, string>>>(() => ({
    Caesar: t.codecCaesar, "Vigenère": t.codecVigenere, Binary: t.binaryBase, Morse: t.codecMorse, Reverse: t.reverse,
    "Zero-width": t.codecZeroWidth, "Zero-width (inverted)": t.codecZeroWidthInverted, "Rail Fence": t.codecRailFence,
    "Scytale": t.codecScytale, "Bacon": t.codecBacon, "Polybius": t.codecPolybius, "Tap code": t.codecTap,
    "NATO": t.codecNato, "Unicode Code Points": t.codecCodePoints, "Octal Bytes": t.codecOctal,
    "Decimal Bytes": t.codecDecimal, "URL Form": t.codecUrlForm, "Base100 (legacy)": t.codecLegacyBase100
  }), [t]);
  const candidates = React.useMemo(() => (quickResult?.candidates ?? []).map((candidate, index) => ({
    candidate, index,
    path: candidate.steps.map(({ method, shift, parameter, charset: stepCharset }) => {
      const label = methodLabels[method] ?? method;
      if (stepCharset) return `${label} → ${codecCharsetLabels[stepCharset]}`;
      if (method === "Caesar") return `${label} · −${shift}`;
      return parameter === undefined ? label : `${label} · ${parameter}`;
    }).join(" → "),
  })), [methodLabels, quickResult]);
  const query = candidateQuery.normalize("NFKC").trim().toLowerCase();
  const filteredCandidates = React.useMemo(() => query ? candidates.filter(({ candidate, path }) =>
    candidate.value.normalize("NFKC").toLowerCase().includes(query) || path.normalize("NFKC").toLowerCase().includes(query) ||
    candidate.steps.some(({ method }) => method.toLowerCase().includes(query))) : candidates, [candidates, query]);
  const candidateCount = filteredCandidates.length;
  const currentCandidatePage = Math.min(candidatePage, Math.max(0, Math.ceil(candidateCount / CANDIDATES_PER_PAGE) - 1));
  const candidateStart = currentCandidatePage * CANDIDATES_PER_PAGE;
  const candidateEnd = Math.min(candidateStart + CANDIDATES_PER_PAGE, candidateCount);
  const { viewport: candidateList, moveRowFocus } = usePagedRowNavigation<HTMLOListElement>({
    page: currentCandidatePage, pageSize: CANDIDATES_PER_PAGE, rows: filteredCandidates,
    selector: "button[data-candidate-index]", onPageChange: setCandidatePage,
  });
  const selectedPosition = filteredCandidates.findIndex(({ index }) => index === selectedCandidate);
  const openCandidates = () => {
    if (selectedPosition < 0) {
      if (query) focusCandidateSearch();
      else {
        candidateHeading.current?.scrollIntoView({ block: "start" });
        candidateHeading.current?.focus({ preventScroll: true });
      }
      return;
    }
    const page = Math.floor(selectedPosition / CANDIDATES_PER_PAGE);
    if (page === currentCandidatePage) focusCandidate(selectedCandidate);
    else {
      candidateFocus.current = { index: selectedCandidate, fromHistory: false };
      setCandidatePage(page);
    }
  };
  const viewOutput = () => {
    outputPanelRef.current?.scrollIntoView({ block: "start" });
    textOutputRef.current?.focus({ preventScroll: true });
  };
  const selectCandidate = (candidate: QuickDecodeCandidate, index: number) => {
    setSelectedCandidate(index);
    setOutput(candidate.value);
  };
  const navigateCandidateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const entry = filteredCandidates[candidateStart];
    if (!entry || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
    if (event.key === "ArrowDown") {
      event.preventDefault();
      focusCandidate(entry.index);
    } else if (event.key === "Enter" && candidateCount === 1) {
      event.preventDefault();
      selectCandidate(entry.candidate, entry.index);
      viewOutput();
    }
  };
  const candidateRow = ({ candidate, index, path }: (typeof candidates)[number], position: number) => {
    const selected = selectedCandidate === index;
    return (
      <li key={index} data-selected={selected}>
        <button type="button" className="codec-candidate" aria-pressed={selected} data-candidate-index={index}
          aria-keyshortcuts={`${pagedRowShortcuts} Control+C Meta+C`}
          onClick={() => selectCandidate(candidate, index)}
          onKeyDown={event => {
            if (event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229) return;
            if ((event.ctrlKey || event.metaKey) && !event.altKey && !event.shiftKey && event.key.toLowerCase() === "c"
              && !event.repeat && event.currentTarget.ownerDocument.getSelection()?.isCollapsed !== false) {
              event.preventDefault();
              void copyText(candidate.value);
            } else moveRowFocus(event, position);
          }}>
          <span className="codec-candidate-method"><strong>{path}</strong>{index === 0 && quickResult?.decision === "decoded" && <span>{t.codecTopCandidate}</span>}</span>
          <code>{candidate.value.length > 160 ? `${candidate.value.slice(0, 160)}…` : candidate.value}</code>
          {candidate.signals.length > 0 && <small>{candidate.signals.map((signal) => reasonLabels[signal]).join(" · ")}</small>}
        </button>
        <div className="codec-candidate-actions">
          <AButton variant="text" size="small" aria-label={`${t.codecViewOutput} · ${path}`} onClick={() => {
            selectCandidate(candidate, index);
            viewOutput();
          }}>{t.codecViewOutput}</AButton>
          <AButton variant="text" size="small" aria-label={`${t.copy} · ${path}`} onClick={() => void copyText(candidate.value)}>{t.copy}</AButton>
          <AButton variant="text" size="small" aria-label={`${t.codecApplyCandidate} · ${path}`} onClick={() => applyToInput(candidate.value, index)}>{t.codecApplyCandidate}</AButton>
        </div>
      </li>
    );
  };

  return (
    <div className={`tool-grid codec-workbench codec-simple-workbench ${hasContent ? "has-codec" : "empty-codec"}`}>
      <div className="tool-panel wide-panel codec-simple-panel">
        <ToolPanelHeader
          title={t.encode_decode}
          actions={<>
            <AButton variant="outlined" loading={readingFile} onClick={() => fileInputRef.current?.click()}>{t.codecOpenFile}</AButton>
            <AButton variant="outlined" disabled={!output} onClick={swap}>{t.swapText}</AButton>
            <AButton variant="text" disabled={!hasContent && !readingFile && !error && !history.previous.length && !history.next.length}
              onClick={() => { resetTask(); startInputSession(""); }}>{t.clear}</AButton>
          </>}
        />
        <input className="hidden-file-input" ref={fileInputRef} type="file" aria-hidden="true" tabIndex={-1} accept=".txt,.log,.csv,.json,.xml,.html,.eml,text/*,message/rfc822,application/json" onChange={(event) => { const file = event.currentTarget.files?.[0]; event.currentTarget.value = ""; void openFile(file); }} />
        <input className="hidden-file-input" ref={binaryInputRef} type="file" aria-hidden="true" tabIndex={-1} onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          void openFile(file, binaryModeRef.current);
        }} />

        <div className="codec-simple-controls">
          <section className="codec-simple-operation-row">
            <label className="stack-label">{t.format}
              <ASelect
                aria-label={t.format}
                popupMatchSelectWidth
                showSearch
                filterOption={matchesCodecOption}
                value={activeFormat.id}
                onChange={(value) => { resetTask(); setSelectedFormat(String(value)); setError(""); }}
                options={(Object.keys(formatGroups) as CodecFormat["group"][]).map((group) => ({
                  label: formatGroups[group],
                  options: formats.filter((item) => item.group === group).map((item) => ({ value: item.id, label: item.label }))
                }))}
              />
            </label>
            <div className="codec-simple-primary-actions">
              <AButton variant="outlined" disabled={!canRun || task === "manual"} onClick={() => void run(activeFormat.forward)}>{t.encodeAction}</AButton>
              <AButton variant="outlined" disabled={!canRun || task === "manual"} onClick={() => void run(activeFormat.reverse)}>{t.decodeAction}</AButton>
              <AButton variant="filled" disabled={!canRun || !input.trim() || task === "quick"} loading={task === "quick"} onClick={() => void runQuickDecode()}>{t.codecQuickDecode}</AButton>
              <AButton variant="outlined" disabled={!canRun || task === "inspect"} loading={task === "inspect"} onClick={() => void runTextInspection()}>{t.codecInspect}</AButton>
              {task && <AButton variant="text" onClick={cancelTask}>{t.codecCancelTask}</AButton>}
              {task === "manual" && <span className="codec-inspection-status" role="status">{t.running}</span>}
            </div>
          </section>
          {showCharset && (
            <div className="codec-simple-operation-row">
              <label className="stack-label codec-key-field codec-charset-field">
                {t.codecOutputCharset}
                <ASelect aria-label={t.codecOutputCharset} popupMatchSelectWidth value={charset}
                  options={Object.entries(codecCharsetLabels).map(([value, label]) => ({ value, label }))}
                  onChange={(value) => {
                    if (!isCodecCharset(value)) return;
                    resetTask();
                    setCharset(value);
                    setError("");
                    setOutput("");
                    setQuickResult(null);
                  }} />
              </label>
              <AButton variant="text" disabled={!canRun} onClick={downloadDecodedBytes}>{t.codecDecodedBytes}</AButton>
            </div>
          )}
          {keyField && (
            <label className="stack-label codec-key-field">
              {keyField.label}
              <ATextField value={keyField.value} inputMode={activeFormat.id === "vigenere" ? "text" : "numeric"}
                maxLength={activeFormat.id === "vigenere" ? 128 : 2} autoComplete="off" spellCheck={false}
                onChange={(event) => {
                  resetTask();
                  keyField.onChange(event.currentTarget.value);
                  setError("");
                  setOutput("");
                  setQuickResult(null);
                }} />
            </label>
          )}
          {hasCustomParameters && <div className="button-row compact-buttons">
            <AButton variant="text" onClick={resetParameters}>{t.codecResetParameters}</AButton>
          </div>}

          <details className="codec-extra-controls">
            <summary>{t.codecMoreOperations}</summary>
            <div className="codec-simple-operation-row">
              <label className="stack-label">{t.other_operation}
                <ASelect
                  aria-label={t.other_operation}
                  popupMatchSelectWidth
                  showSearch
                  filterOption={matchesCodecOption}
                  value={activeDirectOperation.id}
                  onChange={(value) => setDirectOperation(String(value))}
                  options={(Object.keys(directGroupLabels) as DirectOperation["group"][]).map((group) => ({
                    label: directGroupLabels[group],
                    options: directOperations.filter((item) => item.group === group).map((item) => ({ value: item.id, label: item.label }))
                  }))}
                />
              </label>
              <AButton variant="outlined" disabled={!canRun || task === "manual"} onClick={() => void run(activeDirectOperation.id)}>{t.run}</AButton>
            </div>
            <div className="codec-simple-primary-actions codec-file-actions" role="group" aria-label={t.codecOpenBinary}>
              <AButton variant="text" disabled={readingFile} onClick={() => openBinaryFile("hex")}>{t.codecFileAsHex}</AButton>
              <AButton variant="text" disabled={readingFile} onClick={() => openBinaryFile("base64")}>{t.codecFileAsBase64}</AButton>
            </div>
          </details>
        </div>

        {error && <ErrorNotice message={error} />}
        <div className="codec-editors">
          <div className="text-panel codec-simple-text-panel">
            <div className="text-panel-title">
              <span className="editor-shortcut-label"><strong>{t.inputText}</strong><kbd aria-hidden="true">Ctrl / ⌘ + Enter</kbd></span>
              <div className="mini-actions">
                <SampleButton toolId="codec" english={english} onLoad={(text) => {
                  resetTask();
                  startInputSession(text);
                  setSelectedFormat("base64");
                  setCharset("utf-8");
                  setOperation("b64d");
                }} />
                <AButton variant="text" disabled={!input} onClick={() => void copyText(input)}>{t.copyInput}</AButton>
                <AButton variant="text" disabled={!input} onClick={() => downloadTextFile(`codec-input-${Date.now()}.txt`, input, "text/plain;charset=utf-8")}>{t.download}</AButton>
              </div>
            </div>
            {(history.previous.length > 0 || history.next.length > 0) && <div className="codec-history-actions button-row compact-buttons"
              role="group" aria-label={t.codecInputHistory}>
              <AButton variant="text" disabled={!history.previous.length} onClick={() => navigateHistory("previous")}>{t.codecUndoInputStep}</AButton>
              <AButton variant="text" disabled={!history.next.length} onClick={() => navigateHistory("next")}>{t.codecRedoInputStep}</AButton>
            </div>}
            <AutoTextarea
              ref={textInputRef}
              className="codec-simple-textarea" aria-label={t.input_text}
              value={input} placeholder={t.textPlaceholder}
              onChange={(event) => {
                if (history.next.length) setHistory(current => ({ ...current, next: [] }));
                resetTask();
                updateInput(event.currentTarget.value);
              }}
              onRun={() => void run(preferDecode ? activeFormat.reverse : activeFormat.forward)}
            />
          </div>
          <div ref={outputPanelRef} className="text-panel codec-simple-text-panel">
            <div className="text-panel-title">
              <strong>{t.outputText}</strong>
              <div className="mini-actions">
                <AButton variant="text" disabled={!output} onClick={() => void copyText(output)}>{t.copyOutput}</AButton>
                <AButton variant="text" disabled={!output} onClick={() => downloadTextFile(`codec-output-${Date.now()}.txt`, output, "text/plain;charset=utf-8")}>{t.download}</AButton>
                <AButton variant="text" disabled={!output} onClick={() => applyToInput(output, quickResult && selectedCandidate >= 0 ? selectedCandidate : null)}>{t.codecApplyCandidate}</AButton>
                {quickResult && <AButton variant="text" aria-controls={candidatesId} onClick={openCandidates}>{t.codecCandidates}</AButton>}
              </div>
            </div>
            <AutoTextarea ref={textOutputRef} className="codec-simple-textarea" aria-label={t.output_text} value={output} readOnly />
          </div>
        </div>
        {inspection && <TextInspectionPanel t={t} input={input} result={inspection} onSelect={selectCharacter}
          onMark={() => void run("markchars")} onClose={() => setInspection(null)} />}
        {quickResult && (
          <section ref={candidateSection} className="codec-candidates" id={candidatesId} aria-label={t.codecCandidates}>
            <div className="codec-candidates-heading">
              <strong ref={candidateHeading} tabIndex={-1}>{t.codecCandidates}</strong>
              <span role="status">{t.codecAttemptCount.replace("{count}", String(quickResult.attempts))}</span>
            </div>
            {quickResult.decision !== "decoded" && <p role="status">{quickResult.decision === "readable" ? t.codecOriginalReadable : t.codecUncertain}</p>}
            {quickResult.candidates.length > CANDIDATES_PER_PAGE && (
              <ATextField className="codec-candidate-search" type="search" clearable aria-label={t.codecCandidateSearch}
                placeholder={t.codecCandidateSearch} value={candidateQuery} aria-keyshortcuts="ArrowDown Enter"
                onKeyDown={navigateCandidateSearch} onChange={(event) => {
                  setCandidateQuery(event.currentTarget.value);
                  setCandidatePage(0);
                }} />
            )}
            {query && selectedCandidate >= 0 && selectedPosition < 0 && <p className="tool-storage-note" role="status">{t.codecSelectedCandidateHidden}</p>}
            {candidateCount > 0 ? <PagedResults t={t} label={t.codecCandidates} page={currentCandidatePage} pageSize={CANDIDATES_PER_PAGE}
              total={candidateCount} scope={filteredCandidates} onPageChange={setCandidatePage} className="codec-candidates-pagination"
              rangeText={t.codecCandidateRange.replace("{start}", String(candidateStart + 1))
                .replace("{end}", String(candidateEnd)).replace("{total}", String(candidateCount))}>
              <ol ref={candidateList} role="list" start={candidateStart + 1}>
                {filteredCandidates.slice(candidateStart, candidateEnd).map((entry, index) => candidateRow(entry, candidateStart + index))}
              </ol>
            </PagedResults> : <div className="empty-state" role="status">{query ? t.codecNoMatchingCandidates : t.codecNoCandidate}</div>}
          </section>
        )}
      </div>
    </div>
  );
}
