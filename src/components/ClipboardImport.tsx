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
import { createPortal } from "react-dom";
import { CloseOutlined } from "@ant-design/icons";
import { AButton } from "./ui";
import { acceptsClipboardFile, filesFromClipboard, insertClipboardText, readClipboardPayload, requestClipboardImport } from "../utils/clipboardImport";
import { analyzerForEvidenceInput, captureEvidence, evidenceInputForSelection, handoffEvidenceInput } from "../core/evidence/inbox";
import { evidenceIdForFile } from "../core/evidence/identity";
import { useEvidenceInboxCount } from "../app/useEvidenceInbox";
import { rememberEvidenceFiles } from "../features/reporter/evidence";
import { launchTarget } from "../core/launchTarget";
import { saveHomeToolDraft } from "../app/useHomeToolDraft";
import { canChooseFolder, captureDropSources, dropContainsDirectory, readDropSources } from "../utils/droppedFiles";
import { restoreWorkbenchFocus } from "../app/useCommandPalette";
import type { ToolNavigationOptions } from "../app/useToolNavigation";
import { copy } from "../i18n";
import type { ToolId } from "../config/app";

function PasteIcon() {
  return <svg width="1em" height="1em" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M9 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3" /><rect x="9" y="2" width="6" height="6" rx="1.5" /><path d="M8 12h8M8 16h6" /></svg>;
}

const insideDialog = (target: EventTarget | null) => target instanceof Element
  && Boolean(target.closest('.ant-modal-wrap, .ant-modal-mask, .ant-drawer, dialog, [role="dialog"]'));

const nativeFileInput = (target: EventTarget | null) => target instanceof HTMLInputElement
  && target.type === "file" && !target.disabled;

const acceptsAnyFile = new Set<ToolId>(["hash", "binary", "firmware", "bulk"]);

export function PasteButton({ english, iconOnly = false }: { english: boolean; iconOnly?: boolean }) {
  const label = english ? "Paste image, file or text" : "粘贴图片、文件或文字";
  const shared = {
    "data-workbench-launcher": "paste",
    "aria-label": label,
    title: `${label} · Ctrl/Cmd+V`,
    onMouseDown: (event: React.MouseEvent<HTMLElement>) => event.preventDefault(),
    onClick: requestClipboardImport
  };
  if (iconOnly) return <button {...shared} type="button" className="top-action-icon clipboard-paste-button"><PasteIcon /></button>;
  return <AButton {...shared} className="clipboard-paste-button" variant="outlined" icon={<PasteIcon />}>{english ? "Paste" : "粘贴"}</AButton>;
}

type FilePickerMode = "files" | "folder";
export type WorkbenchFilePicker = (trigger: HTMLElement | null, mode: FilePickerMode) => void;
type PickerRequest = { tool: ToolId; trigger: HTMLElement | null; mode: FilePickerMode };
type ImportSource = "upload" | "paste" | "drop";
type ImportError = "importUnreadable" | "importClipboardEmpty" | "importClipboardUnavailable" | "evidenceFolderEmpty" | "evidenceFolderUnreadable";
export type EvidenceImportSelection = { keys: ReadonlySet<string>; unreadable: number };
type ImportNotice = { tool: ToolId } & (
  | { kind: "file"; name: string }
  | { kind: "batch"; selection: EvidenceImportSelection; trigger: HTMLElement | null }
  | { kind: "error"; message: ImportError; trigger: HTMLElement | null }
);

function importSelection(files: readonly File[], unreadable = 0): EvidenceImportSelection {
  return { keys: new Set(files.map(evidenceIdForFile)), unreadable };
}

export function WorkbenchImport({ picker, statusHost, activeTool, english, enabled, onSelectTool, onOpenFiles }: {
  picker: React.Ref<WorkbenchFilePicker>;
  statusHost: HTMLDivElement | null;
  activeTool: ToolId; english: boolean; enabled: boolean;
  onSelectTool: (tool: ToolId, options?: ToolNavigationOptions) => void;
  onOpenFiles: (trigger: HTMLElement | null, selection: EvidenceImportSelection) => void;
}) {
  const [notice, setNotice] = React.useState<ImportNotice | null>(null);
  const evidenceCount = useEvidenceInboxCount();
  const [dropHint, setDropHint] = React.useState(false);
  const [readingFolder, setReadingFolder] = React.useState(false);
  const [menu, setMenu] = React.useState<{ x: number; y: number } | null>(null);
  const menuButton = React.useRef<HTMLButtonElement>(null);
  const fileInput = React.useRef<HTMLInputElement>(null);
  const folderInput = React.useRef<HTMLInputElement>(null);
  const pendingPicker = React.useRef<PickerRequest | null>(null);
  const state = React.useRef({ activeTool, enabled, onSelectTool, onOpenFiles });
  state.current = { activeTool, enabled, onSelectTool, onOpenFiles };
  const operation = React.useRef(0);
  const dropRead = React.useRef<AbortController | null>(null);
  const folderTrigger = React.useRef<HTMLElement | null>(null);
  const cancelDropRead = React.useCallback(() => {
    dropRead.current?.abort();
    dropRead.current = null;
    folderTrigger.current = null;
    setReadingFolder(false);
  }, []);
  const t = copy[english ? "en" : "zh"];
  const showError = React.useCallback((message: ImportError, trigger: HTMLElement | null) => {
    setNotice({ kind: "error", message, trigger, tool: state.current.activeTool });
  }, []);
  const root = () => document.querySelector<HTMLElement>(`[data-tool-id="${state.current.activeTool}"]:not([hidden])`);
  React.useImperativeHandle(picker, () => (trigger, mode) => {
    const input = (mode === "folder" ? folderInput : fileInput).current;
    if (!input) return;
    pendingPicker.current = { tool: state.current.activeTool, trigger, mode };
    input.value = "";
    input.click();
  }, []);
  React.useEffect(() => {
    pendingPicker.current = null;
  }, [activeTool]);

  const importFiles = React.useCallback(async (selection: File[], source: ImportSource, request: number, openingControl?: HTMLElement | null) => {
    const files = [...new Set(selection)];
    if (!files.length || !state.current.enabled) return;
    const initialTool = state.current.activeTool;
    const focused = document.activeElement;
    const trigger = openingControl ?? (focused instanceof HTMLElement && focused !== document.body ? focused : null);
    const findInput = () => root()?.querySelector<HTMLInputElement>('input[type="file"]:not([webkitdirectory]):not(:disabled)');
    const current = findInput();
    const selectedInput = evidenceInputForSelection(files);
    const directBatch = Boolean(files.length > 1 && current?.multiple && initialTool !== "home" && initialTool !== "sqlite"
      && !(initialTool === "browserartifacts" && selectedInput?.companionFiles?.length)
      && files.every(file => acceptsClipboardFile(current.accept, file)));
    const review = () => {
      setNotice(null);
      state.current.onOpenFiles(trigger, importSelection(files));
    };
    captureEvidence(files, source, source === "upload" && initialTool === "home" && selectedInput ? "home" : undefined);
    if (!selectedInput && !directBatch) { review(); return; }
    const inputBundle = selectedInput ?? { file: files[0] };
    const file = inputBundle.file;
    const { target, fromContent } = directBatch || (acceptsAnyFile.has(initialTool) && current)
      ? { target: initialTool, fromContent: false }
      : await analyzerForEvidenceInput(inputBundle);
    if (request !== operation.current || !state.current.enabled || initialTool !== state.current.activeTool) return;
    const input = findInput();
    const useCurrent = initialTool !== "home" && (initialTool === target
      || (!fromContent && Boolean(input && acceptsClipboardFile(input.accept, file))));
    if (!directBatch && inputBundle.companionFiles?.length && target !== "sqlite") { review(); return; }
    const destination = input && useCurrent ? initialTool : target;
    if (input && useCurrent) {
      const transfer = new DataTransfer();
      (input.multiple ? files : [file]).forEach((file) => transfer.items.add(file));
      input.files = transfer.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } else {
      if (directBatch) { review(); return; }
      handoffEvidenceInput(inputBundle, initialTool, target);
      state.current.onSelectTool(target, { sourceTrigger: trigger });
      requestAnimationFrame(() => rememberEvidenceFiles(document.querySelector(`[data-tool-id="${target}"]`), [file]));
    }
    setNotice(files.length > 1
      ? { kind: "batch", tool: destination, selection: importSelection(files), trigger: destination === initialTool ? trigger : null }
      : { kind: "file", tool: destination, name: file.name });
  }, []);
  const acceptFiles = React.useCallback((files: File[], source: ImportSource, trigger?: HTMLElement | null) => {
    cancelDropRead();
    const run = ++operation.current;
    void importFiles(files, source, run, trigger).catch(() => {
      if (run !== operation.current) return;
      showError("importUnreadable", trigger ?? null);
    });
  }, [cancelDropRead, importFiles, showError]);

  const finishPicker = React.useCallback((mode: FilePickerMode, files: File[]) => {
    const pending = pendingPicker.current;
    if (pending?.mode !== mode) return;
    pendingPicker.current = null;
    if (pending.tool !== state.current.activeTool || !state.current.enabled) return;
    if (!files.length) {
      const request = operation.current;
      // Let the responsive toolbar settle if the window changed while the chooser was open.
      requestAnimationFrame(() => {
        if (request === operation.current && !pendingPicker.current && pending.tool === state.current.activeTool && state.current.enabled) {
          restoreWorkbenchFocus(pending.trigger, ["open-files", "search", "toolbar-more"]);
        }
      });
    } else if (mode === "folder") {
      cancelDropRead();
      operation.current++;
      setNotice(null);
      captureEvidence(files, "upload");
      state.current.onOpenFiles(pending.trigger, importSelection(files));
    } else {
      acceptFiles(files, "upload", pending.trigger);
    }
  }, [acceptFiles, cancelDropRead]);
  const readPickerFiles = (input: HTMLInputElement, mode: FilePickerMode) => {
    const files = Array.from(input.files ?? []);
    input.value = "";
    finishPicker(mode, files);
  };
  React.useEffect(() => {
    const files = fileInput.current;
    const folder = folderInput.current;
    const cancelFiles = () => finishPicker("files", []);
    const cancelFolder = () => finishPicker("folder", []);
    files?.addEventListener("cancel", cancelFiles);
    folder?.addEventListener("cancel", cancelFolder);
    return () => {
      files?.removeEventListener("cancel", cancelFiles);
      folder?.removeEventListener("cancel", cancelFolder);
    };
  }, [finishPicker]);
  const read = React.useCallback(async () => {
    setMenu(null);
    if (!state.current.enabled) return;
    cancelDropRead();
    const request = ++operation.current;
    const tool = state.current.activeTool;
    const openingControl = document.activeElement instanceof HTMLElement ? document.activeElement : null;
    try {
      const { files, text } = await readClipboardPayload();
      if (request !== operation.current || tool !== state.current.activeTool || !state.current.enabled) return;
      if (files.length) { await importFiles(files, "paste", request, openingControl); return; }
      if (text) {
        setNotice(null);
        const focused = document.activeElement;
        const editable = focused instanceof HTMLTextAreaElement || focused instanceof HTMLInputElement && ["text", "search", "url", "tel", "password"].includes(focused.type);
        const field = editable && !focused.readOnly && !focused.disabled ? focused : root()?.querySelector<HTMLTextAreaElement>('textarea:not([readonly]):not(:disabled)');
        if (field) insertClipboardText(field, text);
        else {
          const target = launchTarget(text);
          saveHomeToolDraft(target, text);
          state.current.onSelectTool(target, { sourceTrigger: openingControl });
        }
        return;
      }
      showError("importClipboardEmpty", openingControl);
    } catch {
      if (request !== operation.current || tool !== state.current.activeTool || !state.current.enabled) return;
      showError("importClipboardUnavailable", openingControl);
    }
  }, [cancelDropRead, importFiles, showError]);

  React.useEffect(() => {
    let hintTimer: number | undefined;
    const hideDropHint = () => {
      window.clearTimeout(hintTimer);
      setDropHint(false);
    };
    const paste = (event: ClipboardEvent) => {
      if (!state.current.enabled || insideDialog(event.target)) return;
      const files = filesFromClipboard(event.clipboardData);
      if (!files.length) return; // Text paste retains the browser's editing behavior.
      event.preventDefault();
      acceptFiles(files, "paste");
    };
    // Workbench fallback after React's explicit drop zones; file drags must
    // still be canceled on a modal or backdrop to prevent browser navigation.
    const dragOver = (event: DragEvent) => {
      const transfer = event.dataTransfer;
      if (!transfer?.types.includes("Files")) return;
      if (event.defaultPrevented || nativeFileInput(event.target)) {
        hideDropHint();
        return;
      }
      event.preventDefault();
      if (!state.current.enabled || insideDialog(event.target)) {
        transfer.dropEffect = "none";
        hideDropHint();
        return;
      }
      transfer.dropEffect = "copy";
      setDropHint(true);
      window.clearTimeout(hintTimer);
      hintTimer = window.setTimeout(hideDropHint, 800);
    };
    const drop = (event: DragEvent) => {
      hideDropHint();
      const transfer = event.dataTransfer;
      if (!transfer?.types.includes("Files") || event.defaultPrevented || nativeFileInput(event.target)) return;
      event.preventDefault();
      if (!state.current.enabled || insideDialog(event.target)) return;
      const sources = captureDropSources(transfer);
      const folder = dropContainsDirectory(sources);
      cancelDropRead();
      const run = ++operation.current;
      const tool = state.current.activeTool;
      const controller = new AbortController();
      dropRead.current = controller;
      const target = event.target instanceof Element
        ? event.target.closest<HTMLElement>(".home-file-drop, .desktop-drop-zone, .pcap-drop-zone")
        : null;
      const focused = document.activeElement;
      const trigger = target ?? (focused instanceof HTMLElement && focused !== document.body ? focused : null);
      if (folder) {
        folderTrigger.current = trigger;
        setReadingFolder(true);
        setNotice(null);
      }
      const current = () => run === operation.current && !controller.signal.aborted
        && tool === state.current.activeTool && state.current.enabled;
      void readDropSources(sources, controller.signal).then(({ files, unreadable }) => {
        if (!current()) return;
        if (!files.length) {
          showError(unreadable ? "evidenceFolderUnreadable" : "evidenceFolderEmpty", trigger);
        } else if (folder || unreadable) {
          captureEvidence(files, "drop");
          setNotice(null);
          state.current.onOpenFiles(trigger, importSelection(files, unreadable));
        } else return importFiles(files, "drop", run, trigger);
      }).catch(() => {
        if (current()) showError("evidenceFolderUnreadable", trigger);
      }).finally(() => {
        if (dropRead.current === controller) {
          dropRead.current = null;
          folderTrigger.current = null;
          setReadingFolder(false);
        }
      });
    };
    const dragLeave = (event: DragEvent) => {
      if (!event.relatedTarget && (event.clientX <= 0 || event.clientY <= 0
        || event.clientX >= window.innerWidth || event.clientY >= window.innerHeight)) hideDropHint();
    };
    const context = (event: MouseEvent) => {
      if (!state.current.enabled || !(event.target instanceof Element) || window.getSelection()?.toString()) return;
      if (event.target.closest('input, textarea, [contenteditable="true"], a, button, img, pre, code, table, [role="dialog"]')) return;
      if (!event.target.closest('.tool-panel, .home-file-drop, .desktop-drop-zone, .home-hero')) return;
      event.preventDefault();
      setMenu({ x: Math.max(8, Math.min(event.clientX, window.innerWidth - 220)), y: Math.max(8, Math.min(event.clientY, window.innerHeight - 60)) });
    };
    document.addEventListener("paste", paste);
    document.addEventListener("contextmenu", context);
    window.addEventListener("forensicspp:clipboard-import", read);
    window.addEventListener("dragover", dragOver);
    window.addEventListener("drop", drop);
    window.addEventListener("dragleave", dragLeave);
    window.addEventListener("dragend", hideDropHint);
    return () => {
      document.removeEventListener("paste", paste);
      document.removeEventListener("contextmenu", context);
      window.removeEventListener("forensicspp:clipboard-import", read);
      window.removeEventListener("dragover", dragOver);
      window.removeEventListener("drop", drop);
      window.removeEventListener("dragleave", dragLeave);
      window.removeEventListener("dragend", hideDropHint);
      window.clearTimeout(hintTimer);
      dropRead.current?.abort();
      operation.current += 1;
    };
  }, [acceptFiles, cancelDropRead, importFiles, read, showError]);
  React.useEffect(() => {
    if (!menu) return;
    const previous = document.activeElement as HTMLElement | null;
    menuButton.current?.focus();
    const close = (event: Event) => { if (event.target instanceof Element && event.target.closest('.clipboard-context-menu')) return; setMenu(null); };
    const escape = (event: KeyboardEvent) => { if (event.key === "Escape") { setMenu(null); previous?.focus(); } };
    document.addEventListener("pointerdown", close);
    window.addEventListener("keydown", escape);
    window.addEventListener("scroll", close, true);
    return () => { document.removeEventListener("pointerdown", close); window.removeEventListener("keydown", escape); window.removeEventListener("scroll", close, true); };
  }, [menu]);
  React.useEffect(() => {
    operation.current += 1;
    cancelDropRead();
    setMenu(null);
    setDropHint(false);
  }, [activeTool, enabled, cancelDropRead]);
  React.useEffect(() => {
    setNotice(current => current?.tool === activeTool ? current : null);
  }, [activeTool]);
  React.useEffect(() => {
    if (!evidenceCount) setNotice(current => current?.kind === "batch" ? null : current);
  }, [evidenceCount]);
  React.useEffect(() => {
    if (notice?.kind !== "file") return;
    const timer = window.setTimeout(() => setNotice(null), 6000);
    return () => window.clearTimeout(timer);
  }, [notice]);
  const currentNotice = notice?.tool === activeTool && (notice.kind !== "batch" || evidenceCount > 0) ? notice : null;
  const message = currentNotice?.kind === "file" ? t.importFileReceived.replace("{name}", () => currentNotice.name)
    : currentNotice?.kind === "batch" ? t.importBatchReceived.replace("{count}", String(currentNotice.selection.keys.size))
    : currentNotice?.kind === "error" ? t[currentNotice.message] : "";
  return <>
    <input ref={fileInput} type="file" hidden aria-hidden="true" tabIndex={-1} multiple onChange={event => readPickerFiles(event.currentTarget, "files")} />
    {canChooseFolder() && <input ref={folderInput} type="file" hidden aria-hidden="true" tabIndex={-1} multiple {...{ webkitdirectory: "" }}
      onChange={event => readPickerFiles(event.currentTarget, "folder")} />}
    {dropHint && <div className="workbench-file-drop-hint" aria-hidden="true"><span>{english ? "Drop to import files" : "松开即可导入文件"}</span></div>}
    {statusHost && readingFolder && createPortal(<div className="clipboard-notice workbench-status-line workbench-folder-reading"><span role="status">{t.evidenceReadingFolder}</span>
      <AButton size="small" variant="text" onClick={() => {
        const trigger = folderTrigger.current;
        cancelDropRead();
        restoreWorkbenchFocus(trigger);
      }}>{t.evidenceCancelFolderRead}</AButton>
    </div>, statusHost)}
    {statusHost && currentNotice && createPortal(<div className="clipboard-notice workbench-status-line">
      <span role="status" className={currentNotice.kind === "file" ? "workbench-status-receipt" : undefined} title={message}>{message}</span>
      {currentNotice.kind === "batch" && <AButton size="small" variant="outlined" aria-haspopup="dialog"
        onClick={event => onOpenFiles(event.currentTarget, currentNotice.selection)}>{t.importViewFiles}</AButton>}
      {currentNotice.kind !== "file" && <AButton size="small" variant="text" aria-label={t.dismissNotice} title={t.dismissNotice}
        icon={<CloseOutlined aria-hidden="true" />} onClick={() => {
          setNotice(null);
          restoreWorkbenchFocus(currentNotice.trigger, ["workspace-return", "evidence-return"]);
        }} />}
    </div>, statusHost)}
    {menu && createPortal(<div className="clipboard-context-menu" role="menu" style={{ left: menu.x, top: menu.y }}><button ref={menuButton} type="button" role="menuitem" onClick={() => void read()}>{english ? "Paste image / file" : "粘贴图片 / 文件"}<kbd>Ctrl/Cmd+V</kbd></button></div>, document.body)}
  </>;
}
