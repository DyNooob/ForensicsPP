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
import { AButton } from "./ui";
import { acceptsClipboardFile, filesFromClipboard, insertClipboardText, readClipboardPayload, requestClipboardImport } from "../utils/clipboardImport";
import { analyzerForCapturedFile, captureEvidence, handoffCapturedEvidence } from "../core/evidence/inbox";
import { rememberEvidenceFiles } from "../features/reporter/evidence";
import { launchTarget } from "../core/launchTarget";
import { saveHomeToolDraft } from "../app/useHomeToolDraft";
import type { ToolId } from "../config/app";

function PasteIcon() {
  return <svg width="1em" height="1em" viewBox="0 0 24 24" fill="none" stroke="currentColor" strokeWidth="1.8" strokeLinecap="round" strokeLinejoin="round" aria-hidden="true"><path d="M9 5H6a2 2 0 0 0-2 2v13a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-3" /><rect x="9" y="2" width="6" height="6" rx="1.5" /><path d="M8 12h8M8 16h6" /></svg>;
}

export function PasteButton({ english, iconOnly = false }: { english: boolean; iconOnly?: boolean }) {
  const label = english ? "Paste image, file or text" : "粘贴图片、文件或文字";
  const shared = {
    "aria-label": label,
    title: `${label} · Ctrl/Cmd+V`,
    onMouseDown: (event: React.MouseEvent<HTMLElement>) => event.preventDefault(),
    onClick: requestClipboardImport
  };
  if (iconOnly) return <button {...shared} type="button" className="top-action-icon clipboard-paste-button"><PasteIcon /></button>;
  return <AButton {...shared} className="clipboard-paste-button" variant="outlined" icon={<PasteIcon />}>{english ? "Paste" : "粘贴"}</AButton>;
}

export function ClipboardImport({ activeTool, english, enabled, onSelectTool, onOpenFiles }: {
  activeTool: ToolId; english: boolean; enabled: boolean; onSelectTool: (tool: ToolId) => void; onOpenFiles: () => void;
}) {
  const [notice, setNotice] = React.useState("");
  const [multiple, setMultiple] = React.useState(false);
  const [menu, setMenu] = React.useState<{ x: number; y: number } | null>(null);
  const menuButton = React.useRef<HTMLButtonElement>(null);
  const state = React.useRef({ activeTool, english, enabled, onSelectTool });
  state.current = { activeTool, english, enabled, onSelectTool };
  const operation = React.useRef(0);
  const root = () => document.querySelector<HTMLElement>(`[data-tool-id="${state.current.activeTool}"]:not([hidden])`);
  const importFiles = React.useCallback(async (files: File[], request?: number) => {
    if (!files.length || !state.current.enabled) return;
    const run = request ?? ++operation.current;
    const initialTool = state.current.activeTool;
    const file = files[0];
    captureEvidence(files, "paste", "home");
    const { target, fromContent } = await analyzerForCapturedFile(file);
    if (run !== operation.current || !state.current.enabled || initialTool !== state.current.activeTool) return;
    const input = root()?.querySelector<HTMLInputElement>('input[type="file"]:not([webkitdirectory]):not(:disabled)');
    const useCurrent = initialTool !== "home" && (initialTool === target
      || ["hash", "binary", "firmware", "bulk"].includes(initialTool)
      || (!fromContent && Boolean(input && acceptsClipboardFile(input.accept, file))));
    if (input && useCurrent) {
      const transfer = new DataTransfer();
      (input.multiple ? files : [file]).forEach((file) => transfer.items.add(file));
      input.files = transfer.files;
      input.dispatchEvent(new Event("change", { bubbles: true }));
    } else {
      handoffCapturedEvidence(file, initialTool, target);
      state.current.onSelectTool(target);
      requestAnimationFrame(() => rememberEvidenceFiles(document.querySelector(`[data-tool-id="${target}"]`), [file]));
    }
    setMultiple(files.length > 1);
    setNotice(state.current.english ? (files.length > 1 ? `${files.length} files pasted. All are available in Evidence Inbox.` : `Pasted ${file.name}`) : (files.length > 1 ? `已粘贴 ${files.length} 个文件，全部可在证据收件箱中查看。` : `已粘贴 ${file.name}`));
  }, []);
  const read = React.useCallback(async () => {
    setMenu(null);
    if (!state.current.enabled) return;
    const request = ++operation.current;
    const tool = state.current.activeTool;
    try {
      const { files, text } = await readClipboardPayload();
      if (request !== operation.current || tool !== state.current.activeTool || !state.current.enabled) return;
      if (files.length) { await importFiles(files, request); return; }
      if (text) {
        const focused = document.activeElement;
        const editable = focused instanceof HTMLTextAreaElement || focused instanceof HTMLInputElement && ["text", "search", "url", "tel", "password"].includes(focused.type);
        const field = editable && !focused.readOnly && !focused.disabled ? focused : root()?.querySelector<HTMLTextAreaElement>('textarea:not([readonly]):not(:disabled)');
        if (field) insertClipboardText(field, text);
        else { const target = launchTarget(text); saveHomeToolDraft(target, text); state.current.onSelectTool(target); }
        return;
      }
      setMultiple(false);
      setNotice(state.current.english ? "No supported clipboard content. Copy an image or file, then try Ctrl/Cmd+V." : "剪贴板没有可读取的内容。请复制图片或文件，再按 Ctrl/Cmd+V。");
    } catch {
      if (request !== operation.current || tool !== state.current.activeTool || !state.current.enabled) return;
      setMultiple(false);
      setNotice(state.current.english ? "Clipboard access is unavailable. Click the page and press Ctrl/Cmd+V, or choose a file." : "浏览器暂未允许读取剪贴板。请点击页面后按 Ctrl/Cmd+V，或直接选择文件。");
    }
  }, [importFiles]);

  React.useEffect(() => {
    const paste = (event: ClipboardEvent) => {
      if (!state.current.enabled || (event.target instanceof Element && event.target.closest('.ant-modal, .ant-drawer, [role="dialog"]'))) return;
      const files = filesFromClipboard(event.clipboardData);
      if (!files.length) return; // Text paste retains the browser's editing behavior.
      event.preventDefault();
      void importFiles(files).catch(() => setNotice(state.current.english ? "Unable to read the pasted file. Try choosing it directly." : "无法读取粘贴的文件，请尝试直接选择文件。"));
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
    return () => { document.removeEventListener("paste", paste); document.removeEventListener("contextmenu", context); window.removeEventListener("forensicspp:clipboard-import", read); operation.current += 1; };
  }, [importFiles, read]);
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
    setMenu(null);
  }, [activeTool, enabled]);
  React.useEffect(() => {
    if (!notice || multiple) return;
    const timer = window.setTimeout(() => setNotice(""), 6000);
    return () => window.clearTimeout(timer);
  }, [notice, multiple]);
  return <>
    {notice && <div className="clipboard-notice" role="status"><span>{notice}</span>{multiple && <AButton size="small" onClick={onOpenFiles}>{english ? "View files" : "查看文件"}</AButton>}<AButton size="small" variant="text" onClick={() => setNotice("")} aria-label={english ? "Dismiss clipboard message" : "关闭粘贴提示"}>×</AButton></div>}
    {menu && createPortal(<div className="clipboard-context-menu" role="menu" style={{ left: menu.x, top: menu.y }}><button ref={menuButton} type="button" role="menuitem" onClick={() => void read()}>{english ? "Paste image / file" : "粘贴图片 / 文件"}<kbd>Ctrl/Cmd+V</kbd></button></div>, document.body)}
  </>;
}
