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

type CopyFeedback = { id: number; trigger: HTMLElement | null } & (
  { kind: "success" } | { kind: "failure"; text: string }
);

let latestCopy = 0;
let feedback: CopyFeedback | null = null;
const listeners = new Set<() => void>();

export function subscribeCopyFeedback(listener: () => void) {
  listeners.add(listener);
  return () => { listeners.delete(listener); };
}

export function getCopyFeedback() {
  return feedback;
}

function setFeedback(value: CopyFeedback | null) {
  if (feedback === value) return;
  feedback = value;
  listeners.forEach(listener => listener());
}

export function dismissCopyFeedback(id: number) {
  if (feedback?.id === id) setFeedback(null);
}

export function clearCopyFeedback() {
  latestCopy += 1;
  setFeedback(null);
}

function beginCopy(showFeedback: boolean) {
  const focused = typeof document !== "undefined" ? document.activeElement : null;
  const trigger = typeof HTMLElement !== "undefined" && focused instanceof HTMLElement ? focused : null;
  return { id: ++latestCopy, showFeedback, trigger };
}

function finishCopy(attempt: ReturnType<typeof beginCopy>, ok: boolean, value: string) {
  const { id, showFeedback, trigger } = attempt;
  if (showFeedback && id === latestCopy && listeners.size) {
    setFeedback(ok ? { id, kind: "success", trigger } : { id, kind: "failure", text: value, trigger });
  }
  return ok;
}

function copyWithSelection(value: string) {
  if (typeof document === "undefined" || !document.body || typeof document.execCommand !== "function") return false;
  const previousFocus = document.activeElement;
  const editor = typeof HTMLTextAreaElement !== "undefined" && (
    previousFocus instanceof HTMLTextAreaElement || previousFocus instanceof HTMLInputElement
  ) ? previousFocus : null;
  const start = editor?.selectionStart;
  const end = editor?.selectionEnd;
  const direction = editor?.selectionDirection ?? undefined;
  const selection = document.getSelection?.();
  const anchor = selection?.anchorNode;
  const focus = selection?.focusNode;
  const anchorOffset = selection?.anchorOffset ?? 0;
  const focusOffset = selection?.focusOffset ?? 0;
  const textarea = document.createElement("textarea");
  textarea.value = value;
  textarea.setAttribute("readonly", "");
  textarea.style.position = "fixed";
  textarea.style.top = "-1000px";
  textarea.style.left = "-1000px";
  textarea.style.opacity = "0";
  try {
    document.body.appendChild(textarea);
    textarea.focus({ preventScroll: true });
    textarea.select();
    return document.execCommand("copy");
  } catch {
    return false;
  } finally {
    const restoreFocus = document.activeElement === textarea;
    textarea.remove();
    if (restoreFocus && typeof HTMLElement !== "undefined" && previousFocus instanceof HTMLElement && previousFocus.isConnected) {
      previousFocus.focus({ preventScroll: true });
    }
    if (restoreFocus) {
      try {
        if (editor?.isConnected && start != null && end != null) {
          editor.setSelectionRange(start, end, direction);
        } else if (anchor?.isConnected && focus?.isConnected) {
          selection?.setBaseAndExtent(anchor, anchorOffset, focus, focusOffset);
        }
      } catch {
        // A focus handler may have changed the selected text.
      }
    }
  }
}

async function writeText(value: string, attempt: ReturnType<typeof beginCopy>) {
  if (!value || attempt.id !== latestCopy) return false;
  let ok = false;
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(value);
      ok = true;
    }
  } catch {
    // The legacy path can still work when clipboard permission is denied.
  }
  if (!ok && attempt.id === latestCopy) ok = copyWithSelection(value);
  return finishCopy(attempt, ok, value);
}

/** Copy text in secure contexts and fall back for static file:// releases. */
export async function copyText(value: string, opts?: { feedback?: boolean }) {
  if (!value) return false;
  return writeText(value, beginCopy(opts?.feedback !== false));
}

/** Register the write during the click, even when the text is being prepared asynchronously. */
export async function copyPreparedText(text: Promise<string>) {
  const attempt = beginCopy(true);
  if (typeof ClipboardItem === "function" && navigator.clipboard?.write) {
    const blob = text.then(value => new Blob([value], { type: "text/plain" }));
    void blob.catch(() => {});
    try {
      await navigator.clipboard.write([new ClipboardItem({ "text/plain": blob })]);
      return finishCopy(attempt, true, "");
    } catch {
      // Use the existing text or selection path if the deferred write is unavailable.
    }
  }
  return writeText(await text, attempt);
}
