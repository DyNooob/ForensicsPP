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
import { Modal } from "antd";
import { restoreWorkbenchFocus } from "../app/useCommandPalette";
import type { Translation } from "../i18n";
import { clearCopyFeedback, dismissCopyFeedback, getCopyFeedback, subscribeCopyFeedback } from "../utils/clipboard";
import { downloadTextFile } from "../utils/files";
import { AButton } from "./ui";

const PREVIEW_LENGTH = 16_384;

function CopyFailure({ id, text, trigger, inline, t }: {
  id: number;
  text: string;
  trigger: HTMLElement | null;
  inline: boolean;
  t: Translation;
}) {
  const [dialog, setDialog] = React.useState<"closed" | "open" | "closing">("closed");
  const toast = React.useRef<HTMLDivElement>(null);
  const preview = React.useRef<HTMLPreElement>(null);
  const truncated = text.length > PREVIEW_LENGTH;
  // Keep the preview boundary outside a surrogate pair.
  const previewText = truncated ? text.slice(0, PREVIEW_LENGTH).replace(/[\uD800-\uDBFF]$/, "") : text;

  React.useLayoutEffect(() => {
    if (trigger && trigger === document.activeElement && trigger !== document.body) {
      toast.current?.querySelector("button")?.focus({ preventScroll: true });
    }
  }, [trigger]);

  const dismiss = () => {
    if (getCopyFeedback()?.id !== id) return;
    dismissCopyFeedback(id);
    restoreWorkbenchFocus(trigger === document.body ? null : trigger);
  };
  const selectText = () => {
    const node = preview.current;
    if (!node) return;
    node.focus({ preventScroll: true });
    const selection = document.getSelection();
    const range = document.createRange();
    range.selectNodeContents(node);
    selection?.removeAllRanges();
    selection?.addRange(range);
  };

  return <>
    {dialog === "closed" && <div ref={toast} id="copy-toast" className={`copy-toast copy-toast--show copy-toast--actionable${inline ? " workbench-status-line" : ""}`}
      onKeyDown={event => {
        if (event.key === "Escape") {
          event.stopPropagation();
          dismiss();
        }
      }}>
      <span role="status">{t.copyUnavailable}</span>
      <div className="copy-feedback-actions">
        <AButton size="small" variant="outlined" onClick={() => setDialog("open")}>{t.copyRecoveryShow}</AButton>
        <AButton size="small" variant="text" aria-label={t.close} title={t.close}
          icon={<CloseOutlined aria-hidden="true" />} onClick={dismiss} />
      </div>
    </div>}
    {dialog !== "closed" && <Modal centered open={dialog === "open"} title={t.copyRecoveryTitle}
      width={640} zIndex={1250} className="structured-value-modal copy-recovery-modal" focusTriggerAfterClose={false}
      onCancel={() => setDialog("closing")} afterClose={dismiss}
      footer={<div className="copy-feedback-actions">
        <AButton variant="outlined" onClick={selectText}>{truncated ? t.copyRecoverySelectPreview : t.copyRecoverySelect}</AButton>
        <AButton variant="filled" onClick={() => downloadTextFile("clipboard.txt", text, "text/plain;charset=utf-8")}>
          {t.copyRecoverySave}
        </AButton>
      </div>}>
      <p className="tool-storage-note copy-recovery-note">{truncated ? t.copyRecoveryPartial : t.copyRecoveryHelp}</p>
      <pre ref={preview} tabIndex={0} aria-label={t.copyRecoveryTitle} className="structured-full-value">{previewText}</pre>
    </Modal>}
  </>;
}

export function ClipboardFeedback({ workspace, statusHost, workbenchActive, t }: {
  workspace: string;
  statusHost: HTMLDivElement | null;
  workbenchActive: boolean;
  t: Translation;
}) {
  const feedback = React.useSyncExternalStore(subscribeCopyFeedback, getCopyFeedback, getCopyFeedback);
  React.useLayoutEffect(() => clearCopyFeedback, [workspace]);
  React.useEffect(() => {
    if (feedback?.kind !== "success") return;
    const timer = setTimeout(() => dismissCopyFeedback(feedback.id), 1500);
    return () => clearTimeout(timer);
  }, [feedback]);

  const trigger = feedback?.trigger;
  const inline = Boolean(statusHost && !trigger?.closest('[role="dialog"], dialog')
    && (workbenchActive || (trigger && statusHost.parentElement?.contains(trigger))));
  return createPortal(feedback?.kind === "failure"
    ? <CopyFailure key={feedback.id} {...feedback} inline={inline} t={t} />
    : <div id="copy-toast" className={feedback ? `copy-toast copy-toast--show${inline ? " workbench-status-line" : ""}` : "copy-toast"} role="status">
      {feedback && "✓ " + t.copyDone}
    </div>, inline && statusHost ? statusHost : document.body);
}
