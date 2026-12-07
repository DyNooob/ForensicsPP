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
import { localizeAnalysisText, findingPresentation, severityLabel, type NoticeLevel, type PresentedFinding } from "../core/analysisPresentation";
import { getUiLang } from "../uiLang";
import { AButton } from "./ui";
import type { Translation } from "../i18n";
export function AnalysisNotice({ level, title, children, english = getUiLang() === "en" }: { level: NoticeLevel; title: string; children?: React.ReactNode; english?: boolean }) {
  return <div className={`analysis-notice finding-item ${level}`} data-severity={level}>
    <div className="analysis-notice-heading"><span className="analysis-severity">{severityLabel(level, english)}</span><strong>{title}</strong></div>
    {children && <div className="analysis-notice-body">{children}</div>}
  </div>;
}
export function FindingCard({ finding, english = getUiLang() === "en" }: { finding: PresentedFinding; english?: boolean }) {
  const item = findingPresentation(finding, english);
  return <AnalysisNotice level={item.level} title={item.title} english={english}>
    {item.explanation && item.explanation !== item.detail && <p>{item.explanation}</p>}
    {item.detail && <div className="analysis-evidence">{item.detail}</div>}
  </AnalysisNotice>;
}

export function WarningNotice({ text, level = "warn", english = getUiLang() === "en" }: { text: string; level?: NoticeLevel; english?: boolean }) {
  return <AnalysisNotice level={level} title={english ? (level === "info" ? "Analysis scope" : "Review required") : (level === "info" ? "分析范围说明" : "请关注此项")} english={english}>{localizeAnalysisText(text, english)}</AnalysisNotice>;
}

export function ErrorNotice({ message, title, children, english = getUiLang() === "en" }: {
  message: string;
  title?: string;
  children?: React.ReactNode;
  english?: boolean;
}) {
  const translated = localizeAnalysisText(message, english);
  const needsExplanation = !english && !/[\u3400-\u9fff]/.test(translated);
  return <div role="alert"><AnalysisNotice level="danger" title={title ?? (english ? "Operation failed" : "操作未完成")} english={english}>
    {needsExplanation ? "当前操作未能完成，请检查输入格式、文件完整性或所选参数后重试。具体原因可查看下方原始错误信息。" : translated}
    {needsExplanation && <details className="analysis-error-detail"><summary>原始错误信息</summary><code>{message}</code></details>}
    {children}
  </AnalysisNotice></div>;
}

export function FileOpenFeedback({ fileName, currentName, loading, cancelled = false, error, progress, onCancel, onRetry, t }: {
  fileName: string;
  currentName?: string;
  loading: boolean;
  cancelled?: boolean;
  error: string;
  progress?: string;
  onCancel?: () => void;
  onRetry?: () => void;
  t: Translation;
}) {
  const returnFocusPanel = React.useRef<HTMLElement | null>(null);
  const feedbackVisible = loading || cancelled || Boolean(error);
  const action = loading ? onCancel : onRetry;
  React.useLayoutEffect(() => {
    if (feedbackVisible && action) return;
    const panel = returnFocusPanel.current;
    returnFocusPanel.current = null;
    if (!panel || document.activeElement !== document.body) return;
    const picker = panel.querySelector<HTMLElement>("[data-file-open-picker]:not(:disabled)");
    if (picker?.getClientRects().length && !picker.closest("[hidden], [inert]")) {
      picker.focus({ preventScroll: true });
      picker.scrollIntoView({ block: "nearest" });
    }
  }, [action, feedbackVisible]);
  if (!feedbackVisible) return null;
  const retained = fileName && currentName ? t.localFileStillOpen.replace("{name}", () => currentName) : "";
  return <div className="file-open-state">
    {loading || cancelled ? <p className="tool-storage-note file-open-feedback" role="status"
      data-file-state={loading ? "opening" : "cancelled"}>
      {loading
        ? <>{t.openingLocalFile.replace("{name}", () => fileName)}{progress && ` · ${progress}`}</>
        : t.localFileOpenCancelled.replace("{name}", () => fileName)}
      {retained && <span className="file-open-retained">{retained}</span>}
    </p> : <div className="file-open-feedback">
      <ErrorNotice message={error} title={fileName ? t.failedToOpenLocalFile.replace("{name}", () => fileName) : undefined} english={t.waiting === "Waiting"}>
        {retained && <p>{retained}</p>}
      </ErrorNotice>
    </div>}
    {action && <AButton className="file-open-action" variant="outlined" onClick={action}
      onFocus={event => { returnFocusPanel.current = event.currentTarget.closest(".tool-panel"); }}
      onBlur={event => { if (event.relatedTarget) returnFocusPanel.current = null; }}>
      {loading ? t.cancelEdit : t.retryLocalFile}
    </AButton>}
  </div>;
}

export function FileSelectionSummary({ names, label }: { names: readonly string[]; label: string }) {
  if (!names.length) return null;
  const heading = label.replace("{count}", () => String(names.length));
  if (names.length === 1) return <p className="tool-storage-note file-open-feedback">{heading} · {names[0]}</p>;
  return <details className="tool-storage-note file-open-feedback">
    <summary>{heading}</summary>
    <ul>{names.map((name, index) => <li key={`${index}:${name}`}>{name}</li>)}</ul>
  </details>;
}
