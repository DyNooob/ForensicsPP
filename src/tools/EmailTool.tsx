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

import { ErrorNotice, FileOpenFeedback } from "../components/AnalysisNotice";
import { copyText } from "../utils/clipboard";
import React from "react";
import { Modal } from "antd";
import { AutoTextarea } from "../components/AutoTextarea";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { AButton, ALinearProgress, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import {
  emailAttachmentPreferredExtension,
  emailSummaryValue,
} from "../features/email/workbench";
import { buildEmailEnvelope } from "../features/email/envelope";
import { EmailBytePreview } from "../features/email/BytePreview";
import { indexEmailRawHeaders, RAW_EMAIL_HEADER_LIMIT } from "../features/email/rawHeaders";
import type { EmailWorkerRequest } from "../features/email/email.worker";
import { isMsgFile } from "../features/email/msg";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData, useWorkspaceDirtyState } from "../core/runtime/workspaceActivity";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { copy } from "../i18n";
import type { EmailAnalysis, EmailHeaderSpan } from "../models";
import { downloadBlob, downloadJsonFile, downloadTextFile, formatBytes, limitReportText } from "../utils/files";
import { hashBytesInWorker, hashFileInWorker } from "../features/hash/task";
import { useAnalysisReview } from "../utils/useAnalysisReview";
import { runWorkerTask } from "../utils/workerTask";
import { takeToolDropFiles } from "../utils/droppedFiles";

const EMAIL_FILE_LIMIT = 64 * 1024 * 1024;
const MAX_EMAIL_TEXT_INPUT_BYTES = 16 * 1024 * 1024;
const MAX_PERSISTED_EMAIL_BYTES = 8 * 1024 * 1024;
const MAX_PERSISTED_EMAIL_BODY_CHARS = 512 * 1024;
export const MAX_EMAIL_HTML_PREVIEW_CHARS = 2 * 1024 * 1024;

export function limitEmailHtmlPreview(value: string) {
  return value.slice(0, MAX_EMAIL_HTML_PREVIEW_CHARS);
}
type EmailWorkerResult = { analysis: EmailAnalysis; source: string };
type EmailWorkspace = {
  input: string;
  sourceFormat: "eml" | "msg";
  sourceBytes: Uint8Array | null;
  sourceBlob?: Blob;
  sourceName?: string;
  sourceSha256?: string;
  bodyTextPartial?: boolean;
  bodyHtmlPartial?: boolean;
  parsed: EmailAnalysis;
};
type EmailSection = "summary" | "route" | "body" | "attachments" | "headers";
type EmailDetail = { kind: "header"; name: string; text: string; index?: number } | { kind: "attachment"; index: number };
type NavigateRow = (event: React.KeyboardEvent<HTMLButtonElement>) => void;
type EmailReview = {
  section: EmailSection;
  bodyMode: "text" | "html";
  bodyQuery: string;
  bodyMatch: number;
  bodyPage: number;
  attachmentQuery: string;
  attachmentPage: number;
  headerQuery: string;
  headerPage: number;
  routePage: number;
  rawOpen: boolean;
};
const EMAIL_SECTIONS: EmailSection[] = ["summary", "route", "body", "attachments", "headers"];
const defaultReview: EmailReview = { section: "summary", bodyMode: "text", bodyQuery: "", bodyMatch: 0, bodyPage: 0, attachmentQuery: "",
  attachmentPage: 0, headerQuery: "", headerPage: 0, routePage: 0, rawOpen: false };
const PAGE_SIZE = 50;
const PREVIEW_CHARS = 20_000;
const MATCH_LIMIT = 1000;

function isEmailWorkspace(value: unknown): value is EmailWorkspace {
  if (!value || typeof value !== "object") return false;
  const saved = value as Partial<EmailWorkspace>;
  return typeof saved.input === "string" && (saved.sourceFormat === "eml" || saved.sourceFormat === "msg") &&
    Array.isArray(saved.parsed?.attachments) && Array.isArray(saved.parsed?.headers);
}

function isEmailReview(value: unknown): value is EmailReview {
  if (!value || typeof value !== "object") return false;
  const review = value as EmailReview;
  return EMAIL_SECTIONS.includes(review.section) && (review.bodyMode === "text" || review.bodyMode === "html")
    && typeof review.rawOpen === "boolean" && [review.bodyQuery, review.attachmentQuery, review.headerQuery].every(text => typeof text === "string")
    && (review.bodyPage === undefined || Number.isSafeInteger(review.bodyPage) && review.bodyPage >= 0)
    && [review.bodyMatch, review.attachmentPage, review.headerPage, review.routePage].every(page => Number.isSafeInteger(page) && page >= 0);
}

function persistableEmailWorkspace(value: EmailWorkspace): EmailWorkspace {
  let retained = 0;
  const inputBytes = new TextEncoder().encode(value.input).byteLength;
  const input = inputBytes > MAX_PERSISTED_EMAIL_BYTES ? "" : value.input;
  const sourceBlob = value.sourceBlob && value.sourceBlob.size <= MAX_PERSISTED_EMAIL_BYTES ? value.sourceBlob : undefined;
  const sourceBytes = value.sourceBytes && value.sourceBytes.byteLength <= MAX_PERSISTED_EMAIL_BYTES ? value.sourceBytes.slice() : null;
  const attachments = value.parsed.attachments.map((attachment) => {
    if (attachment.content.byteLength > 0 && retained + attachment.content.byteLength <= MAX_PERSISTED_EMAIL_BYTES) {
      retained += attachment.content.byteLength;
      return { ...attachment, content: attachment.content.slice() };
    }
    return { ...attachment, content: new Uint8Array() };
  });
  const bodyText = value.parsed.bodyText.slice(0, MAX_PERSISTED_EMAIL_BODY_CHARS);
  const bodyHtml = value.parsed.bodyHtml.slice(0, MAX_PERSISTED_EMAIL_BODY_CHARS);
  return { ...value, input, sourceBlob, sourceBytes, parsed: { ...value.parsed, bodyText, bodyHtml, attachments },
    bodyTextPartial: bodyText.length !== value.parsed.bodyText.length, bodyHtmlPartial: bodyHtml.length !== value.parsed.bodyHtml.length };
}

function normalizeStoredEmail(value: EmailWorkspace): EmailWorkspace {
  const legacyTextMarker = "\n\n[preview truncated for local storage]";
  const legacyHtmlMarker = "<!-- preview truncated for local storage -->";
  const text = value.parsed.bodyText;
  const html = value.parsed.bodyHtml;
  const legacyText = value.bodyTextPartial === undefined && text.length === MAX_PERSISTED_EMAIL_BODY_CHARS + legacyTextMarker.length && text.endsWith(legacyTextMarker);
  const legacyHtml = value.bodyHtmlPartial === undefined && html.length === MAX_PERSISTED_EMAIL_BODY_CHARS + legacyHtmlMarker.length && html.endsWith(legacyHtmlMarker);
  if (!legacyText && !legacyHtml) return value;
  return { ...value, bodyTextPartial: legacyText || value.bodyTextPartial, bodyHtmlPartial: legacyHtml || value.bodyHtmlPartial,
    parsed: { ...value.parsed, bodyText: legacyText ? text.slice(0, -legacyTextMarker.length) : text,
      bodyHtml: legacyHtml ? html.slice(0, -legacyHtmlMarker.length) : html } };
}

function attachmentAvailable(attachment: EmailAnalysis["attachments"][number]) {
  return attachment.content.byteLength === attachment.size;
}

function attachmentSignatureLabel(signature: string, unknownLabel: string) {
  return signature === "Unknown" ? unknownLabel : signature || "--";
}

function EmailResultTable<T>({ t, label, requestedPage, rows, headings, onPageChange, renderRow }: {
  t: (typeof copy)["zh"];
  label: string;
  requestedPage: number;
  rows: readonly T[];
  headings: string[];
  onPageChange: (page: number) => void;
  renderRow: (value: T, navigate: NavigateRow) => Parameters<typeof ResponsiveDataTable>[0]["rows"][number];
}) {
  const page = Math.min(requestedPage, Math.max(0, Math.ceil(rows.length / PAGE_SIZE) - 1));
  const first = page * PAGE_SIZE;
  const { viewport, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page, pageSize: PAGE_SIZE, rows, selector: ".email-value-action", onPageChange,
  });
  return <PagedResults t={t} label={label} page={page} pageSize={PAGE_SIZE} total={rows.length}
    scope={rows} onPageChange={onPageChange} className="email-pager">
    <ResponsiveDataTable label={label} scrollClassName="email-result-table" scrollRef={viewport} headings={headings}
      pagination={{ first, total: rows.length }} rows={rows.slice(first, first + PAGE_SIZE).map((value, offset) =>
        renderRow(value, event => moveRowFocus(event, first + offset)))} />
  </PagedResults>;
}

function textPageStarts(text: string) {
  const starts = [0];
  let start = 0;
  while (text.length - start > PREVIEW_CHARS) {
    const limit = start + PREVIEW_CHARS;
    const lastLineEnd = text.lastIndexOf("\n", limit - 1);
    const nextCode = text.charCodeAt(limit);
    start = lastLineEnd >= start + PREVIEW_CHARS / 2 ? lastLineEnd + 1
      : nextCode >= 0xdc00 && nextCode <= 0xdfff ? limit - 1 : limit;
    starts.push(start);
  }
  return starts;
}

function safeEmailFilename(value: string, fallback: string) {
  const cleaned = value
    .split(/[\\/]/)
    .pop()
    ?.replace(/[^\w.\-()[\] 一-龥]+/g, "_")
    .replace(/^_+|_+$/g, "") ?? "";
  return cleaned || fallback;
}

function sanitizeEmailHtml(value: string) {
  if (!value.trim()) return "";
  const truncated = value.length > MAX_EMAIL_HTML_PREVIEW_CHARS;
  const template = document.createElement("template");
  template.innerHTML = limitEmailHtmlPreview(value);
  template.content.querySelectorAll("script, iframe, object, embed, form, input, button, link, meta, style, base, template").forEach((node) => node.remove());
  template.content.querySelectorAll<HTMLElement>("*").forEach((node) => {
    for (const attribute of Array.from(node.attributes)) {
      if (/^on/i.test(attribute.name)) node.removeAttribute(attribute.name);
      if (/^(src|srcset|background|poster|action|formaction)$/i.test(attribute.name)) node.removeAttribute(attribute.name);
      if (attribute.name === "style" && /url\s*\(|expression\s*\(|behavior\s*:/i.test(attribute.value)) node.removeAttribute(attribute.name);
      if (/^(?:xlink:)?href$/i.test(attribute.name) && !attribute.value.trim().startsWith("#")) node.removeAttribute(attribute.name);
    }
  });
  if (truncated) {
    const notice = document.createElement("p");
    notice.textContent = "[HTML preview truncated]";
    notice.setAttribute("data-preview-limit", "true");
    template.content.append(notice);
  }
  const baseStyle = "body{margin:0;padding:18px;color:#182230;background:#fff;font:14px/1.65 system-ui,sans-serif;overflow-wrap:anywhere}img{max-width:100%;height:auto}pre{white-space:pre-wrap}table{max-width:100%;border-collapse:collapse}td,th{padding:6px;border:1px solid #d9e0e8}";
  return `<!doctype html><html><head><meta charset="utf-8"><meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'"><style>${baseStyle}</style></head><body>${template.innerHTML}</body></html>`;
}

const EMAIL_SAMPLE = `Received: from mail.spam.example (mail.spam.example [203.0.113.9])
\tby mx.victim.example with ESMTPS id ABC123
\tfor <user@victim.example>; Mon, 14 Mar 2026 08:21:11 +0000
From: "IT Support" <it-support@spam.example>
To: user@victim.example
Subject: Account verification required
Date: Mon, 14 Mar 2026 08:21:11 +0000
Message-ID: <20260314082111@spam.example>
Authentication-Results: mx.victim.example; spf=fail (sender IP 203.0.113.9 not authorized) smtp.mailfrom=spam.example; dkim=fail (signature did not verify) header.d=spam.example; dmarc=fail (policy=reject)

Dear user,

Please verify your account by visiting:
http://203.0.113.9/verify?token=abc123

Attachment: invoice.js
`;

export function EmailTool({ t, active = true, onDirtyChange }: { t: (typeof copy)["zh"]; active?: boolean; onDirtyChange?: (dirty: boolean) => void }) {
  const [draft, setDraft] = React.useState("");
  useWorkspaceDirtyState(draft.length > 0, onDirtyChange);
  const [editing, setEditing] = React.useState(false);
  const [result, setResult] = React.useState<EmailWorkspace | null>(null);
  const [review, setReview] = React.useState(defaultReview);
  const [draftError, setDraftError] = React.useState("");
  const [attemptName, setAttemptName] = React.useState("");
  const [isDropActive, setDropActive] = React.useState(false);
  const [field, setField] = React.useState<EmailDetail | null>(null);
  const [showOriginalHeader, setShowOriginalHeader] = React.useState(false);
  const [legacyHeaderIndex, setLegacyHeaderIndex] = React.useState<{ source: Blob; spans: EmailHeaderSpan[] | null }>();
  const [readingMatch, setReadingMatch] = React.useState<{ offset: number; length: number } | null>(null);
  const [attachmentHashes, setAttachmentHashes] = React.useState<Record<number, string>>({});
  const [attachmentJob, setAttachmentJob] = React.useState<number | "zip" | null>(null);
  const [attachmentError, setAttachmentError] = React.useState("");
  const inputRef = React.useRef<HTMLInputElement | null>(null);
  const recoveryInput = React.useRef<HTMLInputElement | null>(null);
  const rootRef = React.useRef<HTMLDivElement | null>(null);
  const sectionNavRef = React.useRef<HTMLElement | null>(null);
  const restoreSection = React.useRef<EmailSection | null>(null);
  const bodyRef = React.useRef<HTMLPreElement | null>(null);
  const restoreTextScroll = React.useRef<number | null>(null);
  const readBodyPageFromEnd = React.useRef(false);
  const draftRevision = React.useRef(0);
  const attachmentAbort = React.useRef<AbortController | null>(null);
  const runtime = useToolRuntime("email", active, { background: true });
  const loading = runtime.status === "running";
  const cancelled = runtime.status === "cancelled";
  const error = draftError || runtime.error?.error || "";
  const { section, bodyMode, bodyQuery, attachmentQuery, headerQuery, rawOpen } = review;
  const parsed = result?.parsed;
  const hasMessage = Boolean(parsed);
  const emlSource = React.useMemo(() => {
    if (!result || result.sourceFormat !== "eml") return null;
    if (result.sourceBlob) return result.sourceBlob;
    if (result.sourceBytes) return new Blob([result.sourceBytes.slice(0, RAW_EMAIL_HEADER_LIMIT).buffer]);
    return !result.sourceName && result.input ? new Blob([result.input.slice(0, RAW_EMAIL_HEADER_LIMIT)]) : null;
  }, [result]);
  React.useEffect(() => {
    if (!active || !parsed || parsed.rawHeaderSpans !== undefined || !emlSource || legacyHeaderIndex?.source === emlSource
      || (!rawOpen && field?.kind !== "header")) return;
    let current = true;
    void emlSource.slice(0, RAW_EMAIL_HEADER_LIMIT).arrayBuffer().then(buffer => {
      if (current) setLegacyHeaderIndex({ source: emlSource, spans: indexEmailRawHeaders(new Uint8Array(buffer), parsed.headers, parsed.rawSize) });
    }, () => { if (current) setLegacyHeaderIndex({ source: emlSource, spans: null }); });
    return () => { current = false; };
  }, [active, emlSource, field, legacyHeaderIndex, parsed, rawOpen]);
  const workspace = useAnalysisReview({
    id: "email",
    version: 2,
    isValidAnalysis: isEmailWorkspace,
    isValidReview: isEmailReview,
    review: result ? review : null,
    onRestore: (saved, position) => {
      setResult(normalizeStoredEmail(saved));
      const next = position ?? { ...defaultReview, bodyMode: saved.parsed.bodyText || !saved.parsed.bodyHtml ? "text" : "html" };
      setReview({ ...defaultReview, ...next });
      if (next.section !== "summary") restoreSection.current = next.section;
    },
  });

  useWorkspaceSessionData(Boolean(result && (workspace.state !== "saved" || result.parsed.rawSize > MAX_PERSISTED_EMAIL_BYTES
    || result.parsed.bodyText.length > MAX_PERSISTED_EMAIL_BODY_CHARS || result.parsed.bodyHtml.length > MAX_PERSISTED_EMAIL_BODY_CHARS)));

  function resetAttachmentWork() {
    attachmentAbort.current?.abort();
    attachmentAbort.current = null;
    setAttachmentJob(null);
    setAttachmentError("");
    setAttachmentHashes({});
  }

  function runEmailWorker<T>(request: EmailWorkerRequest, signal: AbortSignal, transfer: Transferable[] = []) {
    return runWorkerTask<EmailWorkerRequest, T>({
      createWorker: () => new Worker(new URL("../features/email/email.worker.ts", import.meta.url), { type: "module" }),
      request, transfer, signal, timeoutMs: 120_000,
    });
  }

  const analyze = async (source: File | string, restore = false) => {
    if (!active || typeof source === "string" && !source.trim()) return;
    runtime.cancel();
    const file = typeof source === "string" ? null : source;
    const name = restore ? result?.sourceName : file?.name;
    const startedDraftRevision = draftRevision.current;
    setAttemptName(file?.name ?? name ?? t.raw_eml_source);
    setDropActive(false);
    setDraftError("");
    try {
      await runtime.run(async ({ signal, requestId }) => {
        if (file && (!file.size || file.size > EMAIL_FILE_LIMIT)) throw new Error(t.emailInvalidFileSize);
        if (typeof source === "string" && new TextEncoder().encode(source).byteLength > MAX_EMAIL_TEXT_INPUT_BYTES) {
          throw new Error(t.pasted_email_text_is_limited_to_16_mib);
        }
        if (restore && file && !result?.sourceBlob && !result?.sourceBytes) {
          const expected = result?.sourceSha256;
          if (!expected || file.size !== result?.parsed.rawSize || (await hashFileInWorker(file, ["sha256"], { signal })).sha256 !== expected) {
            throw new Error(t.emailSourceMismatch);
          }
        }
        let output: EmailWorkerResult;
        let format: "eml" | "msg" = "eml";
        let sourceBlob: Blob | undefined;
        if (typeof source === "string") {
          output = await runEmailWorker<EmailWorkerResult>({ format, source }, signal);
        } else {
          const bytes = await source.arrayBuffer();
          signal.throwIfAborted();
          sourceBlob = source.size <= MAX_PERSISTED_EMAIL_BYTES ? new Blob([bytes], { type: source.type }) : source;
          if (restore && result) format = result.sourceFormat;
          else if (isMsgFile(source, new Uint8Array(bytes))) format = "msg";
          output = await runEmailWorker<EmailWorkerResult>({ format, bytes }, signal, [bytes]);
          if (format === "eml" && !output.analysis.headers.length && (/\.eml$/i.test(source.name) || !output.analysis.bodyText.trim())) {
            throw new Error(t.emailInvalidEml);
          }
        }
        signal.throwIfAborted();
        const next: EmailWorkspace = {
          input: output.source, sourceFormat: format, sourceBytes: null, parsed: output.analysis,
          sourceName: name, sourceBlob, sourceSha256: restore ? result?.sourceSha256 : undefined,
        };
        const saved = restore ? null : persistableEmailWorkspace(next);
        if (saved && file && !saved.sourceBlob) {
          const fingerprint = await hashFileInWorker(file, ["sha256"], { signal });
          saved.sourceSha256 = fingerprint.sha256;
          next.sourceSha256 = fingerprint.sha256;
        }
        runtime.commit(requestId, () => {
          resetAttachmentWork();
          setResult(next);
          setField(null);
          setLegacyHeaderIndex(undefined);
          if (!restore && typeof source === "string" && draftRevision.current === startedDraftRevision) {
            setDraft("");
            setEditing(false);
          }
          if (saved) {
            workspace.save(saved);
            restoreTextScroll.current = null;
            setReadingMatch(null);
            setReview({ ...defaultReview, bodyMode: next.parsed.bodyText || !next.parsed.bodyHtml ? "text" : "html" });
            publishAnalysisResult("email", buildEmailEnvelope(next.parsed, { sourceName: name ?? "pasted email",
              sourceSize: file?.size ?? next.parsed.rawSize, format }), file ? [file] : []);
          }
        });
      });
    } catch {
      // The runtime publishes failures and cancellations to the workspace.
    }
  };

  const analyzeRef = React.useRef(analyze);
  analyzeRef.current = analyze;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("email");
      if (handoff) void analyzeRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("email", consume);
  }, [active]);

  React.useEffect(() => () => {
    attachmentAbort.current?.abort();
  }, []);
  React.useEffect(() => {
    if (active) return;
    attachmentAbort.current?.abort();
    attachmentAbort.current = null;
    setAttachmentJob(null);
    setField(null);
  }, [active]);

  const changeReview = (changes: Partial<EmailReview>) => setReview(previous => ({ ...previous, ...changes }));
  const sectionNode = (target: EmailSection) => rootRef.current?.querySelector<HTMLElement>('[data-email-section="' + target + '"]');
  React.useLayoutEffect(() => {
    const navigation = sectionNavRef.current;
    const scroller = navigation?.closest<HTMLElement>(".tool-body");
    if (!active || !hasMessage || !navigation || !scroller) return;
    const updateInset = () => {
      const padding = Number.parseFloat(getComputedStyle(scroller).paddingBlockStart) || 0;
      scroller.style.setProperty("--email-scroll-top", `${-padding}px`);
      scroller.style.setProperty("--email-scroll-inset", `${Math.ceil(navigation.offsetHeight + 8)}px`);
    };
    updateInset();
    const observer = new ResizeObserver(updateInset);
    observer.observe(navigation);
    return () => {
      observer.disconnect();
      scroller.style.removeProperty("--email-scroll-top");
      scroller.style.removeProperty("--email-scroll-inset");
    };
  }, [active, hasMessage]);

  const jumpTo = (target: EmailSection) => {
    changeReview({ section: target, ...(target === "headers" ? { rawOpen: true } : {}) });
    const node = sectionNode(target);
    node?.scrollIntoView({ block: "start" });
    node?.focus({ preventScroll: true });
  };

  React.useEffect(() => {
    const target = restoreSection.current;
    if (!active || !result || !target) return;
    restoreSection.current = null;
    const animation = requestAnimationFrame(() => {
      rootRef.current?.querySelector<HTMLElement>('[data-email-section="' + target + '"]')?.scrollIntoView({ block: "start" });
    });
    return () => cancelAnimationFrame(animation);
  }, [active, result]);

  const clearEmail = () => {
    runtime.reset();
    resetAttachmentWork();
    workspace.clear();
    clearAnalysisResult("email");
    setResult(null);
    setDraft("");
    setEditing(false);
    setDraftError("");
    setAttemptName("");
    setReview(defaultReview);
    restoreTextScroll.current = null;
    setReadingMatch(null);
    setField(null);
    setLegacyHeaderIndex(undefined);
    if (inputRef.current) inputRef.current.value = "";
  };

  const clearDraft = () => {
    draftRevision.current += 1;
    setDraft("");
    setDraftError("");
  };

  const canDownloadSource = Boolean(result && (result.sourceBlob || result.sourceBytes ||
    (!result.sourceName && result.sourceFormat === "eml" && result.input.trim())));
  const downloadRawEmail = () => {
    if (!result || !canDownloadSource) return;
    const extension = result.sourceFormat;
    const name = result.sourceName || "email-source." + extension;
    if (result.sourceBlob) downloadBlob(name, result.sourceBlob);
    else if (result.sourceBytes) downloadBlob(name, new Blob([result.sourceBytes.slice().buffer]));
    else downloadTextFile(name, result.input, "message/rfc822;charset=utf-8");
  };

  const recover = () => {
    if (!result) return;
    if (result.sourceBlob) {
      void analyze(new File([result.sourceBlob], result.sourceName ?? "mail." + result.sourceFormat), true);
    } else if (result.sourceSha256) {
      recoveryInput.current?.click();
    } else if (result.sourceFormat === "msg" && result.sourceBytes) {
      void analyze(new File([result.sourceBytes.slice().buffer], "mail.msg"), true);
    } else if (result.input.trim() && !result.sourceName && result.sourceFormat === "eml") {
      void analyze(result.input, true);
    } else {
      inputRef.current?.click();
    }
  };
  const needsRecovery = Boolean(result && (result.bodyTextPartial || result.bodyHtmlPartial ||
    (result.sourceName && !canDownloadSource) || parsed?.attachments.some(attachment => !attachmentAvailable(attachment))));

  const fileNameFor = (attachment: EmailAnalysis["attachments"][number], index: number) => {
    const extension = emailAttachmentPreferredExtension(attachment);
    const name = safeEmailFilename(attachment.filename, "attachment-" + (index + 1) + "." + extension);
    return /\.[A-Za-z0-9]{1,12}$/.test(name) ? name : name + "." + extension;
  };
  const downloadAttachment = (attachment: EmailAnalysis["attachments"][number], index: number) => {
    if (!attachmentAvailable(attachment)) return;
    downloadBlob(fileNameFor(attachment, index), new Blob([attachment.content.slice().buffer],
      { type: attachment.contentType || "application/octet-stream" }));
  };

  const indexedAttachments = React.useMemo(() => parsed?.attachments.map((attachment, index) => ({ attachment, index })) ?? [], [parsed]);
  const filteredAttachments = React.useMemo(() => {
    const needle = attachmentQuery.trim().toLowerCase();
    return indexedAttachments.filter(({ attachment }) => !needle ||
      [attachment.filename, attachment.contentType, attachment.signature, attachmentSignatureLabel(attachment.signature, t.unknown)]
        .some(value => value.toLowerCase().includes(needle)));
  }, [indexedAttachments, attachmentQuery, t.unknown]);
  const allAttachmentsAvailable = filteredAttachments.length > 0 && filteredAttachments.every(({ attachment }) => attachmentAvailable(attachment));

  async function runAttachmentJob(job: number | "zip", run: (signal: AbortSignal) => Promise<void>) {
    if (!active || attachmentAbort.current) return;
    const controller = new AbortController();
    attachmentAbort.current = controller;
    setAttachmentJob(job);
    setAttachmentError("");
    try {
      await run(controller.signal);
    } catch (caught) {
      if (!controller.signal.aborted) setAttachmentError(caught instanceof Error ? caught.message : String(caught));
    } finally {
      if (attachmentAbort.current === controller) {
        attachmentAbort.current = null;
        setAttachmentJob(null);
      }
    }
  }

  const hashAttachment = (attachment: EmailAnalysis["attachments"][number], index: number) => {
    if (!attachmentAvailable(attachment) || attachmentHashes[index]) return;
    void runAttachmentJob(index, async signal => {
      const hash = (await hashBytesInWorker(attachment.content, ["sha256"], { signal })).sha256;
      if (!hash) throw new Error(t.sha_256_calculation_returned_no_result);
      if (!signal.aborted) setAttachmentHashes(previous => ({ ...previous, [index]: hash }));
    });
  };

  const downloadZip = () => {
    if (!allAttachmentsAvailable) return;
    void runAttachmentJob("zip", async signal => {
      const files = Object.fromEntries(filteredAttachments.map(({ attachment, index }) => [
        String(index + 1).padStart(3, "0") + "-" + fileNameFor(attachment, index), attachment.content,
      ]));
      const bytes = await runEmailWorker<Uint8Array<ArrayBuffer>>({ format: "zip", files }, signal);
      if (!signal.aborted) downloadBlob("email-attachments.zip", new Blob([bytes.buffer], { type: "application/zip" }));
    });
  };

  const summaryRows = React.useMemo(() => {
    if (!parsed) return [];
    const labels = ["From", "To", "Cc", "Subject", "Date", "Message-ID", "Reply-To", "Return-Path"];
    return labels.map((label) => [label, emailSummaryValue(parsed, label) || "--"] as [string, string])
      .filter(([, value], index) => value !== "--" || index < 6);
  }, [parsed]);

  const bodyText = parsed?.bodyText || "";
  const bodyHtml = parsed?.bodyHtml || "";
  const bodyPartial = bodyMode === "html" ? result?.bodyHtmlPartial : result?.bodyTextPartial;
  const displayedBody = bodyMode === "html" ? bodyHtml : bodyText;
  const safeBodyHtml = React.useMemo(() => bodyMode === "html" ? sanitizeEmailHtml(bodyHtml) : "", [bodyHtml, bodyMode]);
  const bodyPageStarts = React.useMemo(() => textPageStarts(bodyText), [bodyText]);
  const bodyPage = Math.min(review.bodyPage, bodyPageStarts.length - 1);
  const matches = React.useMemo(() => {
    const term = bodyQuery.trim();
    if (!term || bodyMode !== "text") return [];
    const literal = term.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    const pattern = new RegExp(literal, "giu");
    const found: number[] = [];
    for (const match of bodyText.matchAll(pattern)) {
      found.push(match.index);
      if (found.length > MATCH_LIMIT) break;
    }
    return found;
  }, [bodyText, bodyQuery, bodyMode]);
  const matchCount = Math.min(MATCH_LIMIT, matches.length);
  const currentMatch = Math.min(review.bodyMatch, Math.max(0, matchCount - 1));
  const matchOffset = matches[currentMatch];
  const previewStart = matchOffset === undefined ? bodyPageStarts[bodyPage] : Math.max(0, matchOffset - Math.floor(PREVIEW_CHARS / 3));
  const previewEnd = matchOffset === undefined ? bodyPageStarts[bodyPage + 1] ?? bodyText.length
    : previewStart + Math.max(PREVIEW_CHARS, bodyQuery.trim().length * 2);
  const bodyPreview = bodyText.slice(previewStart, previewEnd);
  const highlight = matchOffset !== undefined ? { offset: matchOffset, length: bodyQuery.trim().length }
    : !bodyQuery.trim() ? readingMatch : null;
  const markStart = highlight ? Math.max(0, highlight.offset - previewStart) : 0;
  const markEnd = highlight ? Math.min(bodyPreview.length, highlight.offset + highlight.length - previewStart) : 0;
  const indexedHeaders = React.useMemo(() => parsed?.headers.map((header, index) => ({ header, index })) ?? [], [parsed]);
  const receivedHeaders = React.useMemo(() => indexedHeaders.filter(({ header: [name] }) => name.toLowerCase() === "received"), [indexedHeaders]);
  const headerRows = React.useMemo(() => {
    const needle = headerQuery.trim().toLowerCase();
    return indexedHeaders.filter(({ header: [key, value] }) => !needle || key.toLowerCase().includes(needle) || value.toLowerCase().includes(needle));
  }, [indexedHeaders, headerQuery]);

  const moveMatch = (offset: number) => {
    if (!matchCount) return;
    changeReview({ bodyMatch: (currentMatch + offset + matchCount) % matchCount });
  };
  const readMatchPage = () => {
    if (matchOffset === undefined) return;
    const nextPage = bodyPageStarts.findIndex(start => start > matchOffset);
    setReadingMatch({ offset: matchOffset, length: bodyQuery.trim().length });
    changeReview({ bodyQuery: "", bodyMatch: 0, bodyPage: (nextPage === -1 ? bodyPageStarts.length : nextPage) - 1, section: "body" });
    bodyRef.current?.focus({ preventScroll: true });
  };
  const changeBodyMode = (mode: EmailReview["bodyMode"]) => {
    if (mode === bodyMode) return;
    if (mode === "html") restoreTextScroll.current = bodyRef.current?.scrollTop ?? null;
    changeReview({ bodyMode: mode, section: "body" });
  };
  const changeBodyPage = (nextPage: number) => changeReview({ bodyPage: nextPage, section: "body" });
  const handleBodyPaging = (event: React.KeyboardEvent<HTMLPreElement>) => {
    if (matchOffset !== undefined || event.defaultPrevented || event.altKey || event.metaKey || event.ctrlKey || event.shiftKey || event.nativeEvent.isComposing) return;
    const region = event.currentTarget;
    if (event.key === "PageUp" && region.scrollTop <= 1 && bodyPage > 0) {
      event.preventDefault();
      readBodyPageFromEnd.current = true;
      changeBodyPage(bodyPage - 1);
    } else if (event.key === "PageDown" && region.scrollHeight - region.clientHeight - region.scrollTop <= 1
      && bodyPage + 1 < bodyPageStarts.length) {
      event.preventDefault();
      changeBodyPage(bodyPage + 1);
    }
  };

  React.useLayoutEffect(() => {
    const region = bodyRef.current;
    if (!region) return;
    if (restoreTextScroll.current !== null) {
      region.scrollTop = restoreTextScroll.current;
      restoreTextScroll.current = null;
      return;
    }
    const match = region.querySelector("mark");
    if (readBodyPageFromEnd.current) {
      readBodyPageFromEnd.current = false;
      region.scrollTop = region.scrollHeight;
    } else if (match) {
      region.scrollTop += match.getBoundingClientRect().top - region.getBoundingClientRect().top - region.clientHeight / 3;
    } else {
      region.scrollTop = 0;
    }
  }, [markStart, markEnd, previewStart, bodyPreview, bodyQuery, bodyMode]);

  const sectionLabels: Record<EmailSection, string> = { summary: t.summary, route: t.receivedChain, body: t.emailBody,
    attachments: t.attachments, headers: t.emailHeaders };
  const valueButton = (label: string, detail: EmailDetail, navigate: NavigateRow) => <AButton variant="text" className="email-value-action"
    title={label} aria-label={detail.index === undefined ? label : `${label} · #${detail.index + 1}`}
    aria-keyshortcuts={pagedRowShortcuts} onKeyDown={navigate}
    onClick={() => { setShowOriginalHeader(false); setField(detail); }}><span className="structured-row-preview">{label}</span></AButton>;

  const spans = parsed?.rawHeaderSpans ?? (legacyHeaderIndex?.source === emlSource ? legacyHeaderIndex?.spans : null);
  const indexingLegacyHeader = parsed?.rawHeaderSpans === undefined && emlSource && legacyHeaderIndex?.source !== emlSource;
  const activeHeaderSpan = field?.kind === "header" && field.index !== undefined ? spans?.[field.index] : undefined;
  const rawHeader = emlSource && activeHeaderSpan && activeHeaderSpan.start >= 0 && activeHeaderSpan.end > activeHeaderSpan.start
    && activeHeaderSpan.end <= emlSource.size ? { source: emlSource, ...activeHeaderSpan } : null;
  const attachmentIndex = field?.kind === "attachment" ? field.index : -1;
  const detailAttachment = parsed?.attachments[attachmentIndex];
  const attachmentDigest = attachmentHashes[attachmentIndex];
  const modalTitle = field?.kind === "attachment" ? detailAttachment?.filename : field?.name;
  const decoded = field?.kind === "header" ? field.text : "";
  const cutoffCode = decoded.charCodeAt(PREVIEW_CHARS);
  const decodedPreview = decoded.slice(0, PREVIEW_CHARS - Number(cutoffCode >= 0xdc00 && cutoffCode <= 0xdfff));

  return <div ref={rootRef} className={"tool-grid email-workbench " + (result ? "has-email" : "empty-email")}>
    <div className="tool-panel wide-panel email-source-panel">
      <ToolPanelHeader title={parsed ? t.email_2 : t.open_email}
        subtitle={result ? result.sourceFormat.toUpperCase() + " · " + formatBytes(result.parsed.rawSize) : undefined} />
      <input className="hidden-file-input" ref={inputRef} type="file" aria-hidden="true" tabIndex={-1}
        accept=".eml,.msg,message/rfc822,application/vnd.ms-outlook,text/plain"
        onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void analyze(file);
        }} />
      <input className="hidden-file-input email-recovery-input" ref={recoveryInput} type="file" aria-hidden="true" tabIndex={-1}
        onChange={event => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          if (file) void analyze(file, true);
        }} />
      {result ? <div className="email-loaded-source">
        <div>
          <strong>{emailSummaryValue(result.parsed, "Subject") === "--" ? t.parsed_email : emailSummaryValue(result.parsed, "Subject")}</strong>
          <span>{[result.sourceName, result.sourceFormat.toUpperCase(), formatBytes(result.parsed.rawSize), result.parsed.attachments.length + " " + t.attachments,
            workspace.state === "saved" ? t.saved_locally : workspace.state === "saving" ? t.saving : workspace.state === "failed" ? t.not_saved : ""].filter(Boolean).join(" · ")}</span>
        </div>
        <div className="button-row compact-buttons">
          <AButton variant="outlined" onClick={() => inputRef.current?.click()}>{t.replace}</AButton>
          <AButton variant="text" onClick={() => setEditing(value => !value)} aria-expanded={editing}>{t.emailPasteSource}</AButton>
          <AButton variant="text" disabled={!canDownloadSource} onClick={downloadRawEmail}>
            {result.sourceName || result.sourceFormat === "msg" ? t.emailDownloadRaw : t.emailDownloadEml}
          </AButton>
          <AButton variant="text" onClick={clearEmail}>{t.clear}</AButton>
        </div>
      </div> : <div className={"desktop-drop-zone" + (isDropActive ? " active" : "")} role="button" tabIndex={0}
        onClick={() => inputRef.current?.click()} onKeyDown={event => {
          if (event.key === "Enter" || event.key === " ") { event.preventDefault(); inputRef.current?.click(); }
        }} onDragOver={event => { event.preventDefault(); setDropActive(true); }} onDragLeave={() => setDropActive(false)}
        onDrop={event => {
          setDropActive(false);
          const file = takeToolDropFiles(event)?.[0];
          if (file) void analyze(file);
        }}><strong>{t.emailDropTitle}</strong><span>{t.emailDropHint}</span></div>}
      {(!result || editing) && <>
        <div className="action-row">
          {!result && <AButton variant="filled" onClick={() => inputRef.current?.click()}>{t.selectFile}</AButton>}
          <AButton variant="outlined" disabled={!draft.trim() || loading} onClick={() => void analyze(draft)}>{t.parse}</AButton>
          <AButton variant="text" disabled={loading} onClick={() => { setDraft(EMAIL_SAMPLE); void analyze(EMAIL_SAMPLE); }}>{t.load_sample}</AButton>
          {result ? <AButton variant="text" disabled={!draft.length && !draftError} onClick={clearDraft}>{t.workspaceClearDraft}</AButton>
            : <AButton variant="text" disabled={!draft.length && !error && !loading && !cancelled} onClick={clearEmail}>{t.clear}</AButton>}
        </div>
        <AutoTextarea className="single-textarea email-source-input" aria-label={t.raw_eml_source} value={draft}
          onChange={event => {
            const text = event.currentTarget.value;
            if (text.length > MAX_EMAIL_TEXT_INPUT_BYTES) {
              setDraftError(t.pasted_email_text_is_limited_to_16_mib);
              return;
            }
            draftRevision.current += 1;
            if (draftError) setDraftError("");
            setDraft(text);
          }} placeholder={t.textPlaceholder} />
      </>}
      {loading && <div className="button-row"><ALinearProgress /><AButton variant="text" onClick={runtime.cancel}>{t.cancelEdit}</AButton></div>}
      <FileOpenFeedback fileName={attemptName} currentName={result?.sourceName || (parsed ? emailSummaryValue(parsed, "Subject") : undefined)}
        loading={loading} cancelled={cancelled} error={error} t={t} />
      {workspace.state === "saved" && workspace.reviewState === "failed" && <p className="tool-storage-note" role="status">{t.reviewPositionNotSaved}</p>}
      {needsRecovery && <div className="email-recovery-notice button-row">
        <p className="tool-storage-note">{t.emailRecoveryHint}</p>
        <AButton variant="outlined" disabled={loading} onClick={recover}>{t.emailRecoverSource}</AButton>
      </div>}
    </div>

    {parsed && <>
      <nav ref={sectionNavRef} className="email-section-nav wide-panel" aria-label={t.emailSectionNavigation}>
        {EMAIL_SECTIONS.map(target => <AButton key={target} variant={target === section ? "filled" : "text"}
          aria-current={target === section ? "location" : undefined} onClick={() => jumpTo(target)}>{sectionLabels[target]}</AButton>)}
      </nav>
      <section className="tool-panel wide-panel email-summary-panel" data-email-section="summary" tabIndex={-1}>
        <PanelTitle title={t.summary} />
        <InfoTable rows={summaryRows} />
      </section>

      <section className="tool-panel wide-panel email-auth-panel">
        <div className="panel-heading-row"><PanelTitle title={t.authentication_results_header} />
          <span className="status-pill">{emailSummaryValue(parsed, "SPF / DKIM / DMARC")}</span>
        </div>
        {parsed.authAssessments.length > 0 && <ResponsiveDataTable headings={[t.mechanism, t.reported_result, t.domain, t.aligned]}
          rows={parsed.authAssessments.map((item, index) => ({ key: index,
            cells: [item.mechanism, item.result, item.domain || "--", item.aligned || "--"] }))} />}
      </section>

      <section className="tool-panel wide-panel email-route-panel" data-email-section="route" tabIndex={-1}>
        <ToolPanelHeader title={t.receivedChain} actions={<AButton variant="outlined" disabled={!parsed.receivedHops.length}
          onClick={() => downloadJsonFile("email-received-chain.json", { messageId: emailSummaryValue(parsed, "Message-ID"), hops: parsed.receivedHops })}>{t.exportJson}</AButton>} />
        {parsed.receivedHops.length ? <EmailResultTable t={t} label={t.receivedChain}
          requestedPage={review.routePage} rows={parsed.receivedHops} headings={["#", "From", "By", "IP", t.date]}
          onPageChange={routePage => changeReview({ routePage, section: "route" })}
          renderRow={(hop, navigate) => ({ key: hop.index, cells: [valueButton(String(hop.index), {
            kind: "header", name: "Received", text: hop.raw, index: receivedHeaders[hop.index - 1]?.index,
          }, navigate), hop.from || "--", hop.by || "--", hop.ip || "--", hop.date || "--"] })} /> : <div className="empty-state">--</div>}
      </section>

      <section className="tool-panel wide-panel email-body-panel" data-email-section="body" tabIndex={-1}>
        <ToolPanelHeader title={t.emailBody} actions={<>
          <AButton variant={bodyMode === "text" ? "filled" : "outlined"} aria-pressed={bodyMode === "text"}
            onClick={() => changeBodyMode("text")}>{t.text}</AButton>
          <AButton variant={bodyMode === "html" ? "filled" : "outlined"} aria-pressed={bodyMode === "html"} disabled={!bodyHtml}
            onClick={() => changeBodyMode("html")}>HTML</AButton>
          <AButton variant="text" disabled={!displayedBody || bodyPartial} onClick={() => void copyText(displayedBody)}>{t.copy}</AButton>
        </>} />
        {bodyPartial && <p className="tool-storage-note" role="status">{t.emailBodyPartial}</p>}
        {bodyMode === "html" && safeBodyHtml ?
          <iframe className="email-html-preview" title={t.isolated_email_html_preview} sandbox="" referrerPolicy="no-referrer" srcDoc={safeBodyHtml} />
          : <>
            <div className="email-filter">
              <input className="text-input" type="search" value={bodyQuery} aria-label={t.emailSearchBody} placeholder={t.emailSearchBody}
                onChange={event => {
                  setReadingMatch(null);
                  changeReview({ bodyQuery: event.currentTarget.value, bodyMatch: 0, section: "body" });
                }}
                onKeyDown={event => {
                  if (event.key === "Enter" && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229) moveMatch(event.shiftKey ? -1 : 1);
                }} />
              {bodyQuery.trim() && <div className="button-row compact-buttons">
                <AButton variant="text" disabled={!matchCount} onClick={() => moveMatch(-1)}>{t.previous_match}</AButton>
                <span role="status">{matchCount ? (currentMatch + 1) + " / " + matchCount + (matches.length > MATCH_LIMIT ? "+" : "") : t.no_matching_entries}</span>
                <AButton variant="text" disabled={!matchCount} onClick={() => moveMatch(1)}>{t.next_match}</AButton>
                {matchOffset !== undefined && bodyPageStarts.length > 1 && <AButton variant="text" onClick={readMatchPage}>{t.emailReadMatchPage}</AButton>}
              </div>}
            </div>
            <PagedResults t={t} label={t.emailBody} page={bodyPage} pageSize={1} total={matchOffset === undefined ? bodyPageStarts.length : 0}
              scope={bodyPageStarts} onPageChange={changeBodyPage} className="email-pager"
              rangeText={`${(bodyPage + 1).toLocaleString()} / ${bodyPageStarts.length.toLocaleString()}`}>
              <pre className="email-body-preview email-text-preview" ref={bodyRef} tabIndex={0} role="region" aria-label={t.email_body_preview}
                aria-keyshortcuts={matchOffset === undefined && bodyPageStarts.length > 1 ? "PageUp PageDown" : undefined} onKeyDown={handleBodyPaging}>
                {markStart >= markEnd ? (bodyPreview || "--") : <>
                  {bodyPreview.slice(0, markStart)}
                  <mark>{bodyPreview.slice(markStart, markEnd)}</mark>
                  {bodyPreview.slice(markEnd)}
                </>}
              </pre>
            </PagedResults>
            {matchOffset !== undefined && bodyText.length > bodyPreview.length && <p className="tool-storage-note">{t.emailBodySearchHint}</p>}
          </>}
      </section>

      <section className="tool-panel wide-panel email-attachments-panel" data-email-section="attachments" tabIndex={-1}>
        <ToolPanelHeader title={t.attachments} actions={<AButton variant="outlined" disabled={!allAttachmentsAvailable || attachmentJob !== null}
          loading={attachmentJob === "zip"} onClick={downloadZip}>{attachmentQuery.trim() ? t.emailFilteredZip : t.emailDownloadAttachmentsZip}</AButton>} />
        {indexedAttachments.length > 0 && <div className="email-filter">
          <input className="text-input" type="search" value={attachmentQuery} aria-label={t.emailFilterAttachments} placeholder={t.emailFilterAttachments}
            onChange={event => changeReview({ attachmentQuery: event.currentTarget.value, attachmentPage: 0, section: "attachments" })} />
          <span role="status">{filteredAttachments.length} / {indexedAttachments.length}</span>
        </div>}
        {filteredAttachments.length ? <EmailResultTable t={t} label={t.attachments} requestedPage={review.attachmentPage} rows={filteredAttachments}
          headings={[t.name, t.componentType, t.fileSize, t.emailSignature, "SHA-256", t.emailDownloadAttachment]}
          onPageChange={attachmentPage => changeReview({ attachmentPage, section: "attachments" })}
          renderRow={({ attachment, index }, navigate) => ({
            key: index,
            cells: [<div className="email-entry-reference">{valueButton(attachment.filename || "attachment-" + (index + 1), { kind: "attachment", index }, navigate)}
              <small aria-hidden="true">#{index + 1}</small></div>, attachment.contentType || "--",
              formatBytes(attachment.size), attachmentSignatureLabel(attachment.signature, t.unknown),
              attachmentHashes[index] ? <button type="button" className="email-attachment-hash" title={t.copy}
                onClick={() => void copyText(attachmentHashes[index])}>{attachmentHashes[index]}</button>
                : <AButton variant="text" disabled={!attachmentAvailable(attachment) || attachmentJob !== null} onClick={() => hashAttachment(attachment, index)}>
                  {attachmentJob === index ? t.calculating : t.calculate}</AButton>,
              attachmentAvailable(attachment) ? <AButton variant="text" aria-label={t.emailDownloadAttachment + " · " + fileNameFor(attachment, index)}
                onClick={() => downloadAttachment(attachment, index)}>{t.download}</AButton> : t.emailRecoverSource,
            ],
          })} /> : <div className="empty-state">{indexedAttachments.length ? t.no_matching_entries : "--"}</div>}
        {attachmentError && <ErrorNotice message={attachmentError} />}
      </section>

      <details className="image-advanced-shell email-advanced-shell wide-panel" data-email-section="headers" tabIndex={-1} open={rawOpen}
        onToggle={event => { if (event.currentTarget.open !== rawOpen) changeReview({ rawOpen: event.currentTarget.open }); }}>
        <summary>{t.raw_headers_and_source}</summary>
        <div className="email-raw-stack">
          <div className="tool-panel wide-panel">
            <ToolPanelHeader title={t.emailHeaders} actions={<AButton variant="outlined" disabled={!headerRows.length}
              onClick={() => downloadJsonFile("email-headers.json", { headers: headerRows.map(({ header }) => header) })}>{t.exportJson}</AButton>} />
            <div className="email-filter">
              <input className="text-input" type="search" value={headerQuery} aria-label={t.emailFilterHeaders} placeholder={t.emailFilterHeaders}
                onChange={event => changeReview({ headerQuery: event.currentTarget.value, headerPage: 0, section: "headers" })} />
              <span role="status">{headerRows.length} / {parsed.headers.length}</span>
            </div>
            {headerRows.length ? <EmailResultTable t={t} label={t.emailHeaders} requestedPage={review.headerPage} rows={headerRows}
              headings={[t.httpHeaderName, t.httpHeaderValue]} onPageChange={headerPage => changeReview({ headerPage, section: "headers" })}
              renderRow={({ header: [name, value], index }, navigate) => ({ key: index,
                cells: [<div className="email-entry-reference">{valueButton(name, { kind: "header", name, text: value, index }, navigate)}
                  <small aria-hidden="true">#{index + 1}</small></div>, <span className="structured-row-preview">{value.slice(0, 180)}</span>] })} />
              : <div className="empty-state">{t.no_matching_entries}</div>}
          </div>
          <div className="tool-panel wide-panel">
            <PanelTitle title={result?.sourceFormat === "msg" ? t.msg_properties : t.emailSourcePreview} />
            <pre className="result-box email-raw-source">{limitReportText(result?.input || "--", PREVIEW_CHARS)}</pre>
          </div>
        </div>
      </details>
    </>}
    <Modal centered open={field !== null} destroyOnHidden width={670}
      title={modalTitle && field?.index !== undefined ? `${modalTitle} · #${field.index + 1}` : modalTitle}
      onCancel={() => setField(null)} className="structured-value-modal email-detail-modal"
      footer={<div className="button-row compact-buttons email-detail-footer">
        {field?.kind === "header" && (showOriginalHeader && rawHeader ?
          <AButton variant="filled" onClick={() => downloadBlob(`email-header-${(field.index ?? 0) + 1}-${safeEmailFilename(field.name, "field").slice(0, 60)}.txt`,
            rawHeader.source.slice(rawHeader.start, rawHeader.end, "application/octet-stream"))}>{t.emailSaveOriginalHeader}</AButton>
          : <AButton variant="filled" disabled={!field.text} onClick={() => void copyText(field.text)}>{t.emailCopyDecodedHeader}</AButton>)}
        {detailAttachment && attachmentAvailable(detailAttachment) && <>
          <AButton variant="text" className="email-detail-hash" aria-disabled={!attachmentDigest && attachmentJob !== null}
            loading={attachmentJob === attachmentIndex} onClick={() => {
              if (attachmentDigest) void copyText(attachmentDigest);
              else if (attachmentJob === null) hashAttachment(detailAttachment, attachmentIndex);
            }}>{attachmentDigest ? t.emailCopyAttachmentHash : t.emailHashAttachment}</AButton>
          <AButton variant="filled" onClick={() => downloadAttachment(detailAttachment, attachmentIndex)}>{t.emailDownloadAttachment}</AButton>
        </>}
        {detailAttachment && !attachmentAvailable(detailAttachment) && <AButton variant="filled" disabled={loading} onClick={recover}>{t.emailRecoverSource}</AButton>}
      </div>}>
      {field?.kind === "header" && <>
        {rawHeader ? <div className="button-row compact-buttons email-detail-modes" role="group" aria-label={t.emailHeaderView}>
          <AButton variant={showOriginalHeader ? "outlined" : "filled"} aria-pressed={!showOriginalHeader} onClick={() => setShowOriginalHeader(false)}>{t.emailDecodedHeader}</AButton>
          <AButton variant={showOriginalHeader ? "filled" : "outlined"} aria-pressed={showOriginalHeader} onClick={() => setShowOriginalHeader(true)}>{t.emailOriginalHeader}</AButton>
        </div> : indexingLegacyHeader ? <p className="tool-storage-note" role="status">{t.bulkReadingBytes}</p> : result?.sourceFormat === "eml" && <div className="email-detail-modes">
          <p className="tool-storage-note">{emlSource ? t.emailHeaderLocationUnavailable : t.emailHeaderSourceUnavailable}</p>
          {!emlSource && result.sourceSha256 && <AButton variant="outlined" disabled={loading} onClick={recover}>{t.emailRecoverSource}</AButton>}
        </div>}
        {showOriginalHeader && rawHeader ? <EmailBytePreview key={rawHeader.start} {...rawHeader} text t={t} label={t.emailOriginalHeaderOffset} /> : <>
          {decodedPreview.length < decoded.length && <p className="tool-storage-note">{t.emailDecodedHeaderTruncated.replace("{count}", decodedPreview.length.toLocaleString())}</p>}
          <pre className="structured-full-value email-decoded-header" tabIndex={0} role="region" aria-label={t.httpHeaderValue}>{decodedPreview}</pre>
        </>}
      </>}
      {detailAttachment && <>
        <InfoTable rows={[[t.componentType, detailAttachment.contentType], [t.fileSize, formatBytes(detailAttachment.size)],
          [t.emailSignature, attachmentSignatureLabel(detailAttachment.signature, t.unknown)],
          ...(attachmentDigest ? [["SHA-256", attachmentDigest] as [string, string]] : [])]} />
        {attachmentAvailable(detailAttachment) ? <EmailBytePreview key={attachmentIndex} source={detailAttachment.content}
          start={0} end={detailAttachment.size} label={t.emailAttachmentOffset} t={t} />
          : <p className="tool-storage-note">{t.emailAttachmentSourceUnavailable}</p>}
        {attachmentError && <ErrorNotice message={attachmentError} />}
      </>}
    </Modal>
  </div>;
}
