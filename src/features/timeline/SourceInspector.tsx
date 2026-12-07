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
import { Modal } from "antd";
import { PageJump } from "../../components/PageJump";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import { beforeSurrogatePair } from "../../utils/textEncoding";
import { runWorkerTask } from "../../utils/workerTask";
import type { TimelineSourceRequest } from "../timestamp/timestamp.worker";
import type { TimelineSource } from "./analysis";
import type { TimelineSourceContext, TimelineSourceLocation } from "./sourceContext";

const PAGE_CHARS = 4_000;
type TimelineSourceAnchor = "timestamp" | "keyword";
export type TimelineSourceView = {
  name: string;
  content: TimelineSource["content"];
  location: TimelineSourceLocation;
  query?: string;
  anchor: TimelineSourceAnchor;
};

function pageForColumn(text: string, offset: number) {
  const page = Math.floor(offset / PAGE_CHARS);
  return offset >= beforeSurrogatePair(text, (page + 1) * PAGE_CHARS) ? page + 1 : page;
}

export function TimelineSourceInspector({ t, active, view, onClose, onAfterClose }: {
  t: Translation;
  active: boolean;
  view: TimelineSourceView | null;
  onClose: () => void;
  onAfterClose: () => void;
}) {
  const [result, setResult] = React.useState<{ view: TimelineSourceView; context: TimelineSourceContext | null } | null>(null);
  const [position, setPosition] = React.useState<{ view: TimelineSourceView; anchor: TimelineSourceAnchor; page?: number } | null>(null);
  const sourceText = React.useRef<HTMLPreElement>(null);
  const heading = React.useRef<HTMLSpanElement>(null);
  const context = result?.view === view ? result.context : null;
  const loading = view !== null && result?.view !== view;
  const currentPosition = position?.view === view ? position : null;
  const anchor = currentPosition?.anchor ?? view?.anchor ?? "timestamp";
  const timestampStart = (view?.location.column ?? 1) - 1;
  const selected = anchor === "keyword" && context?.keyword ? context.keyword
    : { start: timestampStart, end: timestampStart + (view?.location.raw.length ?? 0) };
  const lineText = context?.lineText ?? "";
  const page = currentPosition?.page ?? pageForColumn(lineText, selected.start);
  const pageCount = Math.ceil(lineText.length / PAGE_CHARS);
  const start = beforeSurrogatePair(lineText, page * PAGE_CHARS);
  const end = beforeSurrogatePair(lineText, Math.min(lineText.length, (page + 1) * PAGE_CHARS));
  const markStart = Math.max(start, selected.start);
  const markEnd = Math.min(end, selected.end);

  React.useEffect(() => {
    if (!active || !view || result?.view === view) return;
    const controller = new AbortController();
    void runWorkerTask<TimelineSourceRequest, TimelineSourceContext | null>({
      createWorker: () => new Worker(new URL("../timestamp/timestamp.worker.ts", import.meta.url), { type: "module" }),
      request: { action: "timeline-source", source: view.content, location: view.location, query: view.query },
      signal: controller.signal, timeoutMs: 60_000
    }).then(context => {
      if (!controller.signal.aborted) setResult({ view, context });
    }).catch(() => {
      if (!controller.signal.aborted) setResult({ view, context: null });
    });
    return () => controller.abort();
  }, [active, result, view]);

  React.useLayoutEffect(() => {
    const viewport = sourceText.current;
    if (!viewport) return;
    const mark = viewport.querySelector("mark");
    viewport.scrollTop = mark ? viewport.scrollTop + mark.getBoundingClientRect().top - viewport.getBoundingClientRect().top
      - viewport.clientHeight / 3 : 0;
  }, [context, markStart, markEnd, page]);

  const neighbors = (lines: TimelineSourceContext["before"]) => lines.map(({ number, text, truncated }) =>
    <div className="timeline-source-line" key={number}><span>{number}</span><pre>{text}{truncated && "…"}</pre></div>);

  return <Modal title={<span ref={heading} tabIndex={-1}>{t.timeline_open_source}</span>} open={active && view !== null} centered width={720}
    destroyOnHidden className="structured-value-modal timeline-source-inspector" onCancel={onClose} focusTriggerAfterClose={false}
    afterOpenChange={open => { if (open) heading.current?.focus({ preventScroll: true }); }}
    afterClose={() => {
      if (!view) {
        setResult(null);
        setPosition(null);
        onAfterClose();
      }
    }}
    footer={context && <AButton variant="outlined" onClick={() => void copyText(context.lineText)}>{t.copyOriginalLine}</AButton>}>
    {view && <p className="timeline-source-location">{view.name} · {t.timestampSourcePosition
      .replace("{line}", String(view.location.line)).replace("{column}", String(selected.start + 1))}</p>}
    {loading && <p className="tool-storage-note" role="status">{t.timeline_source_loading}</p>}
    {view && !loading && !context && <p className="analysis-text-warn" role="alert">{t.timeline_source_line_unavailable}</p>}
    {view && context && <>
      {context.keyword && <div className="button-row compact-buttons timeline-source-anchors">
        <AButton variant="text" onClick={() => setPosition({ view, anchor: "timestamp" })}>{t.timeline_jump_to_timestamp}</AButton>
        <AButton variant="text" onClick={() => setPosition({ view, anchor: "keyword" })}>{t.timeline_jump_to_keyword}</AButton>
      </div>}
      {pageCount > 1 && <div className="timeline-source-pages">
        <span className="tool-storage-note" role="status">{t.originalLineRange
          .replace("{from}", (start + 1).toLocaleString()).replace("{until}", end.toLocaleString())
          .replace("{total}", lineText.length.toLocaleString())}</span>
        <div className="button-row compact-buttons">
          <AButton variant="text" disabled={page === 0} onClick={() => setPosition({ view, anchor, page: page - 1 })}>{t.previous}</AButton>
          <PageJump t={t} page={page} pageCount={pageCount} scope={view} onPageChange={page => setPosition({ view, anchor, page })} />
          <AButton variant="text" disabled={page + 1 >= pageCount} onClick={() => setPosition({ view, anchor, page: page + 1 })}>{t.next}</AButton>
        </div>
      </div>}
      <div className="timeline-source-context">
        {neighbors(context.before)}
        <div className="timeline-source-line timeline-source-line--selected">
          <span>{view.location.line}</span>
          <pre ref={sourceText} tabIndex={0} aria-label={t.timeline_original_line}>{markStart < markEnd
            ? <>{lineText.slice(start, markStart)}<mark>{lineText.slice(markStart, markEnd)}</mark>{lineText.slice(markEnd, end)}</>
            : lineText.slice(start, end)}</pre>
        </div>
        {neighbors(context.after)}
      </div>
    </>}
  </Modal>;
}
