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
import { AButton } from "./ui";
import type { Translation } from "../i18n";

export const pagedRowShortcuts = "ArrowUp ArrowDown PageUp PageDown Home End";

export function usePagedRowNavigation<T extends HTMLElement>({ page, pageSize, rows, total = rows.length, rowOrder = rows, selector, revealRow, onPageChange }: {
  page: number;
  pageSize: number;
  rows: readonly unknown[];
  total?: number;
  rowOrder?: unknown;
  selector: string;
  revealRow?: (viewport: T, control: HTMLElement) => void;
  onPageChange: (page: number) => void;
}) {
  const viewport = React.useRef<T>(null);
  const pendingFocus = React.useRef<{ index: number; rowOrder: unknown; origin: HTMLElement } | null>(null);

  const focusRow = React.useCallback((index: number) => {
    const scroll = viewport.current;
    const row = scroll?.querySelectorAll<HTMLElement>(selector)[index % pageSize];
    if (!scroll || !row) return false;
    if (revealRow) revealRow(scroll, row);
    else {
      row.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
      row.focus({ preventScroll: true });
    }
    return true;
  }, [pageSize, revealRow, selector]);
  React.useLayoutEffect(() => {
    if (viewport.current) viewport.current.scrollTop = 0;
  }, [page, rowOrder]);
  React.useLayoutEffect(() => {
    const pending = pendingFocus.current;
    if (!pending) return;
    const doc = pending.origin.ownerDocument;
    const focused = doc.activeElement;
    const movedFocus = focused && focused !== pending.origin && focused !== doc.body && focused !== doc.documentElement;
    if (pending.rowOrder !== rowOrder || Math.floor(pending.index / pageSize) !== page || movedFocus || focusRow(pending.index)) {
      pendingFocus.current = null;
    }
  });

  const moveRowFocus = (event: React.KeyboardEvent<HTMLElement>, index: number) => {
    if (event.target !== event.currentTarget || event.defaultPrevented || event.nativeEvent.isComposing
      || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey || !total) return;
    let destination: number;
    switch (event.key) {
      case "ArrowUp": destination = index - 1; break;
      case "ArrowDown": destination = index + 1; break;
      case "PageUp": destination = index - pageSize; break;
      case "PageDown": destination = index + pageSize; break;
      case "Home": destination = page * pageSize; break;
      case "End": destination = (page + 1) * pageSize - 1; break;
      default: return;
    }
    event.preventDefault();
    destination = Math.max(0, Math.min(total - 1, destination));
    const targetPage = Math.floor(destination / pageSize);
    if (targetPage === page) focusRow(destination);
    else {
      pendingFocus.current = { index: destination, rowOrder, origin: event.currentTarget };
      onPageChange(targetPage);
    }
  };
  return { viewport, moveRowFocus };
}

export function PageJump({ t, page, pageCount, scope, onPageChange }: {
  t: Translation;
  page: number;
  pageCount: number;
  scope: unknown;
  onPageChange: (page: number) => void;
}) {
  if (pageCount < 2) return null;
  return <ResultPositionJump className="result-page-jump" position={page} count={pageCount} scope={scope} onJump={onPageChange}
    label={t.result_page_number} action={t.jump_to_result_page} range={t.result_page_range} />;
}

export function PagedResults({ t, label, page, pageSize, total, scope, onPageChange, className, rangeText, children }: {
  t: Translation;
  label: string;
  page: number;
  pageSize: number;
  total: number;
  scope: unknown;
  onPageChange: (page: number) => void;
  className?: string;
  rangeText?: string;
  children: React.ReactNode;
}) {
  const top = React.useRef<HTMLElement>(null);
  const returnToStart = React.useRef(false);
  const count = Math.ceil(total / pageSize);
  const first = page * pageSize + 1;
  const last = Math.min(total, first + pageSize - 1);
  const range = rangeText ?? `${first.toLocaleString()}–${last.toLocaleString()} / ${total.toLocaleString()}`;

  React.useLayoutEffect(() => {
    if (!returnToStart.current) return;
    returnToStart.current = false;
    top.current?.scrollIntoView({ block: "start", inline: "nearest", behavior: "instant" });
    top.current?.focus({ preventScroll: true });
  }, [page]);

  const navigation = (position: "top" | "bottom") => {
    const atStart = position === "top";
    const changePage = (next: number) => {
      const reachedEdge = next < page ? next === 0 : next === count - 1;
      returnToStart.current = !atStart || reachedEdge;
      onPageChange(next);
    };
    return <nav ref={atStart ? top : undefined} tabIndex={atStart ? -1 : undefined} data-position={position}
      className={["paged-results-nav", className].filter(Boolean).join(" ")}
      aria-label={(atStart ? t.result_navigation_start : t.result_navigation_end).replace("{results}", label)}>
      <span className="paged-results-range" role={atStart ? "status" : undefined}>{range}</span>
      <div className="paged-results-buttons">
        <AButton variant="outlined" disabled={page === 0} onClick={() => changePage(page - 1)}>{t.previous}</AButton>
        <AButton variant="outlined" disabled={page + 1 >= count} onClick={() => changePage(page + 1)}>{t.next}</AButton>
      </div>
      {atStart && <PageJump t={t} page={page} pageCount={count} scope={scope} onPageChange={onPageChange} />}
    </nav>;
  };

  return <>{count > 1 && navigation("top")}{children}{count > 1 && navigation("bottom")}</>;
}

export function ResultPositionJump({ className, position, count, scope, label, action, range, onJump }: {
  className: string;
  position?: number;
  count: number;
  scope: unknown;
  label: string;
  action: string;
  range: string;
  onJump: (index: number) => void;
}) {
  const input = React.useRef<HTMLInputElement>(null);
  const errorId = React.useId();
  const [draft, setDraft] = React.useState<{ text: string; invalid: boolean; position?: number; count: number; scope: unknown } | null>(null);
  const current = draft && draft.position === position && draft.count === count && draft.scope === scope ? draft : null;
  const text = current?.text ?? (position === undefined ? "" : String(position + 1));
  const invalid = current?.invalid ?? false;

  return <div className={`result-position-jump ${className}`}>
    <form onSubmit={event => {
      event.preventDefault();
      const normalized = text.normalize("NFKC").trim();
      const number = /^\d+$/.test(normalized) ? Number(normalized) : NaN;
      if (!Number.isSafeInteger(number) || number < 1 || number > count) {
        setDraft({ text, invalid: true, position, count, scope });
        input.current?.focus({ preventScroll: true });
        return;
      }
      setDraft(null);
      if (number - 1 !== position) onJump(number - 1);
    }}>
      <input ref={input} className="text-input" inputMode="numeric" autoComplete="off"
        aria-label={label} aria-invalid={invalid} aria-describedby={invalid ? errorId : undefined}
        value={text} onChange={event => setDraft({ text: event.currentTarget.value, invalid: false, position, count, scope })} />
      <span>/ {count.toLocaleString()}</span>
      <AButton htmlType="submit" variant="text">{action}</AButton>
    </form>
    {invalid && <p className="analysis-text-warn" id={errorId} role="alert">
      {range.replace("{count}", count.toLocaleString())}
    </p>}
  </div>;
}
