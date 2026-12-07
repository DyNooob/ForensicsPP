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

import { useMemo, useRef, useState } from "react";
import type { KeyboardEvent } from "react";
import { Checkbox, Modal, type InputRef } from "antd";
import { AButton, ASelect, ATextField } from "../../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../../components/PageJump";
import type { Translation } from "../../i18n";
import { sqliteColumnLabels } from "./analyzer";

export type SqliteColumnView = { visible: readonly number[]; rowLabel: number | null };

const COLUMNS_PER_PAGE = 32;
const checkboxSelector = 'input[type="checkbox"]';

function isColumnNavigation(event: KeyboardEvent) {
  return !event.defaultPrevented && !event.nativeEvent.isComposing && event.nativeEvent.keyCode !== 229
    && !event.altKey && !event.ctrlKey && !event.metaKey && !event.shiftKey;
}

function revealColumn(viewport: HTMLElement, control: HTMLElement) {
  const label = control.closest("label");
  label?.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
  const scroll = viewport.closest<HTMLElement>(".ant-modal-body");
  const toolbar = scroll?.querySelector(".sqlite-column-picker-controls");
  if (label && scroll && toolbar && getComputedStyle(toolbar).position === "sticky") {
    const overlap = toolbar.getBoundingClientRect().bottom - label.getBoundingClientRect().top;
    if (overlap > 0) scroll.scrollTop -= overlap;
  }
  control.focus({ preventScroll: true });
}

export function SqliteColumnPicker({ columns, visible, rowLabel, t, onApply }: {
  columns: string[];
  visible: readonly number[];
  rowLabel: number | null;
  t: Translation;
  onApply: (view: SqliteColumnView) => void;
}) {
  const [open, setOpen] = useState(false);
  const [search, setSearch] = useState("");
  const [requestedPage, setRequestedPage] = useState(0);
  const [draft, setDraft] = useState<ReadonlySet<number>>(new Set());
  const [draftRowLabel, setDraftRowLabel] = useState<number | null>(null);
  const searchControl = useRef<InputRef>(null);
  const pending = useRef<{ columns: string[]; view: SqliteColumnView } | null>(null);
  const options = useMemo(() => sqliteColumnLabels(columns, t.column).map((label, index) => ({
    label, index, normalized: label.normalize("NFKC").toLowerCase(),
  })), [columns, t.column]);
  const needle = search.trim().normalize("NFKC").toLowerCase();
  const matches = useMemo(() => needle ? options.filter(({ normalized }) => normalized.includes(needle)) : options, [needle, options]);
  const page = Math.min(requestedPage, Math.max(0, Math.ceil(matches.length / COLUMNS_PER_PAGE) - 1));
  const first = page * COLUMNS_PER_PAGE;
  const { viewport, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page, pageSize: COLUMNS_PER_PAGE, rows: matches, selector: checkboxSelector, revealRow: revealColumn, onPageChange: setRequestedPage,
  });
  if (columns.length < 2) return null;

  const selected = options.filter(({ index }) => draft.has(index));
  const countLabel = (count: number) => `${count.toLocaleString()}/${columns.length.toLocaleString()}`;
  const changeSearch = (value: string) => {
    setSearch(value);
    setRequestedPage(0);
    searchControl.current?.input?.closest<HTMLElement>(".ant-modal-body")?.scrollTo({ top: 0, behavior: "instant" });
  };
  const openPicker = () => {
    setDraft(new Set(visible));
    setDraftRowLabel(rowLabel);
    changeSearch("");
    setOpen(true);
  };
  const updateSelection = (indices: readonly number[], checked: boolean) => {
    setDraft(current => {
      const next = new Set(current);
      for (const index of indices) {
        if (checked) next.add(index);
        else next.delete(index);
      }
      return next;
    });
  };
  const updateMatches = (checked: boolean) => updateSelection(matches.map(({ index }) => index), checked);
  const navigateSearch = (event: KeyboardEvent<HTMLInputElement>) => {
    if (!isColumnNavigation(event)) return;
    if (event.key === "Escape" && search) {
      event.preventDefault();
      event.stopPropagation();
      changeSearch("");
    } else if (event.key === "Enter" && matches.length === 1) {
      event.preventDefault();
      if (!event.repeat) updateSelection([matches[0].index], !draft.has(matches[0].index));
    } else if (event.key === "ArrowDown") {
      const area = viewport.current;
      const checkbox = area?.querySelector<HTMLElement>(checkboxSelector);
      if (!area || !checkbox) return;
      event.preventDefault();
      revealColumn(area, checkbox);
    }
  };
  const apply = () => {
    if (!selected.length) return;
    const indices = selected.map(({ index }) => index);
    const unchanged = indices.length === visible.length && indices.every((index, position) => index === visible[position]);
    pending.current = { columns, view: { visible: unchanged ? visible : indices, rowLabel: draftRowLabel } };
    setOpen(false);
  };
  const focusSearch = (opened: boolean) => {
    if (!opened) return;
    const control = searchControl.current;
    const active = control?.input?.ownerDocument.activeElement;
    // The dialog animation can finish after the user starts using the row label or another control.
    if (active?.closest(".sqlite-column-picker-modal")
      && active.matches("button, input, select, textarea, a[href], [contenteditable]")) return;
    control?.focus({ preventScroll: true });
  };

  return <>
    <AButton variant="outlined" className="sqlite-column-picker" aria-haspopup="dialog" aria-expanded={open} onClick={openPicker}>
      {t.sqliteChooseColumns}{visible.length < columns.length && ` · ${countLabel(visible.length)}`}
    </AButton>
    <Modal className="structured-value-modal sqlite-column-picker-modal" title={t.sqliteChooseColumns}
      open={open} width={480} centered destroyOnHidden onCancel={() => setOpen(false)} onOk={apply}
      afterOpenChange={focusSearch}
      afterClose={() => {
        const selection = pending.current;
        pending.current = null;
        if (selection?.columns === columns) onApply(selection.view);
      }}
      okText={t.sqliteApplyColumns} cancelText={t.sqliteCancelColumnSelection} okButtonProps={{ disabled: !selected.length }}>
      <div className="sqlite-column-picker-controls">
        <ATextField ref={searchControl} type="search" clearable value={search} aria-label={t.sqliteFindField} placeholder={t.sqliteFindField}
          aria-keyshortcuts="ArrowDown Enter Escape" onChange={event => changeSearch(event.currentTarget.value)} onKeyDown={navigateSearch} />
        <div className="sqlite-column-picker-toolbar">
          <span role="status">{t.sqliteColumnSelection.replace("{count}", countLabel(selected.length))}</span>
          <div className="button-row compact-buttons">
            <AButton size="small" variant="text" disabled={!matches.length}
              onClick={() => updateMatches(true)}>{needle ? t.sqliteSelectMatchingColumns : t.sqliteSelectAllColumns}</AButton>
            <AButton size="small" variant="text" disabled={!matches.length}
              onClick={() => updateMatches(false)}>{needle ? t.sqliteClearMatchingColumns : t.sqliteClearColumnSelection}</AButton>
          </div>
        </div>
      </div>
      <div className="sqlite-row-label-setting">
        <span>{t.sqliteRowLabelColumn}</span>
        <ASelect aria-label={t.sqliteRowLabelColumn} value={draftRowLabel ?? -1} showSearch optionFilterProp="label"
          options={[{ value: -1, label: t.sqliteRowNumberOnly }, ...options.map(({ label, index }) => ({ value: index, label }))]}
          onChange={(value: number) => setDraftRowLabel(value === -1 ? null : value)} />
      </div>
      {matches.length ? <PagedResults t={t} label={t.sqliteChooseColumns} page={page} pageSize={COLUMNS_PER_PAGE}
        total={matches.length} scope={matches} className="sqlite-column-picker-pages" onPageChange={setRequestedPage}>
        <div className="sqlite-column-picker-fields" ref={viewport}>
          {matches.slice(first, first + COLUMNS_PER_PAGE).map(({ index, label }, row) => <Checkbox key={index}
            checked={draft.has(index)} aria-keyshortcuts={`${pagedRowShortcuts} Escape`}
            onChange={event => updateSelection([index], event.target.checked)}
            onKeyDown={event => {
              if (!isColumnNavigation(event)) return;
              if (event.key === "Escape") {
                event.preventDefault();
                event.stopPropagation();
                searchControl.current?.focus();
              } else moveRowFocus(event, first + row);
            }}>{label}</Checkbox>)}
        </div>
      </PagedResults> : <p className="inline-note" role="status">{t.no_matching_entries}</p>}
    </Modal>
  </>;
}
