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
import { AutoTextarea } from "../../components/AutoTextarea";
import type { Translation } from "../../i18n";
import { sqliteWriteKinds, type SqliteFieldDraft, type SqliteWriteKind } from "./writeFields";

export function SqliteFieldEditor({ t, name, draft, onChange, defaultKind, inline = false, onKeyDown }: {
  t: Translation;
  name: string;
  draft: SqliteFieldDraft;
  onChange: (value: SqliteFieldDraft) => void;
  defaultKind?: SqliteWriteKind;
  inline?: boolean;
  onKeyDown?: React.KeyboardEventHandler<HTMLElement>;
}) {
  const id = React.useId();
  const initialFocus = React.useRef<HTMLSelectElement>(null);
  const inputFocus = React.useRef<HTMLTextAreaElement>(null);
  const nullMode = draft.kind === "null";
  const labels: Record<SqliteFieldDraft["kind"], string> = {
    default: t.sqliteUseDefault,
    null: t.sqliteSetNull,
    text: t.text,
    integer: t.sqliteWriteInteger,
    real: t.sqliteWriteReal,
    blob: t.sqliteWriteBlob,
  };

  React.useEffect(() => {
    if (!inline) return;
    (inputFocus.current ?? initialFocus.current)?.focus({ preventScroll: true });
  }, [inline]);

  const updateText = (event: React.ChangeEvent<HTMLTextAreaElement>) => {
    const text = event.currentTarget.value;
    const kind = draft.kind === "default" && text && defaultKind ? defaultKind : draft.kind;
    onChange({ kind, text });
  };
  const input = {
    id,
    value: nullMode || draft.kind === "default" ? "" : draft.text,
    onChange: updateText,
    disabled: nullMode,
    placeholder: nullMode ? "NULL" : draft.kind === "default" ? t.sqliteUseDefault : draft.kind === "blob" ? t.sqliteWriteHexHint : undefined,
    autoComplete: "off",
    spellCheck: false,
  };

  return <div className="sqlite-field-editor" onKeyDown={onKeyDown}>
    {!inline && <label htmlFor={id}>{name}</label>}
    <select ref={initialFocus} className="text-input sqlite-field-kind" aria-label={`${name} · ${t.sqliteWriteType}`}
      value={draft.kind} onChange={(event) => onChange({ ...draft, kind: event.currentTarget.value as SqliteFieldDraft["kind"] })}>
      {defaultKind && <option value="default">{labels.default}</option>}
      {sqliteWriteKinds.map((kind) => <option key={kind} value={kind}>{labels[kind]}</option>)}
    </select>
    {inline ? <textarea {...input} ref={inputFocus} rows={2} aria-label={`${t.edit} ${name}`}
      className="text-input sqlite-inline-cell-editor" />
      : <AutoTextarea {...input} className="single-textarea compact-textarea" />}
  </div>;
}
