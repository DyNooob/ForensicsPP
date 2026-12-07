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

import { useId, useRef, useState } from "react";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";

type RangeDraft = { source: Uint8Array; start: string; length: string; submitted: boolean };
const hexOffset = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

export function BinaryRangeExport({ t, source, offset, visibleLength, parseOffset, onSave }: {
  t: Translation;
  source: Uint8Array;
  offset: number;
  visibleLength: number;
  parseOffset: (value: string, max: number) => number | null;
  onSave: (offset: number, length: number) => void;
}) {
  const [draft, setDraft] = useState<RangeDraft | null>(null);
  const startField = useRef<HTMLInputElement>(null);
  const lengthField = useRef<HTMLInputElement>(null);
  const noticeId = useId();
  const current = draft?.source === source ? draft : { source, start: hexOffset(offset), length: String(visibleLength), submitted: false };
  const start = parseOffset(current.start, source.byteLength - 1);
  const remaining = start === null ? 0 : source.byteLength - start;
  const length = parseOffset(current.length, remaining);
  const startInvalid = current.submitted && start === null;
  const lengthInvalid = current.submitted && start !== null && (length === null || length === 0);
  const end = start !== null && length !== null && length > 0 ? start + length - 1 : null;
  const error = startInvalid ? t.binary_hex_offset_range.replace("{last}", (source.byteLength - 1).toLocaleString())
    : lengthInvalid ? t.binary_hex_export_length_error.replace("{max}", remaining.toLocaleString()) : "";

  return <details className="binary-range-export">
    <summary>{t.binary_hex_export_range}</summary>
    <form className="binary-hex-controls" onSubmit={event => {
      event.preventDefault();
      if (start !== null && length !== null && length > 0) {
        onSave(start, length);
      } else {
        setDraft({ ...current, submitted: true });
        (start === null ? startField : lengthField).current?.focus();
      }
    }}>
      <label><span>{t.binary_hex_export_start}</span><input className="text-input" ref={startField} value={current.start} maxLength={32}
        aria-invalid={startInvalid} aria-describedby={startInvalid ? noticeId : undefined}
        onChange={event => setDraft({ ...current, start: event.currentTarget.value, submitted: false })} /></label>
      <label><span>{t.binary_hex_export_length}</span><input className="text-input" ref={lengthField} value={current.length} maxLength={32}
        aria-invalid={lengthInvalid} aria-describedby={lengthInvalid ? noticeId : undefined}
        onChange={event => setDraft({ ...current, length: event.currentTarget.value, submitted: false })} /></label>
      <AButton variant="outlined" htmlType="submit">{t.binary_hex_save_range}</AButton>
      {draft?.source === source && <AButton variant="text" onClick={() => setDraft(null)}>{t.binary_hex_use_visible_range}</AButton>}
    </form>
    {error ? <p id={noticeId} className="analysis-text-warn" role="alert">{error}</p>
      : start !== null && length !== null && end !== null && <p className="tool-storage-note" role="status">{
        t.binary_hex_export_bounds.replace("{start}", hexOffset(start)).replace("{end}", hexOffset(end))
          .replace("{count}", length.toLocaleString())
      }</p>}
  </details>;
}
