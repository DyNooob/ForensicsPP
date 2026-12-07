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
import { BytePageNavigation, HexByteRows } from "./BytePreview";
import { AButton } from "./ui";
import type { Translation } from "../i18n";
import { hexPreview, parseByteOffset } from "../utils/binary";
import { copyText } from "../utils/clipboard";
import { downloadBlob, formatBytes } from "../utils/files";

const hexOffset = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
type SecondaryAddress = { label: string; format: (offset: number) => string };

export function ByteOffsetJump({ offset, min, max, scope, label, hint, parseOffset = parseByteOffset, secondaryAddress,
  disabled, onJump, t }: {
  offset: number;
  min: number;
  max: number;
  scope: unknown;
  label: string;
  hint?: string;
  parseOffset?: (value: string, max: number) => number | null;
  secondaryAddress?: SecondaryAddress;
  disabled?: boolean;
  onJump: (offset: number) => void;
  t: Translation;
}) {
  const [draft, setDraft] = React.useState<{ scope: unknown; offset: number; value: string; invalid: boolean } | null>(null);
  const current = draft?.scope === scope && draft?.offset === offset ? draft : null;
  const value = current?.value ?? hexOffset(offset);
  const invalid = current?.invalid ?? false;
  const errorId = React.useId();
  const hintId = React.useId();
  const description = [hint ? hintId : "", invalid ? errorId : ""].filter(Boolean).join(" ");
  React.useEffect(() => {
    setDraft(previous => previous && (previous.scope !== scope || previous.offset !== offset) ? null : previous);
  }, [scope, offset]);
  return <>
    <form className="reader-byte-jump" onSubmit={event => {
      event.preventDefault();
      if (disabled) return;
      const next = parseOffset(value, max);
      if (next === null || next < min || next > max) {
        setDraft({ scope, offset, value, invalid: true });
        return;
      }
      setDraft(null);
      onJump(next);
    }}>
      <input className="text-input" value={value} maxLength={32} autoComplete="off" spellCheck={false} disabled={disabled}
        aria-label={label} aria-invalid={invalid} aria-describedby={description || undefined}
        onChange={event => setDraft({ scope, offset, value: event.currentTarget.value, invalid: false })} />
      <AButton variant="outlined" htmlType="submit" disabled={disabled}>{t.binary_hex_go_to_offset}</AButton>
    </form>
    {hint && <p className="status-note reader-byte-range" id={hintId}>{hint}</p>}
    {invalid && <p role="alert" id={errorId} className="analysis-text-warn">
      {t.bytePreviewOffsetRange.replace("{first}", hexOffset(min)).replace("{last}", hexOffset(max))}
      {secondaryAddress && <> {secondaryAddress.label} <code>{secondaryAddress.format(min)}–{secondaryAddress.format(max)}</code></>}
    </p>}
  </>;
}

export function ReaderBytePreview({ read, base, length, initialOffset = base, pageSize = 256, active, name,
  offsetLabel, offsetHint, emptyMessage, parseOffset = parseByteOffset, secondaryAddress, bytesLabel, rangeDownload, sourceAction, t }: {
  read: (start: number, length: number, signal: AbortSignal) => Promise<Uint8Array | null>;
  base: number;
  length: number;
  initialOffset?: number;
  pageSize?: number;
  active: boolean;
  name: string;
  offsetLabel: string;
  offsetHint?: string;
  emptyMessage?: string;
  parseOffset?: (value: string, max: number) => number | null;
  secondaryAddress?: SecondaryAddress;
  bytesLabel?: string;
  rangeDownload?: { label: string; onDownload: () => void };
  sourceAction?: { label: string; onOpen: (offset: number, trigger: HTMLElement) => void };
  t: Translation;
}) {
  const [view, setView] = React.useState({ page: Math.floor((initialOffset - base) / pageSize), highlight: initialOffset });
  const [sample, setSample] = React.useState<{ start: number; bytes: Uint8Array | null } | null>(null);
  const scroller = React.useRef<HTMLDivElement>(null);
  const start = base + view.page * pageSize;
  const end = Math.min(start + pageSize, base + length);
  const last = base + length - 1;
  const pageCount = Math.ceil(length / pageSize);
  const bytes = sample?.start === start ? sample.bytes : null;

  React.useEffect(() => {
    if (!active || end <= start) return;
    const controller = new AbortController();
    void read(start, end - start, controller.signal).then(result => {
      if (!controller.signal.aborted) setSample({ start, bytes: result?.length === end - start ? result : null });
    }, () => {
      if (!controller.signal.aborted) setSample({ start, bytes: null });
    });
    return () => controller.abort();
  }, [active, end, read, start]);

  React.useLayoutEffect(() => {
    const viewport = scroller.current;
    if (!viewport) return;
    const line = viewport.querySelector("mark")?.closest(".byte-preview-line");
    viewport.scrollTop = line
      ? viewport.scrollTop + line.getBoundingClientRect().top - viewport.getBoundingClientRect().top - viewport.clientHeight / 3
      : 0;
  }, [bytes, view]);

  if (!length) return <p className="status-note">{emptyMessage ?? t.binary_hex_empty}</p>;

  return <div className="reader-byte-preview">
    <p className="status-note reader-byte-range" role="status">
      {offsetLabel} <code>{hexOffset(start)}–{hexOffset(end - 1)}</code> · {formatBytes(end - start)} / {formatBytes(length)}
    </p>
    {secondaryAddress && <p className="status-note reader-byte-range">
      {secondaryAddress.label} <code>{secondaryAddress.format(start)}–{secondaryAddress.format(end - 1)}</code>
    </p>}
    <ByteOffsetJump offset={view.highlight < 0 ? start : view.highlight} min={base} max={last} label={offsetLabel} hint={offsetHint}
      scope={read} parseOffset={parseOffset} secondaryAddress={secondaryAddress} t={t}
      onJump={offset => setView({ page: Math.floor((offset - base) / pageSize), highlight: offset })} />
    <BytePageNavigation t={t} page={view.page} count={pageCount} scope={read} onChange={page => setView({ page, highlight: -1 })} label={bytesLabel ?? t.hex_context} />
    <div className="button-row compact-buttons">
      <AButton variant="text" disabled={!bytes} onClick={() => { if (bytes) void copyText(hexPreview(bytes, bytes.length)); }}>{t.bytePreviewCopyHex}</AButton>
      <AButton variant="outlined" disabled={!bytes} onClick={() => {
        if (bytes) downloadBlob(`${name}-${hexOffset(start)}.bin`, new Blob([bytes.slice()], { type: "application/octet-stream" }));
      }}>{t.bytePreviewSavePage}</AButton>
      {rangeDownload && <AButton variant="outlined" disabled={!bytes} onClick={rangeDownload.onDownload}>{rangeDownload.label}</AButton>}
      {sourceAction && <AButton variant="text" disabled={!bytes} onClick={event => sourceAction.onOpen(view.highlight < 0 ? start : view.highlight, event.currentTarget)}>
        {sourceAction.label}
      </AButton>}
    </div>
    {sample?.start !== start ? <p className="status-note" role="status">{t.bulkReadingBytes}</p>
      : !bytes ? <p className="analysis-text-warn" role="alert">{t.bulkSourceReadError}</p>
        : <div ref={scroller} className="reader-hex-preview structured-full-value" role="region" aria-label={bytesLabel ?? t.hex_context} tabIndex={0}>
          <HexByteRows bytes={bytes} offset={start} highlight={{ start: view.highlight, end: view.highlight + 1 }} />
        </div>}
  </div>;
}
