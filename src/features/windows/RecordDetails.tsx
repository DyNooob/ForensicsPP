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
import { AButton, InfoTable } from "../../components/ui";
import { ReaderBytePreview } from "../../components/ReaderBytePreview";
import type { Translation } from "../../i18n";
import type { WindowsArtifactRecord } from "../../models";
import { downloadBlob } from "../../utils/files";

const PREVIEW_BYTES = 512;

export function windowsRecordName(record: WindowsArtifactRecord) {
  return record.fields.Filename ?? record.fields.Name ?? record.id;
}

export function WindowsRecordDetails({ record, source, original, t }: {
  record: WindowsArtifactRecord;
  source: File | null;
  original?: { open: () => void; busy: boolean; feedback?: React.ReactNode };
  t: Translation;
}) {
  const [view, setView] = React.useState<"initial" | "bytes" | "fields">("initial");
  const readerRef = React.useRef<HTMLDivElement>(null);
  const range = record.sourceRange;
  const validRange = source && range && Number.isSafeInteger(range.offset) && Number.isSafeInteger(range.length)
    && range.offset >= 0 && range.length > 0 && range.offset + range.length <= source.size;
  const showingBytes = Boolean(view === "bytes" && validRange);
  const read = React.useCallback(async (start: number, length: number, signal: AbortSignal) => {
    if (!source || !range || start < range.offset || start + length > range.offset + range.length) return null;
    const bytes = new Uint8Array(await source.slice(start, start + length).arrayBuffer());
    signal.throwIfAborted();
    return bytes;
  }, [range, source]);

  React.useLayoutEffect(() => {
    if (showingBytes) readerRef.current?.querySelector("input")?.focus();
  }, [showingBytes]);

  return <>
    {validRange && source && range ? <section className="windows-record-bytes" aria-label={t.windowsSourceBytes}>
      {!showingBytes && <p className="tool-storage-note">{t.windowsRecordByteRange
        .replace("{offset}", `0x${range.offset.toString(16).toUpperCase()}`)
        .replace("{length}", String(range.length))}</p>}
      <div className="button-row compact-buttons">
        <AButton variant="outlined" aria-expanded={showingBytes} onClick={() => setView(showingBytes ? "fields" : "bytes")}>
          {showingBytes ? t.windowsBackToRecordFields : t.windowsPreviewSourceBytes}
        </AButton>
        <AButton variant="text" onClick={() => downloadBlob(`${source.name}-${record.id}.bin`,
          source.slice(range.offset, range.offset + range.length, "application/octet-stream"))}>{t.windowsSaveSourceBytes}</AButton>
      </div>
      {view !== "initial" && <div ref={readerRef} hidden={!showingBytes}>
        <ReaderBytePreview read={read} base={range.offset} length={range.length} pageSize={PREVIEW_BYTES} active={showingBytes}
          name={`${source.name}-${record.id}`} offsetLabel={t.sourceFileOffset} bytesLabel={t.windowsSourceBytes} t={t} />
      </div>}
    </section> : range && <div className="windows-record-bytes">
      <p className="tool-storage-note">{original ? t.windowsReconnectHint : t.windowsSourceUnavailable}</p>
      {original && <AButton variant="outlined" disabled={original.busy} onClick={() => {
        setView("bytes");
        original.open();
      }}>{t.openOriginalFile}</AButton>}
      {original?.feedback}
    </div>}
    {!showingBytes && <InfoTable rows={[[t.kind, record.kind], ...Object.entries(record.fields)]} />}
  </>;
}
