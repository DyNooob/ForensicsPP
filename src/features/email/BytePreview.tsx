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
import { BytePageNavigation, HexByteRows } from "../../components/BytePreview";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { hexPreview } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";

const hex = (value: number) => `0x${value.toString(16).toUpperCase()}`;

export function EmailBytePreview({ source, start, end, text, label, t }: {
  source: Blob | Uint8Array;
  start: number;
  end: number;
  text?: boolean;
  label: string;
  t: Translation;
}) {
  const [page, setPage] = React.useState(0);
  const pageBytes = text ? 2048 : 256;
  const offset = start + page * pageBytes;
  const limit = Math.min(offset + pageBytes, end);
  const pageCount = Math.ceil((end - start) / pageBytes);
  const [sample, setSample] = React.useState<{ offset: number; bytes: Uint8Array | null } | null>(null);
  React.useEffect(() => {
    if (!(source instanceof Blob) || limit <= offset) return;
    let active = true;
    void source.slice(offset, limit).arrayBuffer().then(buffer => {
      if (active) setSample({ offset, bytes: buffer.byteLength === limit - offset ? new Uint8Array(buffer) : null });
    }, () => { if (active) setSample({ offset, bytes: null }); });
    return () => { active = false; };
  }, [limit, offset, source]);
  if (end <= start) return <p className="tool-storage-note">{t.emailEmptyAttachment}</p>;

  const available = !(source instanceof Blob) || sample?.offset === offset;
  const bytes = source instanceof Blob ? (available ? sample?.bytes : null) : source.subarray(offset, limit);
  return <div className="email-detail-bytes">
    <p className="tool-storage-note" role="status">{label} <code>{hex(offset)}–{hex(limit - 1)}</code> · {limit - offset} / {(end - start).toLocaleString()} B</p>
    <BytePageNavigation t={t} page={page} count={pageCount} scope={source} onChange={setPage}
      className="email-detail-byte-actions" label={label} />
    <div className="button-row compact-buttons email-detail-byte-actions">
      <AButton variant="text" disabled={!bytes} onClick={() => { if (bytes) void copyText(hexPreview(bytes, bytes.length)); }}>{t.bytePreviewCopyHex}</AButton>
    </div>
    {!available ? <p className="tool-storage-note" role="status">{t.bulkReadingBytes}</p>
      : !bytes ? <p className="analysis-text-warn" role="alert">{t.bulkSourceReadError}</p>
        : text ? <pre key={offset} className="structured-full-value email-original-header" tabIndex={0} role="region"
          aria-label={t.emailOriginalHeader}>{new TextDecoder().decode(bytes)}</pre>
          : <div key={offset} className="structured-full-value email-attachment-bytes" tabIndex={0} role="region" aria-label={t.emailAttachmentBytes}>
            <HexByteRows bytes={bytes} offset={offset} />
          </div>}
  </div>;
}
