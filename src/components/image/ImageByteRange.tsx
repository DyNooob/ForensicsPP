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
import type { Translation } from "../../i18n";
import { hexPreview } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";
import { PageJump } from "../PageJump";
import { AButton } from "../ui";

const BYTES_PER_PAGE = 128;
const BYTES_PER_LINE = 8;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

export function ImageResultPages({ t, page, count, scope, onChange }: {
  t: Translation; page: number; count: number; scope: unknown; onChange: (page: number) => void;
}) {
  if (count < 2) return null;
  return <div className="button-row compact-buttons image-result-pages">
    <AButton variant="outlined" disabled={page === 0} onClick={() => onChange(page - 1)}>{t.previous}</AButton>
    <PageJump t={t} page={page} pageCount={count} scope={scope} onPageChange={onChange} />
    <AButton variant="outlined" disabled={page + 1 >= count} onClick={() => onChange(page + 1)}>{t.next}</AButton>
  </div>;
}

export function ImageByteRange({ bytes, offset, endOffset, targetOffset, label, actions, english, t }: {
  bytes: Uint8Array; offset: number; endOffset: number; targetOffset: number | null; label: string;
  actions: React.ReactNode; english: boolean; t: Translation;
}) {
  const [page, setPage] = React.useState(() => targetOffset !== null && targetOffset >= offset && targetOffset < endOffset
    ? Math.floor((targetOffset - offset) / BYTES_PER_PAGE) : 0);
  const size = endOffset - offset;
  const start = offset + page * BYTES_PER_PAGE;
  const end = Math.min(start + BYTES_PER_PAGE, endOffset);
  const windowBytes = bytes.subarray(start, end);
  const lines = Array.from({ length: Math.ceil(windowBytes.length / BYTES_PER_LINE) }, (_, index) => {
    const first = index * BYTES_PER_LINE;
    const lineStart = start + first;
    const line = windowBytes.subarray(first, first + BYTES_PER_LINE);
    const target = targetOffset === null ? -1 : targetOffset - lineStart;
    return <div key={lineStart} className="image-byte-line">
      <span>{lineStart.toString(16).padStart(8, "0").toUpperCase()}</span>{"  "}
      <code>{target >= 0 && target < line.length
        ? <>{target > 0 && hexPreview(line, target) + " "}<mark>{hexPreview(line.subarray(target), 1)}</mark>
          {target + 1 < line.length && " " + hexPreview(line.subarray(target + 1), BYTES_PER_LINE)}</>
        : hexPreview(line, BYTES_PER_LINE)}</code>
    </div>;
  });

  return <>
    <div className="button-row compact-buttons image-byte-actions">
      {actions}
      <AButton variant="text" onClick={() => void copyText(hexPreview(windowBytes, windowBytes.length))}>
        {english ? "Copy page hex" : "复制本页十六进制"}
      </AButton>
    </div>
    <p className="tool-storage-note" role="status">{hex(start)}–{hex(end - 1)} · {windowBytes.length} / {size.toLocaleString()} B</p>
    <div className="image-byte-hex" aria-label={label}>{lines}</div>
    <ImageResultPages t={t} page={page} count={Math.ceil(size / BYTES_PER_PAGE)} scope={offset} onChange={setPage} />
  </>;
}
