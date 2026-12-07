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

import type { Translation } from "../i18n";
import { hexPreview } from "../utils/binary";
import { PageJump } from "./PageJump";
import { AButton } from "./ui";

const LINE_BYTES = 8;

export function HexByteRows({ bytes, offset, highlight }: {
  bytes: Uint8Array;
  offset: number;
  highlight?: { start: number; end: number } | null;
}) {
  return Array.from({ length: Math.ceil(bytes.length / LINE_BYTES) }, (_, index) => {
    const first = index * LINE_BYTES;
    const address = offset + first;
    const row = bytes.subarray(first, first + LINE_BYTES);
    const encoded = hexPreview(row, row.length);
    const ascii = Array.from(row, value => value >= 32 && value <= 126 ? String.fromCharCode(value) : ".").join("");
    const start = highlight ? Math.max(0, highlight.start - address) : 0;
    const end = highlight ? Math.min(row.length, highlight.end - address) : 0;
    const marked = (value: string, first: number, last: number) => <>{value.slice(0, first)}<mark>{value.slice(first, last)}</mark>{value.slice(last)}</>;
    return <div key={address} className="byte-preview-line">
      <span>{"0x" + address.toString(16).toUpperCase()}</span>
      <code>{start < end ? marked(encoded, start * 3, end * 3 - 1) : encoded}</code>
      <code>{start < end ? marked(ascii, start, end) : ascii}</code>
    </div>;
  });
}

export function BytePageNavigation({ t, page, count, scope, onChange, className, label }: {
  t: Translation;
  page: number;
  count: number;
  scope: unknown;
  onChange: (page: number) => void;
  className?: string;
  label: string;
}) {
  if (count < 2) return null;
  return <div className={["button-row", "compact-buttons", className].filter(Boolean).join(" ")} role="group" aria-label={label}>
    <AButton variant="text" disabled={page === 0} onClick={() => onChange(page - 1)}>{t.previous}</AButton>
    <AButton variant="text" disabled={page + 1 >= count} onClick={() => onChange(page + 1)}>{t.next}</AButton>
    <PageJump t={t} page={page} pageCount={count} scope={scope} onPageChange={onChange} />
  </div>;
}
