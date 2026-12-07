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
import { ReaderBytePreview } from "../../components/ReaderBytePreview";
import { evidenceReaderFromBlob } from "../../core/evidence/reader";
import type { Translation } from "../../i18n";
import { parseByteOffset } from "../../utils/binary";
import { downloadBlob } from "../../utils/files";
import { parseMemoryAddress } from "./minidump";

export type MemorySourceSpan = { title: string; offset: number; length: number; target?: number; virtualBase?: string; wholeDump?: boolean };
export const memoryHex = (value: bigint | number) => `0x${value.toString(16).toUpperCase()}`;

export function MemorySourceBytes({ file, span, active, t }: { file: File; span: MemorySourceSpan; active: boolean; t: Translation }) {
  const { offset, target } = span;
  const length = Math.max(0, Math.min(span.length, file.size - offset));
  const virtualBase = span.virtualBase === undefined ? null : BigInt(span.virtualBase);
  const reader = React.useMemo(() => evidenceReaderFromBlob(file), [file]);
  const read = React.useCallback((start: number, length: number, signal: AbortSignal) => reader.read(start, length, { signal }), [reader]);
  const parseOffset = (input: string, max: number) => {
    const virtual = /^VA\s+(.+)$/i.exec(input.normalize("NFKC").trim());
    if (!virtual) return parseByteOffset(input, max);
    const address = parseMemoryAddress(virtual[1]);
    if (virtualBase === null || address === null) return null;
    const delta = address - virtualBase;
    return delta >= 0n && delta < BigInt(length) ? offset + Number(delta) : null;
  };

  return <ReaderBytePreview base={offset} length={length} initialOffset={target ?? offset} active={active} read={read}
    name={`${file.name}-page`} offsetLabel={t.memoryDumpOffset} bytesLabel={t.memorySourceBytes}
    offsetHint={virtualBase === null ? undefined : t.memoryPreviewAddressHint} parseOffset={parseOffset}
    secondaryAddress={virtualBase === null ? undefined : {
      label: t.memoryVirtualAddress,
      format: start => memoryHex(virtualBase + BigInt(start - offset)),
    }}
    rangeDownload={span.wholeDump ? undefined : { label: t.memoryDownloadRange, onDownload: () => {
      downloadBlob(`${file.name}-${memoryHex(offset)}.bin`, file.slice(offset, offset + length, "application/octet-stream"));
    } }} t={t} />;
}
