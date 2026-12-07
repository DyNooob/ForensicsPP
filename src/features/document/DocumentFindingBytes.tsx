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
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { hexPreview } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";
import { downloadBlob } from "../../utils/files";
import type { DocumentByteRange } from "./analyzer";

const bytesPerRow = 8;
const contextBytes = 16;
const hexOffset = (value: number) => value.toString(16).toUpperCase().padStart(8, "0");

export function DocumentFindingBytes({ file, range, t }: { file: File; range: DocumentByteRange; t: Translation }) {
  const { offset, length } = range;
  const start = Math.max(0, Math.floor((offset - contextBytes) / bytesPerRow) * bytesPerRow);
  const end = Math.min(file.size, Math.ceil((offset + length + contextBytes) / bytesPerRow) * bytesPerRow);
  const [result, setResult] = React.useState<{ file: File; start: number; end: number; bytes: Uint8Array | null } | null>(null);
  const current = result?.file === file && result.start === start && result.end === end ? result : null;
  const bytes = current?.bytes;

  React.useEffect(() => {
    let active = true;
    void file.slice(start, end).arrayBuffer().then(buffer => {
      if (active) setResult({ file, start, end, bytes: buffer.byteLength === end - start ? new Uint8Array(buffer) : null });
    }, () => {
      if (active) setResult({ file, start, end, bytes: null });
    });
    return () => { active = false; };
  }, [file, start, end]);

  if (!current) return <p className="tool-storage-note" role="status">{t.documentByteReading}</p>;
  if (!bytes) return <p className="analysis-text-warn" role="alert">{t.documentByteUnavailable}</p>;
  const selected = bytes.subarray(offset - start, offset - start + length);
  const targetEnd = offset + length;
  const saveContext = () => {
    const name = file.name.replace(/\.pdf$/i, "");
    downloadBlob(`${name}-0x${hexOffset(start)}-0x${hexOffset(end - 1)}.bin`, file.slice(start, end));
  };

  return <>
    <p className="tool-storage-note document-byte-summary">
      {t.documentByteMatch.replace("{offset}", `${offset} (0x${hexOffset(offset)})`).replace("{length}", String(length))}
    </p>
    <div className="document-byte-table">
      {Array.from({ length: Math.ceil(bytes.length / bytesPerRow) }, (_, index) => {
        const row = bytes.subarray(index * bytesPerRow, (index + 1) * bytesPerRow);
        const rowOffset = start + index * bytesPerRow;
        const isMatch = (column: number) => rowOffset + column >= offset && rowOffset + column < targetEnd;
        return <div className="document-byte-row" key={rowOffset}>
          <code className="document-byte-address">{hexOffset(rowOffset)}</code>
          <code className="document-byte-hex">{Array.from(row, (byte, column) => {
            const hex = byte.toString(16).toUpperCase().padStart(2, "0");
            return isMatch(column) ? <mark key={column}>{hex}</mark> : <span key={column}>{hex}</span>;
          })}</code>
          <code className="document-byte-ascii">{Array.from(row, (byte, column) => {
            const char = byte >= 32 && byte <= 126 ? String.fromCharCode(byte) : ".";
            return isMatch(column) ? <mark key={column}>{char}</mark> : <span key={column}>{char}</span>;
          })}</code>
        </div>;
      })}
    </div>
    <div className="button-row compact-buttons document-byte-actions">
      <AButton variant="outlined" onClick={() => void copyText(hexPreview(selected, selected.length))}>{t.documentCopyMatchedHex}</AButton>
      <AButton variant="text" onClick={saveContext}>{t.documentSaveByteContext}</AButton>
    </div>
  </>;
}
