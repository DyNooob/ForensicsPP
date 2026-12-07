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
import { AButton, ASelect, InfoTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import { hexPreview } from "../../utils/binary";
import { copyText } from "../../utils/clipboard";
import { downloadBlob } from "../../utils/files";
import type { BulkArtifact, BulkLocation } from "./analyzer";
import { MAX_MATCH_CHARACTERS } from "./patterns";

export const hexadecimal = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
export const byteRange = ({ offset, endOffset }: BulkLocation) => `${hexadecimal(offset)}–${hexadecimal(endOffset - 1)}`;

export function BulkMatchSource({ file, label, item, t }: { file: File; label: string; item: BulkArtifact; t: Translation }) {
  const [alternate, setAlternate] = React.useState(false);
  const range = (alternate && item.alternateLocation) || item;
  const [sample, setSample] = React.useState<{ range: BulkLocation; bytes: ArrayBuffer | null } | null>(null);
  const matches = sample?.range === range;
  const bytes = matches ? sample.bytes : null;
  const hex = bytes ? hexPreview(new Uint8Array(bytes), bytes.byteLength) : "";
  React.useEffect(() => {
    let current = true;
    const { offset, endOffset } = range;
    const length = endOffset - offset;
    if (!Number.isSafeInteger(offset) || !Number.isSafeInteger(endOffset) || offset < 0 || endOffset > file.size
      || length < 1 || length > MAX_MATCH_CHARACTERS * 2) {
      setSample({ range, bytes: null });
      return;
    }
    void file.slice(offset, endOffset).arrayBuffer().then(buffer => {
      if (current) setSample({ range, bytes: buffer.byteLength === length ? buffer : null });
    }, () => {
      if (current) setSample({ range, bytes: null });
    });
    return () => { current = false; };
  }, [file, range]);

  return <>
    <InfoTable rows={[[t.sourceFile, label], [t.componentType, item.type], [t.httpHeaderValue, item.value],
      [t.bulkByteRange, `${byteRange(range)} · ${range.encoding}`]]} />
    {item.alternateLocation && <div className="bulk-match-range-picker">
      <ASelect aria-label={t.bulkByteRange} value={alternate ? "alternate" : "primary"} onChange={value => setAlternate(value === "alternate")}
        options={[{ value: "primary", label: `${byteRange(item)} · ${item.encoding}` },
          { value: "alternate", label: `${byteRange(item.alternateLocation)} · ${item.alternateLocation.encoding}` }]} />
    </div>}
    {item.context && <details className="bulk-match-context"><summary>{t.bulkShowContext}</summary>
      <pre className="structured-full-value">{item.context}</pre>
    </details>}
    {!matches ? <p className="tool-storage-note" role="status">{t.bulkReadingBytes}</p>
      : !bytes ? <p className="analysis-text-warn" role="alert">{t.bulkSourceReadError}</p>
        : <>
          <pre className="structured-full-value bulk-match-hex" tabIndex={0} aria-label={t.bulkSourceBytes}>{hex}</pre>
          <div className="button-row compact-buttons bulk-match-actions">
            <AButton variant="text" onClick={() => void copyText(hex)}>{t.bulkCopyHex}</AButton>
            <AButton variant="outlined" onClick={() => downloadBlob(`${file.name}-${hexadecimal(range.offset)}.bin`,
              new Blob([bytes], { type: "application/octet-stream" }))}>{t.bulkSaveBytes}</AButton>
          </div>
        </>}
  </>;
}
