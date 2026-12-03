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
import { WarningNotice } from "../../components/AnalysisNotice";
import type { Translation } from "../../i18n";
import type { PcapExtractedFile } from "../../models";
import { copyText } from "../../utils/clipboard";
import { formatBytes } from "../../utils/files";

const FILES_PER_PAGE = 25;

export type ExtractedFilePage = { query: string; page: number };

export function extractedBytesAvailable(file: PcapExtractedFile) {
  return (file.framing === "content-length" || file.framing === "chunked" || file.framing === "connection-close") &&
    file.bytes.byteLength === file.size;
}

export function extractedFileDigest(file: PcapExtractedFile, calculated?: string) {
  const digest = calculated ?? file.sha256;
  return /^[a-f\d]{64}$/i.test(digest) ? digest.toLowerCase() : "";
}

type Props = {
  files: PcapExtractedFile[];
  directory: ExtractedFilePage;
  hashes: Readonly<Record<number, string>>;
  hashingIndex: number | null;
  bytesLimited: boolean;
  t: Translation;
  onChange: (directory: ExtractedFilePage) => void;
  onHash: (index: number) => void;
  onSave: (index: number) => void;
  onOpenCapture: () => void;
  frameLink: (packetNo: number, label: React.ReactNode) => React.ReactNode;
  endpointLink: (address: string) => React.ReactNode;
};

export function PcapExtractedFiles({
  files, directory, hashes, hashingIndex, bytesLimited, t, onChange, onHash, onSave, onOpenCapture, frameLink, endpointLink
}: Props) {
  const scroller = React.useRef<HTMLDivElement>(null);
  const search = React.useRef<HTMLInputElement>(null);
  const { query } = directory;
  const indexed = React.useMemo(() => files.map((item, index) => ({
    item, index, text: [item.filename, item.host, item.path, item.signature, item.contentType, item.source, item.destination].join(" ").toLowerCase(),
  })), [files]);
  const matches = React.useMemo(() => {
    const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean).map((value) => ({
      value, frame: /^#\d+$/.test(value) ? Number(value.slice(1)) : null,
    }));
    return terms.length ? indexed.filter(({ item, text }) => terms.every(({ value, frame }) => (
      frame === null ? text.includes(value) : item.packetNo === frame
    ))) : indexed;
  }, [indexed, query]);
  const lastPage = Math.max(0, Math.ceil(matches.length / FILES_PER_PAGE) - 1);
  const page = Math.min(directory.page, lastPage);
  const first = page * FILES_PER_PAGE;
  const visible = matches.slice(first, first + FILES_PER_PAGE);

  React.useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [page, query]);

  return (
    <div className="pcap-extracted">
      {files.some((item) => !item.framing) && <WarningNotice text={t.httpLegacyFiles} />}
      {bytesLimited && (
        <div className="pcap-extracted-reopen">
          <WarningNotice text={t.pcapExtractedBytesMissing} />
          <AButton variant="outlined" onClick={onOpenCapture}>{t.open_packet_capture}</AButton>
        </div>
      )}
      <div className="pcap-list-filter pcap-extracted-filter">
        <input ref={search} className="text-input" type="search" value={query}
          placeholder={t.pcapExtractedSearch} aria-label={t.pcapExtractedSearch}
          onChange={(event) => onChange({ query: event.currentTarget.value, page: 0 })} />
        <span role="status">{matches.length.toLocaleString()} / {files.length.toLocaleString()}</span>
      </div>
      {visible.length > 0 ? (
        <div className="pcap-extracted-scroll" ref={scroller}>
          <ul className="pcap-extracted-list" role="list" aria-label={t.extracted_files}>
            {visible.map(({ item, index }, row) => {
              const digest = extractedFileDigest(item, hashes[index]);
              const available = extractedBytesAvailable(item);
              const calculating = hashingIndex === index;
              const filename = item.filename || `http-payload-${index + 1}.bin`;
              const type = item.signature !== item.contentType
                ? [item.signature, item.contentType].filter((value) => value && value !== "--").join(" / ")
                : item.contentType;
              return (
                <li className="pcap-extracted-row" key={index} aria-posinset={first + row + 1} aria-setsize={matches.length}>
                  <div className="pcap-extracted-main">
                    <div className="pcap-extracted-identity">
                      <strong>{filename}</strong>
                      <div className="pcap-extracted-meta">
                        {frameLink(item.packetNo, `#${item.packetNo}`)}
                        <span>{formatBytes(item.size)}</span>
                        {type && type !== "--" && <span>{type}</span>}
                      </div>
                    </div>
                    <div className="pcap-extracted-actions">
                      <AButton variant="text" className="pcap-extracted-digest-action" loading={calculating}
                        disabled={!digest && (!available || (hashingIndex !== null && !calculating))}
                        onClick={() => digest ? void copyText(digest) : onHash(index)}>
                        {digest ? t.copySha256 : t.pcapCalculateSha256}
                      </AButton>
                      <AButton variant="outlined" disabled={!available} onClick={() => onSave(index)}>{t.save}</AButton>
                    </div>
                  </div>
                  {digest && <code className="pcap-extracted-digest" aria-label="SHA-256">{digest}</code>}
                  {!available && <p className="pcap-extracted-unavailable">{t.re_analyze_the_capture_before_saving}</p>}
                  <details className="pcap-extracted-details">
                    <summary aria-label={`${t.details} · ${filename}`}>{t.details}</summary>
                    <dl>
                      <div><dt>Host</dt><dd>{item.host || "--"}</dd></div>
                      <div><dt>{t.jsonPath}</dt><dd>{item.path || "--"}</dd></div>
                      <div><dt>{t.iocSource}</dt><dd>{endpointLink(item.source)}</dd></div>
                      <div><dt>{t.destination}</dt><dd>{endpointLink(item.destination)}</dd></div>
                    </dl>
                  </details>
                </li>
              );
            })}
          </ul>
        </div>
      ) : (
        <div className="pcap-stream-empty">
          <span role="status">{t.no_matching_rows}</span>
          <AButton variant="text" onClick={() => { onChange({ query: "", page: 0 }); search.current?.focus(); }}>{t.clearSearch}</AButton>
        </div>
      )}
      {lastPage > 0 && (
        <div className="pcap-simple-pagination pcap-extracted-pagination">
          <AButton variant="outlined" disabled={page === 0} onClick={() => onChange({ query, page: page - 1 })}>{t.previous}</AButton>
          <span role="status">{first + 1}–{first + visible.length} / {matches.length.toLocaleString()}</span>
          <AButton variant="outlined" disabled={page === lastPage} onClick={() => onChange({ query, page: page + 1 })}>{t.next}</AButton>
        </div>
      )}
    </div>
  );
}
