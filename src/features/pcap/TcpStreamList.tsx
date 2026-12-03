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
import type { copy } from "../../i18n";
import type { PcapTcpStream } from "../../models";
import { formatBytes } from "../../utils/files";
import type { tcpStreamPage } from "./streamDirectory";
import { parseNetworkEndpoint } from "./endpoint";

type Props = {
  t: (typeof copy)["zh"];
  page: ReturnType<typeof tcpStreamPage>;
  streamIndexByKey: ReadonlyMap<string, number>;
  matchingCount: number;
  totalCount: number;
  filter: string;
  detailId: string;
  onFilter: (value: string) => void;
  onSelect: (stream: PcapTcpStream) => void;
  onEndpoint: (address: string) => void;
  onPageChange: (page: number) => void;
};

export function TcpEndpointText({ address }: { address: string }) {
  if (parseNetworkEndpoint(address).port == null) return <>{address}</>;
  const separator = address.lastIndexOf(":");
  return <>{address.slice(0, separator)}<wbr /><span className="pcap-stream-port">{address.slice(separator)}</span></>;
}

export function PcapEndpointButton({ address, label, onOpen }: { address: string; label: string; onOpen: (address: string) => void }) {
  if (!address || address === "--") return address || "--";
  return <button type="button" className="pcap-endpoint-link" aria-label={label + " " + address}
    onKeyDown={(event) => event.stopPropagation()}
    onClick={(event) => { event.stopPropagation(); onOpen(address); }}>
    <TcpEndpointText address={address} />
  </button>;
}

export function TcpStreamList({
  t, page, streamIndexByKey, matchingCount, totalCount, filter, detailId, onFilter, onSelect, onEndpoint, onPageChange,
}: Props) {
  const filterRef = React.useRef<HTMLInputElement>(null);
  const scrollRef = React.useRef<HTMLDivElement>(null);
  const selectedRow = React.useRef<HTMLTableRowElement>(null);
  const selectedKey = page.selected?.key;

  React.useLayoutEffect(() => {
    const scroll = scrollRef.current;
    const row = selectedRow.current;
    if (!scroll || !row) return;
    const viewport = scroll.getBoundingClientRect();
    const header = scroll.querySelector("thead")?.getBoundingClientRect().height ?? 0;
    const selected = row.getBoundingClientRect();
    if (selected.top < viewport.top + header) scroll.scrollTop += selected.top - viewport.top - header;
    else if (selected.bottom > viewport.bottom) scroll.scrollTop += selected.bottom - viewport.bottom;
  }, [selectedKey, page.page, filter]);

  const clearFilter = () => {
    onFilter("");
    filterRef.current?.focus();
  };

  return (
    <>
      <div className="pcap-list-filter">
        <input ref={filterRef} className="text-input" type="search" value={filter} onChange={(event) => onFilter(event.currentTarget.value)}
          placeholder={t.filter_tcp_endpoints} aria-label={t.filter_tcp_streams} />
        <span>{matchingCount.toLocaleString()} / {totalCount.toLocaleString()}</span>
      </div>
      {page.rows.length ? (
        <div ref={scrollRef} className="table-scroll pcap-stream-scroll">
          <table className="data-table pcap-stream-table" role="table" aria-label={t.tcp_streams} aria-rowcount={matchingCount + 1}>
            <thead role="rowgroup">
              <tr role="row" aria-rowindex={1}>
                <th scope="col">#</th>
                <th scope="col">{t.endpoint_a}</th>
                <th scope="col">{t.endpoint_b}</th>
                <th scope="col">{t.packets}</th>
                <th scope="col">A → B</th>
                <th scope="col">B → A</th>
                <th scope="col">{t.capture_gaps}</th>
              </tr>
            </thead>
            <tbody role="rowgroup">
              {page.rows.map((stream, rowIndex) => {
                const selected = stream.key === selectedKey;
                const index = streamIndexByKey.get(stream.key);
                const gaps = stream.gapBytesAtoB + stream.gapBytesBtoA;
                return (
                  <tr key={stream.key} role="row" aria-rowindex={page.first + rowIndex + 2}
                    ref={selected ? selectedRow : undefined} className={selected ? "selected-row" : undefined}
                    onClick={() => onSelect(stream)}>
                    <td className="pcap-stream-number">
                      <button type="button" className="pcap-stream-toggle" aria-current={selected ? "true" : undefined}
                        aria-controls={detailId}
                        aria-label={`${t.followTcpStream} #${index} · ${stream.endpointA} ↔ ${stream.endpointB}`}
                        onClick={(event) => { event.stopPropagation(); onSelect(stream); }}>
                        {index}
                      </button>
                    </td>
                    <td className="pcap-stream-endpoint">
                      <span className="pcap-stream-cell-label" aria-hidden="true">A</span>
                      <PcapEndpointButton address={stream.endpointA} label={t.pcapOpenEndpoint} onOpen={onEndpoint} />
                    </td>
                    <td className="pcap-stream-endpoint">
                      <span className="pcap-stream-cell-label" aria-hidden="true">B</span>
                      <PcapEndpointButton address={stream.endpointB} label={t.pcapOpenEndpoint} onOpen={onEndpoint} />
                    </td>
                    <td><span className="pcap-stream-cell-label" aria-hidden="true">{t.packets}</span>{stream.packetCount}</td>
                    <td><span className="pcap-stream-cell-label" aria-hidden="true">A → B</span>{formatBytes(stream.bytesAtoB)}</td>
                    <td><span className="pcap-stream-cell-label" aria-hidden="true">B → A</span>{formatBytes(stream.bytesBtoA)}</td>
                    <td className={gaps ? "analysis-text-warn" : undefined}>
                      <span className="pcap-stream-cell-label" aria-hidden="true">{t.capture_gaps}</span>{formatBytes(gaps)}
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="pcap-stream-empty">
          <span role="status">{t.no_matching_rows}</span>
          <AButton variant="text" onClick={clearFilter}>{t.clearSearch}</AButton>
        </div>
      )}
      {page.lastPage > 0 && (
        <div className="pcap-simple-pagination pcap-stream-pagination">
          <AButton variant="outlined" disabled={page.page === 0} onClick={() => onPageChange(page.page - 1)}>{t.previous}</AButton>
          <span role="status">{page.first + 1}–{page.first + page.rows.length} / {matchingCount.toLocaleString()}</span>
          <AButton variant="outlined" disabled={page.page === page.lastPage} onClick={() => onPageChange(page.page + 1)}>{t.next}</AButton>
        </div>
      )}
    </>
  );
}
