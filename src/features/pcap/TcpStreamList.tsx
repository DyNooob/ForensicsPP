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
import type { InputRef } from "antd";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../../components/PageJump";
import { AButton, ATextField } from "../../components/ui";
import type { copy } from "../../i18n";
import type { PcapTcpStream } from "../../models";
import { formatBytes } from "../../utils/files";
import { STREAMS_PER_PAGE, type tcpStreamPage } from "./streamDirectory";
import { parseNetworkEndpoint } from "./endpoint";
import { pcapSearchAction, revealPcapResultRow } from "./frameNavigation";

const streamButton = ".pcap-stream-toggle";

type Props = {
  t: (typeof copy)["zh"];
  page: ReturnType<typeof tcpStreamPage>;
  streamIndexByKey: ReadonlyMap<string, number>;
  streams: readonly PcapTcpStream[];
  totalCount: number;
  filter: string;
  detailId: string;
  onFilter: (value: string) => void;
  onSelect: (stream: PcapTcpStream, trigger: HTMLButtonElement) => void;
  onEndpoint: (address: string, trigger: HTMLButtonElement) => void;
  onPageChange: (page: number) => void;
};

export function TcpEndpointText({ address }: { address: string }) {
  if (parseNetworkEndpoint(address).port == null) return <>{address}</>;
  const separator = address.lastIndexOf(":");
  return <>{address.slice(0, separator)}<wbr /><span className="pcap-stream-port">{address.slice(separator)}</span></>;
}

export function PcapEndpointButton({ address, label, onOpen, onNavigate }: {
  address: string;
  label: string;
  onOpen: (address: string, trigger: HTMLButtonElement) => void;
  onNavigate?: React.KeyboardEventHandler<HTMLButtonElement>;
}) {
  if (!address || address === "--") return address || "--";
  return <button type="button" className="pcap-endpoint-link" aria-label={label + " " + address}
    aria-keyshortcuts={onNavigate ? pagedRowShortcuts : undefined}
    onKeyDown={(event) => { event.stopPropagation(); onNavigate?.(event); }}
    onClick={(event) => { event.stopPropagation(); onOpen(address, event.currentTarget); }}>
    <TcpEndpointText address={address} />
  </button>;
}

export function TcpStreamList({
  t, page, streamIndexByKey, streams, totalCount, filter, detailId, onFilter, onSelect, onEndpoint, onPageChange,
}: Props) {
  const filterRef = React.useRef<InputRef>(null);
  const { viewport: scrollRef, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: page.page, pageSize: STREAMS_PER_PAGE, rows: streams, selector: streamButton,
    revealRow: revealPcapResultRow, onPageChange,
  });
  const selectedRow = React.useRef<HTMLTableRowElement>(null);
  const selectedKey = page.selected?.key;

  React.useLayoutEffect(() => {
    const scroll = scrollRef.current;
    const row = selectedRow.current;
    if (!scroll || !row) return;
    const focused = scroll.ownerDocument.activeElement;
    if (focused?.matches(streamButton) && scroll.contains(focused)) return;
    const viewport = scroll.getBoundingClientRect();
    const header = scroll.querySelector("thead")?.getBoundingClientRect().height ?? 0;
    const selected = row.getBoundingClientRect();
    if (selected.top < viewport.top + header) scroll.scrollTop += selected.top - viewport.top - header;
    else if (selected.bottom > viewport.bottom) scroll.scrollTop += selected.bottom - viewport.bottom;
  }, [selectedKey, page.page, filter, scrollRef]);

  const clearFilter = () => {
    onFilter("");
    filterRef.current?.focus();
  };
  const navigateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const action = pcapSearchAction(event, streams.length);
    const scroll = scrollRef.current;
    const button = action && scroll?.querySelector<HTMLButtonElement>(streamButton);
    if (!scroll || !button) return;
    event.preventDefault();
    revealPcapResultRow(scroll, button);
    if (action === "open") button.click();
  };

  return (
    <>
      <div className="pcap-list-filter">
        <ATextField ref={filterRef} type="search" clearable value={filter} onChange={(event) => onFilter(event.currentTarget.value)}
          placeholder={t.filter_tcp_endpoints} aria-label={t.filter_tcp_streams}
          aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateSearch} />
        <span>{streams.length.toLocaleString()} / {totalCount.toLocaleString()}</span>
      </div>
      {page.rows.length ? <PagedResults t={t} label={t.tcp_streams} page={page.page} pageSize={STREAMS_PER_PAGE}
        total={streams.length} scope={streams} className="pcap-stream-pagination" onPageChange={onPageChange}>
        <div ref={scrollRef} className="table-scroll pcap-stream-scroll">
          <table className="data-table pcap-stream-table" role="table" aria-label={t.tcp_streams} aria-rowcount={streams.length + 1}>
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
                    onClick={event => {
                      const trigger = event.currentTarget.querySelector<HTMLButtonElement>(streamButton);
                      if (trigger) onSelect(stream, trigger);
                    }}>
                    <td className="pcap-stream-number">
                      <button type="button" className="pcap-stream-toggle" aria-current={selected ? "true" : undefined}
                        aria-controls={detailId}
                        aria-label={`${t.followTcpStream} #${index} · ${stream.endpointA} ↔ ${stream.endpointB}`}
                        aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, page.first + rowIndex)}
                        onClick={(event) => { event.stopPropagation(); onSelect(stream, event.currentTarget); }}>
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
      </PagedResults> : (
        <div className="pcap-stream-empty">
          <span role="status">{t.no_matching_rows}</span>
          <AButton variant="text" onClick={clearFilter}>{t.clearSearch}</AButton>
        </div>
      )}
    </>
  );
}
