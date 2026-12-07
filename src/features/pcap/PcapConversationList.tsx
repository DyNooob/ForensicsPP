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

import type React from "react";
import type { Translation } from "../../i18n";
import type { PcapConversation } from "../../models";
import { AButton, ATextField } from "../../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../../components/PageJump";
import { formatBytes } from "../../utils/files";
import { pcapSearchAction, revealPcapResultRow } from "./frameNavigation";

const CONVERSATIONS_PER_PAGE = 50;
const conversationButton = ".pcap-conversation-protocol button";

type Props = {
  t: Translation;
  conversations: PcapConversation[];
  totalCount: number;
  filter: string;
  page: number;
  onFilter: (value: string) => void;
  onPage: (page: number) => void;
  onOpen: (conversation: PcapConversation, trigger: HTMLButtonElement) => void;
  streamIndexByKey: ReadonlyMap<string, number>;
  onOpenPackets: (conversation: PcapConversation, trigger: HTMLButtonElement) => void;
  onExport: () => void;
  endpointLink: (address: string) => React.ReactNode;
};

export function PcapConversationList({ t, conversations, totalCount, filter, page, onFilter, onPage, onOpen, streamIndexByKey,
  onOpenPackets, onExport, endpointLink }: Props) {
  const pageCount = Math.max(1, Math.ceil(conversations.length / CONVERSATIONS_PER_PAGE));
  const currentPage = Math.min(page, pageCount - 1);
  const first = currentPage * CONVERSATIONS_PER_PAGE;
  const visible = conversations.slice(first, first + CONVERSATIONS_PER_PAGE);
  const headings = [t.protocol, t.endpoint_a, t.endpoint_b, t.packets, t.bytes];
  const { viewport: scroller, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: CONVERSATIONS_PER_PAGE, rows: conversations, selector: conversationButton,
    revealRow: revealPcapResultRow, onPageChange: onPage,
  });

  const navigateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const action = pcapSearchAction(event, conversations.length);
    const scroll = scroller.current;
    const button = action && scroll?.querySelector<HTMLButtonElement>(conversationButton);
    if (!scroll || !button) return;
    event.preventDefault();
    revealPcapResultRow(scroll, button);
    if (action === "open") button.click();
  };

  return <>
    <div className="pcap-list-filter pcap-conversation-filter">
      <ATextField type="search" clearable value={filter} onChange={(event) => onFilter(event.currentTarget.value)}
        placeholder={t.filter_protocol_or_endpoint} aria-label={t.filter_conversations}
        aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateSearch} />
      <div className="button-row compact-buttons">
        <span role="status">{conversations.length.toLocaleString()} / {totalCount.toLocaleString()}</span>
        <AButton variant="outlined" disabled={!conversations.length} onClick={onExport}>{t.exportMatchesCsv}</AButton>
      </div>
    </div>
    {visible.length ? <PagedResults t={t} label={t.conversations} page={currentPage} pageSize={CONVERSATIONS_PER_PAGE}
      total={conversations.length} scope={conversations} className="pcap-conversation-navigation" onPageChange={onPage}>
      <div className="table-scroll pcap-conversation-scroll" ref={scroller}>
        <table className="data-table responsive-data-table pcap-conversation-table" role="table" aria-label={t.conversations}
          aria-rowcount={conversations.length + 1}>
          <thead role="rowgroup"><tr role="row" aria-rowindex={1}>
            {headings.map((heading) => <th key={heading} scope="col" role="columnheader">{heading}</th>)}
          </tr></thead>
          <tbody role="rowgroup">{visible.map((item, index) => {
            const endpoints = `${item.endpointA} ↔ ${item.endpointB}`;
            const streamIndex = streamIndexByKey.get(item.key);
            const protocol = streamIndex === undefined ? item.protocol : `${item.protocol} #${streamIndex}`;
            const fields = [
              <div className="pcap-conversation-protocol">
                <button type="button" className="pcap-packet-toggle" onClick={(event) => { event.stopPropagation(); onOpen(item, event.currentTarget); }}
                  aria-label={`${t.pcapOpenConversation} ${protocol} ${endpoints}`}
                  aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, first + index)}
                  title={streamIndex === undefined ? t.pcapConversationPackets : t.followTcpStream}>{protocol}</button>
                {!!item.applicationProtocols?.length && <small>{item.applicationProtocols.join(" / ")}</small>}
              </div>,
              endpointLink(item.endpointA),
              endpointLink(item.endpointB),
              <button type="button" className="pcap-packet-toggle pcap-conversation-packets" title={t.pcapConversationPackets}
                aria-label={`${t.pcapConversationPackets} · ${protocol} · ${item.packets.toLocaleString()} · ${endpoints}`}
                onClick={(event) => { event.stopPropagation(); onOpenPackets(item, event.currentTarget); }}>
                {item.packets.toLocaleString()}
              </button>,
              formatBytes(item.bytes),
            ];
            return <tr key={item.key} role="row" aria-rowindex={first + index + 2}
              onClick={(event) => {
                const button = event.currentTarget.querySelector<HTMLButtonElement>(conversationButton);
                if (button) onOpen(item, button);
              }}>
              {fields.map((field, column) => <td role="cell" key={headings[column]}>
                <span className="responsive-data-label" aria-hidden="true">{headings[column]}</span>
                <div>{field}</div>
              </td>)}
            </tr>;
          })}</tbody>
        </table>
      </div>
    </PagedResults> : <p className="pcap-protocol-empty" role="status">{t.no_matching_rows}</p>}
  </>;
}
