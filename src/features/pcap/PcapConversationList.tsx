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
import type { PcapConversation } from "../../models";
import { AButton } from "../../components/ui";
import { formatBytes } from "../../utils/files";

const CONVERSATIONS_PER_PAGE = 50;

type Props = {
  t: Translation;
  conversations: PcapConversation[];
  totalCount: number;
  filter: string;
  page: number;
  onFilter: (value: string) => void;
  onPage: (page: number) => void;
  onOpen: (conversation: PcapConversation) => void;
  onExport: () => void;
  endpointLink: (address: string) => React.ReactNode;
};

export function PcapConversationList({ t, conversations, totalCount, filter, page, onFilter, onPage, onOpen, onExport, endpointLink }: Props) {
  const scroller = React.useRef<HTMLDivElement>(null);
  const pageCount = Math.max(1, Math.ceil(conversations.length / CONVERSATIONS_PER_PAGE));
  const currentPage = Math.min(page, pageCount - 1);
  const first = currentPage * CONVERSATIONS_PER_PAGE;
  const visible = conversations.slice(first, first + CONVERSATIONS_PER_PAGE);
  const headings = [t.protocol, t.endpoint_a, t.endpoint_b, t.packets, t.bytes];

  React.useLayoutEffect(() => {
    if (scroller.current) scroller.current.scrollTop = 0;
  }, [filter, currentPage]);

  return <>
    <div className="pcap-list-filter pcap-conversation-filter">
      <input className="text-input" type="search" value={filter} onChange={(event) => onFilter(event.currentTarget.value)}
        placeholder={t.filter_protocol_or_endpoint} aria-label={t.filter_conversations} />
      <div className="button-row compact-buttons">
        <span role="status">{conversations.length.toLocaleString()} / {totalCount.toLocaleString()}</span>
        <AButton variant="outlined" disabled={!conversations.length} onClick={onExport}>{t.exportMatchesCsv}</AButton>
      </div>
    </div>
    {visible.length ? <>
      <div className="table-scroll pcap-conversation-scroll" ref={scroller}>
        <table className="data-table responsive-data-table pcap-conversation-table" role="table" aria-label={t.conversations}
          aria-rowcount={conversations.length + 1}>
          <thead role="rowgroup"><tr role="row" aria-rowindex={1}>
            {headings.map((heading) => <th key={heading} scope="col" role="columnheader">{heading}</th>)}
          </tr></thead>
          <tbody role="rowgroup">{visible.map((item, index) => {
            const open = () => onOpen(item);
            const fields = [
              <div className="pcap-conversation-protocol">
                <button type="button" className="pcap-packet-toggle" onClick={(event) => { event.stopPropagation(); open(); }}
                  aria-label={`${t.pcapOpenConversation} ${item.protocol} ${item.endpointA} ↔ ${item.endpointB}`}>{item.protocol}</button>
                {!!item.applicationProtocols?.length && <small>{item.applicationProtocols.join(" / ")}</small>}
              </div>,
              endpointLink(item.endpointA),
              endpointLink(item.endpointB),
              item.packets.toLocaleString(),
              formatBytes(item.bytes),
            ];
            return <tr key={item.key} role="row" aria-rowindex={first + index + 2} onClick={open}>
              {fields.map((field, column) => <td role="cell" key={headings[column]}>
                <span className="responsive-data-label" aria-hidden="true">{headings[column]}</span>
                <div>{field}</div>
              </td>)}
            </tr>;
          })}</tbody>
        </table>
      </div>
      {pageCount > 1 && <div className="pcap-simple-pagination pcap-conversation-navigation">
        <AButton variant="outlined" disabled={currentPage === 0} onClick={() => onPage(currentPage - 1)}>{t.previous}</AButton>
        <span role="status">{currentPage + 1} / {pageCount}</span>
        <AButton variant="outlined" disabled={currentPage + 1 >= pageCount} onClick={() => onPage(currentPage + 1)}>{t.next}</AButton>
      </div>}
    </> : <p className="pcap-protocol-empty" role="status">{t.no_matching_rows}</p>}
  </>;
}
