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
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { PageJump, usePagedRowNavigation } from "../../components/PageJump";
import { AButton, ATextField } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { PcapEndpointStat } from "../../models";
import { downloadTextFile, formatBytes } from "../../utils/files";
import { pcapEndpointsToCsv } from "./analyzer";
import { createPcapIpv6Search, PCAP_PUBLIC_ENDPOINT } from "./endpoint";
import { pcapSearchAction } from "./frameNavigation";
import { PcapEndpointButton } from "./TcpStreamList";

export type PcapEndpointPage = { query: string; page: number };
export const INITIAL_ENDPOINT_DIRECTORY: PcapEndpointPage = { query: "", page: 0 };
const ENDPOINTS_PER_PAGE = 12;

export function PcapEndpointDirectory({ t, endpoints, position, onChange, onOpenEndpoint }: {
  t: Translation;
  endpoints: PcapEndpointStat[];
  position: PcapEndpointPage;
  onChange: (position: PcapEndpointPage) => void;
  onOpenEndpoint: (address: string, trigger: HTMLButtonElement) => void;
}) {
  const heading = React.useId();
  const needle = position.query.normalize("NFKC").trim().toLowerCase();
  const matches = React.useMemo(() => {
    if (!needle) return endpoints;
    const matchIpv6 = createPcapIpv6Search(needle);
    return endpoints.filter(item => item.endpoint.toLowerCase().includes(needle) || matchIpv6?.(item.endpoint));
  }, [endpoints, needle]);
  const count = Math.max(1, Math.ceil(matches.length / ENDPOINTS_PER_PAGE));
  const page = Math.min(position.page, count - 1);
  const start = page * ENDPOINTS_PER_PAGE;
  const changePage = (next: number) => {
    if (next >= 0 && next < count) onChange({ ...position, page: next });
  };
  const { viewport: scroller, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page, pageSize: ENDPOINTS_PER_PAGE, rows: matches, selector: ".pcap-endpoint-link", onPageChange: changePage,
  });
  const navigateSearch = (event: React.KeyboardEvent<HTMLInputElement>) => {
    const action = pcapSearchAction(event, matches.length);
    const target = action && scroller.current?.querySelector<HTMLButtonElement>(".pcap-endpoint-link");
    if (!target) return;
    event.preventDefault();
    target.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    target.focus({ preventScroll: true });
    if (action === "open") target.click();
  };

  return <section className="pcap-top-endpoints" aria-labelledby={heading}>
    <strong id={heading}>{t.pcapEndpoints}</strong>
    <div className="pcap-endpoint-toolbar">
      <ATextField type="search" clearable value={position.query}
        aria-label={t.pcapFilterEndpointAddresses} placeholder={t.pcapFilterEndpointAddresses}
        aria-keyshortcuts="ArrowDown Enter" onKeyDown={navigateSearch}
        onChange={event => onChange({ query: event.currentTarget.value, page: 0 })} />
      <div className="button-row compact-buttons">
        <span role="status">{matches.length.toLocaleString()}{needle && ` / ${endpoints.length.toLocaleString()}`}</span>
        <AButton size="small" variant="outlined" aria-label={t.exportMatchesCsv} title={t.exportMatchesCsv} disabled={!matches.length}
          onClick={() => downloadTextFile("pcap-endpoints.csv", pcapEndpointsToCsv(matches), "text/csv;charset=utf-8")}>{t.exportCsv}</AButton>
      </div>
    </div>
    {matches.length ? <div className="table-scroll compact-scroll" ref={scroller}>
      <table className="data-table" aria-labelledby={heading} aria-rowcount={matches.length + 1}>
        <thead><tr aria-rowindex={1}><th scope="col">{t.endpoint}</th><th scope="col">{t.traffic}</th></tr></thead>
        <tbody>{matches.slice(start, start + ENDPOINTS_PER_PAGE).map((item, index) => <tr key={item.endpoint} aria-rowindex={start + index + 2}>
          <td><PcapEndpointButton address={item.endpoint} label={t.pcapOpenEndpoint} onOpen={onOpenEndpoint}
            onNavigate={event => moveRowFocus(event, start + index)} />
            {item.risk.includes(PCAP_PUBLIC_ENDPOINT) && <small>{t.pcapPublicEndpoint}</small>}</td>
          <td>{formatBytes(item.bytesSent + item.bytesReceived)}</td>
        </tr>)}</tbody>
      </table>
    </div> : <p className="pcap-protocol-empty" role="status">{t.no_matching_rows}</p>}
    {count > 1 && <nav className="pcap-simple-pagination pcap-endpoint-pagination" aria-label={t.pcapEndpointPages}>
      <div className="button-row compact-buttons">
        <AButton size="small" variant="outlined" icon={<LeftOutlined aria-hidden="true" />}
          aria-label={t.previous_page} title={t.previous_page} aria-disabled={page === 0} onClick={() => changePage(page - 1)} />
        <AButton size="small" variant="outlined" icon={<RightOutlined aria-hidden="true" />}
          aria-label={t.next_page} title={t.next_page} aria-disabled={page + 1 === count} onClick={() => changePage(page + 1)} />
      </div>
      <PageJump t={t} page={page} pageCount={count} scope={matches} onPageChange={changePage} />
    </nav>}
  </section>;
}
