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

import { useState, type ReactNode } from "react";
import { AButton, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { PcapDnsItem, PcapTlsHandshake } from "../../models";
import { PcapProtocolSection } from "./PcapProtocolSection";
import { PcapTlsDetails } from "./PcapTlsDetails";
import type { ProtocolKind, ProtocolPage } from "./protocolDirectory";

type Props = {
  t: Translation;
  dns: ProtocolPage<PcapDnsItem>;
  tls: ProtocolPage<PcapTlsHandshake>;
  endpointLink: (address: string) => ReactNode;
  hasEndpoint: (address: string) => boolean;
  frameLink: (number: number, label?: ReactNode, title?: string) => ReactNode;
  hasStream: (key: string) => boolean;
  followStream: (key: string) => void;
  onPageChange: (kind: ProtocolKind, index: number) => void;
};

export function PcapProtocolTables({ t, dns, tls, endpointLink, hasEndpoint, frameLink, hasStream, followStream, onPageChange }: Props) {
  const [handshake, setHandshake] = useState<PcapTlsHandshake | null>(null);
  const endpoints = (source: string, destination: string) => <div className="pcap-protocol-endpoints">
    <span><small>{t.iocSource}</small> {endpointLink(source)}</span>
    <span><small>{t.destination}</small> {endpointLink(destination)}</span>
  </div>;
  const answerValue = (type: string, value: string) =>
    (type === "A" || type === "AAAA") && hasEndpoint(value) ? endpointLink(value) : value;

  return <>
    {dns.total > 0 && <PcapProtocolSection t={t} kind="dns" page={dns} onPageChange={onPageChange}>
      <ResponsiveDataTable className="pcap-dns-scroll pcap-protocol-table"
        label="DNS" pagination={dns}
        headings={["#", t.name, t.componentType, t.endpoint]}
        rows={dns.rows.map((item, index) => ({
          key: `${item.packetNo}-${dns.first + index}`,
          cells: [
            <div className="pcap-dns-meta">
              {frameLink(item.packetNo)}
              {item.endPacketNo != null && frameLink(item.endPacketNo, `→ ${item.endPacketNo}`)}
            </div>,
            <div className="pcap-dns-name">
              <span>{item.name}</span>
              {item.answers?.length === 1 && item.answerCount === 1
                ? <small>{item.answers[0].type}{item.answers[0].value && <> · {answerValue(item.answers[0].type, item.answers[0].value)}</>}</small>
                : item.answers && item.answers.length > 0 && <details>
                  <summary>{t.pcapDnsAnswers} ({item.answerCount ?? item.answers.length})</summary>
                  <ul>{item.answers.map((answer, answerIndex) => <li key={answerIndex}>
                    {answer.name} · {answer.type}{answer.value && <> · {answerValue(answer.type, answer.value)}</>} · {answer.ttl} s
                  </li>)}</ul>
                  {(item.answerCount ?? 0) > item.answers.length && <small>{t.pcapShownMatches} {item.answers.length} / {item.answerCount}</small>}
                </details>}
            </div>,
            <div className="pcap-dns-name">
              <span>{item.type}</span>
              {item.transport && <small>{[item.transport, item.role === "response" ? t.res : t.req, item.responseCode].filter(Boolean).join(" · ")}</small>}
              {item.transactionId != null && <small>ID 0x{item.transactionId.toString(16).padStart(4, "0")}</small>}
              {item.truncated && <small>{t.pcapDnsTruncated}</small>}
            </div>,
            endpoints(item.source, item.destination),
          ],
        }))} />
    </PcapProtocolSection>}
    {tls.total > 0 && <PcapProtocolSection t={t} kind="tls" page={tls} onPageChange={onPageChange}>
      <ResponsiveDataTable className="pcap-tls-scroll pcap-protocol-table"
        label="TLS" pagination={tls}
        headings={[t.handshake, t.endpoint, "SNI / ALPN", t.version, t.details]}
        rows={tls.rows.map((item, index) => ({
          key: `${item.streamKey}-${item.direction}-${item.type}-${tls.first + index}`,
          cells: [
            <div className="pcap-tls-handshake">
              {item.type}
              {item.packetNo != null && <small className="pcap-tls-frame" title={item.timestamp}>
                {frameLink(item.packetNo, `${t.packet_2} #${item.packetNo}`, item.timestamp)}
              </small>}
              {hasStream(item.streamKey) && <AButton variant="text" onClick={() => followStream(item.streamKey)}>{t.follow_stream}</AButton>}
            </div>,
            endpoints(item.source, item.destination),
            <div className="pcap-tls-handshake">
              {item.sni && <span>{item.sni}</span>}
              {item.alpn.length > 0 && <small>{item.alpn.join(", ")}</small>}
              {!item.sni && !item.alpn.length && "--"}
            </div>,
            <div className="pcap-tls-handshake">
              <span>{item.negotiatedVersion || item.recordVersion}</span>
              {item.type === "ClientHello" && item.negotiatedVersion && <small>{t.pcapTlsClientVersions}</small>}
            </div>,
            <AButton variant="text" className="pcap-tls-details-button" aria-haspopup="dialog"
              aria-label={`${t.details} · ${item.type}${item.packetNo === undefined ? "" : ` #${item.packetNo}`}`}
              onClick={() => setHandshake(item)}>
              {item.type === "Certificate" ? `${t.certificates} (${item.certificates.length})` : t.details}
            </AButton>,
          ],
        }))} />
    </PcapProtocolSection>}
    <PcapTlsDetails item={handshake} t={t} onClose={() => setHandshake(null)} frameLink={frameLink} />
  </>;
}
