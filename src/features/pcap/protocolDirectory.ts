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

import type { PcapInfo } from "../../models";
import { createPcapIpv6Search } from "./endpoint";

const PROTOCOL_ROWS_PER_PAGE = 50;

export type ProtocolKind = "http" | "dns" | "tls";

export type ProtocolPage<T> = {
  rows: readonly T[];
  index: number;
  first: number;
  pageCount: number;
  total: number;
};

export function pcapProtocolPage<T>(items: readonly T[], requestedPage: number): ProtocolPage<T> {
  const pageCount = Math.max(1, Math.ceil(items.length / PROTOCOL_ROWS_PER_PAGE));
  const index = Math.min(Math.max(0, requestedPage), pageCount - 1);
  const first = index * PROTOCOL_ROWS_PER_PAGE;
  return { rows: items.slice(first, first + PROTOCOL_ROWS_PER_PAGE), index, first, pageCount, total: items.length };
}

export function filterPcapProtocols(capture: Pick<PcapInfo, "httpItems" | "dnsItems" | "tlsItems"> | null, filter: string) {
  const http = capture?.httpItems ?? [];
  const dns = capture?.dnsItems ?? [];
  const tls = capture?.tlsItems ?? [];
  const query = filter.trim().toLowerCase();
  if (!query) return { http, dns, tls };

  const frameMatch = /^#(\d+)$/.exec(query);
  if (frameMatch) {
    const frame = Number(frameMatch[1]);
    const matchesFrame = (item: { packetNo?: number; frameNumbers?: number[] }) =>
      item.packetNo === frame || item.frameNumbers?.includes(frame) === true;

    return {
      http: http.filter(matchesFrame),
      dns: dns.filter((item) => item.endPacketNo === frame || matchesFrame(item)),
      tls: tls.filter(matchesFrame),
    };
  }

  const matchesIpv6 = createPcapIpv6Search(query);
  if (matchesIpv6) return {
    http: http.filter((item) => [item.source, item.destination, item.host].some(matchesIpv6)),
    dns: dns.filter((item) => matchesIpv6(item.source) || matchesIpv6(item.destination)
      || item.answers?.some((answer) => answer.type === "AAAA" && answer.value != null && matchesIpv6(answer.value))),
    tls: tls.filter((item) => [item.source, item.destination, item.sni].some(matchesIpv6)),
  };

  return {
    http: http.filter((item) => [
      item.packetNo, item.method, item.host, item.path, item.contentType, item.source, item.destination, item.line,
    ].join(" ").toLowerCase().includes(query)),
    dns: dns.filter((item) => [
      item.packetNo, item.endPacketNo, item.name, item.type, item.source, item.destination,
      item.transport, item.role, item.responseCode, item.transactionId == null ? "" : "0x" + item.transactionId.toString(16).padStart(4, "0"),
      ...(item.answers ?? []).flatMap((answer) => [answer.name, answer.type, answer.value]),
    ].join(" ").toLowerCase().includes(query)),
    tls: tls.filter((item) => [
      item.packetNo, item.type, item.source, item.destination, item.sni, item.negotiatedVersion,
      item.alpn.join(" "), item.ja3, item.ja3s, item.ja3Hash, item.ja3sHash,
      ...item.certificates.flatMap((certificate) => [certificate.sha256, certificate.subject, certificate.issuer, certificate.serial]),
    ].join(" ").toLowerCase().includes(query) || item.certificates.some(({ subject, issuer }) =>
      // Accept the original name punctuation as well as the escaped display text.
      [subject, issuer].some((name) => name?.replace(/\\([\\",+=<>;# ])/g, "$1").toLowerCase().includes(query)))),
  };
}
