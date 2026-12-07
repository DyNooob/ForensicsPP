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

import type { PcapTcpStream } from "../../models";
import { createPcapIpv6Search } from "./endpoint";

export const STREAMS_PER_PAGE = 50;

export function filterTcpStreams(streams: readonly PcapTcpStream[], query: string) {
  const terms = query.trim().toLowerCase().split(/\s+/).filter(Boolean);
  if (!terms.length) return streams;
  const matchers = terms.map((term) => createPcapIpv6Search(term) ?? ((value: string) => value.toLowerCase().includes(term)));
  return streams.filter((stream) => matchers.every((matches) => matches(stream.endpointA) || matches(stream.endpointB)));
}

export function tcpStreamPage(streams: readonly PcapTcpStream[], selectedKey: string, requestedPage: number | null) {
  const selectedIndex = streams.findIndex((stream) => stream.key === selectedKey);
  const lastPage = Math.max(0, Math.ceil(streams.length / STREAMS_PER_PAGE) - 1);
  const page = requestedPage === null
    ? Math.floor(Math.max(0, selectedIndex) / STREAMS_PER_PAGE)
    : Math.max(0, Math.min(requestedPage, lastPage));
  const first = page * STREAMS_PER_PAGE;
  const rows = streams.slice(first, first + STREAMS_PER_PAGE);
  const selected = selectedIndex >= first && selectedIndex < first + rows.length
    ? streams[selectedIndex]
    : rows[0];
  return { page, lastPage, first, rows, selected };
}
