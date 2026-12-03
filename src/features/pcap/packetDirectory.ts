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

import type { PcapConversation, PcapPacket } from "../../models";
import { pcapConversationPacketMatch } from "./analyzer";
import { createPcapEndpointMatcher, createPcapIpv6Search, networkEndpoint } from "./endpoint";
import { pcapPacketApplications, pcapPacketTransport, type PcapPacketTransport } from "./packetProtocols";

export const PACKETS_PER_PAGE = 250;

export type PcapPacketSort = "no" | "time" | "size" | "protocol";
export type PcapPacketFilters = {
  query: string;
  conversation: PcapConversation | null;
  protocols: string[];
  transports?: PcapPacketTransport[];
  endpoint: string | null;
};

export const emptyPacketFilters: PcapPacketFilters = { query: "", conversation: null, protocols: [], endpoint: null };

export function sortPcapPackets(packets: readonly PcapPacket[], order: PcapPacketSort) {
  const rows = [...packets];
  if (order === "time") {
    const times = new Map(rows.map((packet) => {
      const time = Date.parse(packet.timestamp);
      return [packet.no, Number.isFinite(time) ? time : Infinity];
    }));
    return rows.sort((a, b) => times.get(a.no)! - times.get(b.no)! || a.no - b.no);
  }
  if (order === "size") return rows.sort((a, b) => b.captured - a.captured || a.no - b.no);
  if (order === "protocol") return rows.sort((a, b) =>
    (pcapPacketApplications(a)[0] ?? a.protocol).localeCompare(pcapPacketApplications(b)[0] ?? b.protocol) || a.no - b.no);
  return rows.sort((a, b) => a.no - b.no);
}

function createPacketQuery(query: string) {
  const value = query.trim().toLowerCase();
  if (!value) return undefined;
  const ipv6 = createPcapIpv6Search(value);
  if (ipv6) return createPacketEndpointMatch(ipv6);
  return (packet: PcapPacket) => [
    packet.no, packet.protocol, pcapPacketTransport(packet), ...pcapPacketApplications(packet),
    packet.source, packet.destination, packet.sourcePort, packet.destinationPort, packet.info,
    networkEndpoint(packet.source, packet.sourcePort), networkEndpoint(packet.destination, packet.destinationPort),
  ].join(" ").toLowerCase().includes(value);
}

function createPacketEndpointMatch(matches: (address: string) => boolean) {
  return (packet: PcapPacket) => matches(networkEndpoint(packet.source, packet.sourcePort))
    || matches(networkEndpoint(packet.destination, packet.destinationPort));
}

function matchesTransport(packet: PcapPacket, transports: readonly PcapPacketTransport[]) {
  const transport = pcapPacketTransport(packet);
  return transport !== undefined && transports.includes(transport);
}

function matchesProtocol(packet: PcapPacket, protocols: readonly string[]) {
  return protocols.includes(packet.protocol) || pcapPacketApplications(packet).some((application) => protocols.includes(application));
}

export function filterPcapPackets(packets: readonly PcapPacket[], filters: PcapPacketFilters) {
  const query = createPacketQuery(filters.query);
  const endpoint = filters.endpoint && createPacketEndpointMatch(createPcapEndpointMatcher(filters.endpoint));
  if (!query && !filters.conversation && !filters.protocols.length && !filters.transports?.length && !endpoint) return packets;
  return packets.filter((packet) =>
    (!filters.transports?.length || matchesTransport(packet, filters.transports))
    && (!filters.protocols.length || matchesProtocol(packet, filters.protocols))
    && (!filters.conversation || pcapConversationPacketMatch(filters.conversation, packet))
    && (!endpoint || endpoint(packet))
    && (!query || query(packet)));
}

export function locatePcapPacket(ordered: readonly PcapPacket[], visible: readonly PcapPacket[], target: PcapPacket, filters: PcapPacketFilters) {
  const existing = visible.findIndex((packet) => packet.no === target.no);
  if (existing >= 0) return { page: Math.floor(existing / PACKETS_PER_PAGE), filters };

  const compatible = {
    ...filters,
    query: createPacketQuery(filters.query)?.(target) ? filters.query : "",
    conversation: filters.conversation && pcapConversationPacketMatch(filters.conversation, target) ? filters.conversation : null,
    protocols: matchesProtocol(target, filters.protocols) ? filters.protocols : [],
    ...(filters.transports?.length && !matchesTransport(target, filters.transports) ? { transports: [] } : {}),
    endpoint: filters.endpoint && createPacketEndpointMatch(createPcapEndpointMatcher(filters.endpoint))(target) ? filters.endpoint : null,
  };
  const next = filterPcapPackets(ordered, compatible).findIndex((packet) => packet.no === target.no);
  if (next < 0) return null;
  return { page: Math.floor(next / PACKETS_PER_PAGE), filters: compatible };
}
