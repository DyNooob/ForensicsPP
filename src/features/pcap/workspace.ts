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

import type { PcapDnsItem, PcapInfo } from "../../models";
import { normalizeIpv6Host } from "../../utils/forensics";
import {
  buildPcapConversations, buildPcapEndpointStats, buildPcapPortStats, buildPcapTimeline, buildPcapTimelineEvents, summarizeParsedPackets,
} from "./analyzer";
import { networkEndpoint, parseNetworkEndpoint } from "./endpoint";
import { annotatePcapPacketApplications } from "./packetProtocols";

export function restorePcapWorkspace(value: PcapInfo): PcapInfo {
  const normalized = new Map<string, string>();
  const normalizeEndpoint = (endpoint: string) => {
    // An unbracketed IPv4 socket can only have one colon.
    if (endpoint.indexOf(":") === endpoint.lastIndexOf(":")) return endpoint;
    const cached = normalized.get(endpoint);
    if (cached !== undefined) return cached;
    const { host, port } = parseNetworkEndpoint(endpoint);
    const ipv6 = normalizeIpv6Host(host);
    const result = ipv6 === null ? endpoint : networkEndpoint(ipv6, port);
    normalized.set(endpoint, result);
    return result;
  };
  const normalizeEndpoints = <T extends { source: string; destination: string }>(item: T): T => {
    const source = normalizeEndpoint(item.source);
    const destination = normalizeEndpoint(item.destination);
    return source === item.source && destination === item.destination ? item : { ...item, source, destination };
  };
  const packetRows = value.packets.map((packet) => {
    const item = normalizeEndpoints(packet);
    if (item === packet) return packet;
    const originalFlow = `${networkEndpoint(packet.source, packet.sourcePort)} -> ${networkEndpoint(packet.destination, packet.destinationPort)}`;
    return {
      ...item,
      flow: packet.flow === originalFlow ? `${networkEndpoint(item.source, item.sourcePort)} -> ${networkEndpoint(item.destination, item.destinationPort)}` : packet.flow,
      info: packet.info === `${packet.source} -> ${packet.destination}` ? `${item.source} -> ${item.destination}` : packet.info,
    };
  });
  const dnsItems = value.dnsItems.map((item): PcapDnsItem => {
    const row = normalizeEndpoints(item);
    const answers = row.answers?.map((answer) => {
      if (answer.type !== "AAAA" || !answer.value) return answer;
      const address = normalizeEndpoint(answer.value);
      return address === answer.value ? answer : { ...answer, value: address };
    });
    return answers?.some((answer, index) => answer !== row.answers?.[index]) ? { ...row, answers } : row;
  });
  const httpItems = value.httpItems.map(normalizeEndpoints);
  const tlsItems = (value.tlsItems ?? []).map(normalizeEndpoints);
  const extractedFiles = value.extractedFiles.map(normalizeEndpoints);
  const tcpStreams = value.tcpStreams.map((stream) => {
    // A/B defines the direction of stored TCP segments. The old stream key joins related records.
    const endpointA = normalizeEndpoint(stream.endpointA);
    const endpointB = normalizeEndpoint(stream.endpointB);
    return endpointA === stream.endpointA && endpointB === stream.endpointB ? stream : { ...stream, endpointA, endpointB };
  });
  const evidence = { dnsItems, httpItems, tlsItems };
  const packets = annotatePcapPacketApplications(packetRows, evidence);
  const conversations = buildPcapConversations(packets, evidence);
  const timeline = buildPcapTimeline(packets);
  return {
    ...value,
    ...evidence,
    packets,
    tcpStreams,
    extractedFiles,
    conversations,
    endpoints: buildPcapEndpointStats(packets),
    timeline,
    events: buildPcapTimelineEvents(packets, conversations, httpItems, dnsItems, extractedFiles, value.iocs, value.findings, timeline),
    portStats: buildPcapPortStats(packets),
    summary: value.summary ? summarizeParsedPackets(packets, evidence) : null,
  };
}
