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
import { annotatePcapPacketApplications, type PcapPacketTransport } from "./packetProtocols";
import { PACKETS_PER_PAGE, filterPcapPackets, sortPcapPackets, type PcapPacketFilters, type PcapPacketSort } from "./packetDirectory";
import type { StreamDirection, StreamFormat } from "./streamPreview";

const views = ["overview", "conversations", "streams", "packets", "network", "files"] as const;
export type PcapView = typeof views[number];
export type StoredPcapAnalysis = PcapInfo & { reviewId?: string };

type ReviewPage = { query: string; page: number };
export type StoredPcapReview = {
  captureId: string;
  view: PcapView;
  packet: {
    filters: Omit<PcapPacketFilters, "conversation"> & { conversationKey: string | null };
    sort: PcapPacketSort;
    page: number;
    selected: number | null;
    expanded: number | null;
  };
  endpoints?: ReviewPage;
  conversation: ReviewPage & { endpoint?: string | null };
  network: { query: string; pages: { http: number; dns: number; tls: number } };
  stream: { query: string; key: string; page: number | null; endpoint?: string | null; direction: { key: string; direction: StreamDirection } | null; format: StreamFormat; search: string };
  files: ReviewPage;
};

const isObject = (value: unknown): value is Record<string, unknown> => typeof value === "object" && value !== null;
const isIndex = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && value >= 0;
const isNullableIndex = (value: unknown) => value === null || isIndex(value);
const isNullableString = (value: unknown) => value === null || typeof value === "string";
const isPage = (value: unknown) => isObject(value) && typeof value.query === "string" && isIndex(value.page);
const isTransport = (value: unknown): value is PcapPacketTransport => value === "TCP" || value === "UDP";
const isTime = (value: unknown): value is number => typeof value === "number" && Number.isSafeInteger(value) && Math.abs(value) <= 8.64e15;

export function isStoredPcapReview(value: unknown): value is StoredPcapReview {
  if (!isObject(value) || typeof value.captureId !== "string" || !value.captureId || !views.some(view => view === value.view)) return false;
  const { packet, network, stream, conversation } = value;
  if (!isObject(packet) || !isObject(packet.filters) || !isObject(network) || !isObject(network.pages) || !isObject(stream) || !isObject(conversation)) return false;
  const { filters } = packet;
  const direction = stream.direction;
  return typeof filters.query === "string" && isNullableString(filters.endpoint) && isNullableString(filters.conversationKey)
    && (filters.endpointDirection === undefined || filters.endpointDirection === "source" || filters.endpointDirection === "destination")
    && (filters.timeRange === undefined || isObject(filters.timeRange) && isTime(filters.timeRange.from)
      && isTime(filters.timeRange.through) && filters.timeRange.from <= filters.timeRange.through)
    && Array.isArray(filters.protocols) && filters.protocols.every(protocol => typeof protocol === "string")
    && (filters.transports === undefined || Array.isArray(filters.transports) && filters.transports.every(isTransport))
    && ["no", "time", "size", "protocol"].some(sort => sort === packet.sort) && isIndex(packet.page)
    && isNullableIndex(packet.selected) && isNullableIndex(packet.expanded)
    && (value.endpoints === undefined || isPage(value.endpoints)) && isPage(conversation) && isPage(value.files)
    && (conversation.endpoint === undefined || isNullableString(conversation.endpoint))
    && typeof network.query === "string" && isIndex(network.pages.http) && isIndex(network.pages.dns) && isIndex(network.pages.tls)
    && typeof stream.query === "string" && typeof stream.key === "string" && typeof stream.search === "string"
    && (stream.endpoint === undefined || isNullableString(stream.endpoint))
    && isNullableIndex(stream.page) && (stream.format === "text" || stream.format === "hex")
    && (direction === null || isObject(direction) && typeof direction.key === "string"
      && ["both", "a-to-b", "b-to-a"].some(value => value === direction.direction));
}

export function restorePacketReview(capture: PcapInfo, packet: StoredPcapReview["packet"]) {
  const { conversationKey, ...filters } = packet.filters;
  const resolvedFilters = { ...filters, conversation: capture.conversations.find(item => item.key === conversationKey) ?? null };
  const packets = filterPcapPackets(sortPcapPackets(capture.packets, packet.sort), resolvedFilters);
  const page = Math.min(packet.page, Math.max(0, Math.ceil(packets.length / PACKETS_PER_PAGE) - 1));
  const pagePackets = packets.slice(page * PACKETS_PER_PAGE, (page + 1) * PACKETS_PER_PAGE);
  const selected = pagePackets.some(item => item.no === packet.selected) ? packet.selected : null;
  return { ...packet, filters: resolvedFilters, page, selected, expanded: selected === packet.expanded ? selected : null };
}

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
