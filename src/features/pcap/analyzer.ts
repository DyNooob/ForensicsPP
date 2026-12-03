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

import { analyzeIocs } from "../ioc/analyzer";
import type {
  IocRecord,
  PcapConversation,
  PcapDnsItem,
  PcapEndpointStat,
  PcapEvidenceMatrixRow,
  PcapExtractedFile,
  PcapHttpItem,
  PcapInfo,
  PcapPacket,
  PcapPortStat,
  PcapSummary,
  PcapTcpStream,
  PcapTimelineBucket,
  PcapTimelineEvent
} from "../../models";
import { hexPreview, previewText } from "../../utils/binary";
import { formatBytes, limitReportText } from "../../utils/files";
import {
  PCAPNG_SECTION_HEADER, isPcapngFrameBlock, pcapngMinimumBlockLength, pcapngTicksPerMs, readClassicLinkType,
  readPcapngFrameHeader, readPcapngInterfaceHeader, type PcapngInterface,
} from "./captureFormat";
import { parseTlsFromTcpStreams } from "./tls";
import { parseDnsMessage, parseTcpDns } from "./dns";
export { dnsTypeName, parseDnsNameFromPayload } from "./dns";
import { inspectHttpPrefix, parseHttpFromTcpStreams } from "./http";
import { reassembleTcpDirection, type TcpDirectionCapture } from "./tcpSegments";
import { readArpLayout, readFrameIp, readFrameIpAddresses, readFrameLink, readFrameTransport } from "./frameLayout";
import { isPublicPcapHost, networkEndpoint, parseNetworkEndpoint, pcapEndpointIdentity, PCAP_PUBLIC_ENDPOINT } from "./endpoint";
import { summarizePcapServices, type ServiceEvidence } from "./serviceStats";
import { annotatePcapPacketApplications, pcapPacketApplications, pcapPacketTransport } from "./packetProtocols";
export { networkEndpoint } from "./endpoint";

export const MAX_PCAP_PACKETS = 20_000;

const EMPTY_PACKET_PAYLOAD = new Uint8Array(0);

export function parsePcap(bytes: Uint8Array, name: string, size: number, sha256: string, retainPacketBytes = true): PcapInfo {
  const signature = hexPreview(bytes, 8);
  const first4 = hexPreview(bytes, 4);
  const pcapMagic = {
    "D4 C3 B2 A1": { format: "PCAP", littleEndian: true },
    "A1 B2 C3 D4": { format: "PCAP", littleEndian: false },
    "4D 3C B2 A1": { format: "PCAP nanosecond", littleEndian: true },
    "A1 B2 3C 4D": { format: "PCAP nanosecond", littleEndian: false },
    "0A 0D 0D 0A": { format: "PCAPNG", littleEndian: true }
  }[first4];

  if (!pcapMagic || bytes.length < 24) {
    return {
      name,
      size,
      signature,
      format: "Unknown",
      endian: "--",
      version: "--",
      snaplen: null,
      linkType: null,
      sha256,
      summary: null,
      packetLimitReached: false,
      packets: [],
      conversations: [],
      tcpStreams: [],
      endpoints: [],
      portStats: [],
      httpItems: [],
      dnsItems: [],
      tlsItems: [],
      extractedFiles: [],
      iocs: [],
      timeline: [],
      events: [],
      evidenceMatrix: [],
      briefing: "Unsupported or unrecognized packet capture.",
      findings: [{ level: "danger", title: "Unknown capture format", detail: signature }]
    };
  }

  const parsed = pcapMagic.format === "PCAPNG"
    ? parsePcapngPackets(bytes)
    : parseClassicPcapPackets(bytes, pcapMagic.littleEndian, pcapMagic.format.includes("nanosecond"));
  const tcpStreams = buildPcapTcpStreams(parsed.packets);
  const tcpDns = parseTcpDns(tcpStreams);
  for (const item of tcpDns) {
    const packet = parsed.packets[item.packetNo - 1];
    if (packet.protocol === "TCP" || packet.protocol === "TCPv6") {
      packet.protocol = "DNS";
      packet.info = item.name === "--" ? item.responseCode ?? "DNS" : `${item.type} ${item.name}`;
    }
  }
  const dnsItems = tcpDns.length
    ? [...parsed.dnsItems, ...tcpDns].sort((a, b) => a.packetNo - b.packetNo)
    : parsed.dnsItems;
  const tlsItems = parseTlsFromTcpStreams(tcpStreams);
  const streamHttp = parseHttpFromTcpStreams(tcpStreams);
  const streamPacketNumbers = new Set(streamHttp.items.map((item) => item.packetNo));
  const httpItems = [...streamHttp.items, ...parsed.httpItems.filter((item) => !streamPacketNumbers.has(item.packetNo))]
    .sort((left, right) => left.packetNo - right.packetNo);
  const applicationEvidence = { dnsItems, httpItems, tlsItems };
  parsed.packets = annotatePcapPacketApplications(parsed.packets, applicationEvidence);
  const conversations = buildPcapConversations(parsed.packets, applicationEvidence);
  const summary = summarizeParsedPackets(parsed.packets, applicationEvidence);
  const endpoints = buildPcapEndpointStats(parsed.packets);
  const portStats = buildPcapPortStats(parsed.packets);
  const extractedFiles = streamHttp.files;
  parsed.packets.forEach((packet) => {
    if (!retainPacketBytes) packet.payloadBytes = EMPTY_PACKET_PAYLOAD;
    else if (packet.payloadBytes.length > 2048) packet.payloadBytes = packet.payloadBytes.slice(0, 2048);
  });
  const iocs: PcapInfo["iocs"] = [];
  const findings: PcapInfo["findings"] = [];
  if (parsed.packetLimitReached) findings.push({
    level: "warn",
    title: "Packet analysis limit reached",
    detail: `Analysis stopped at ${MAX_PCAP_PACKETS.toLocaleString("en-US")} packets with unread capture data remaining. Results may omit later packets.`
  });
  if (parsed.captureStopReason === "invalid-record") findings.push({
    level: "warn",
    title: "Capture data is incomplete",
    detail: `Parsing stopped at offset 0x${parsed.captureBytesParsed.toString(16).toUpperCase()} because a record or block was incomplete or invalid.`
  });
  const evidenceMatrix: PcapInfo["evidenceMatrix"] = [];
  const briefing = "";
  const timeline = buildPcapTimeline(parsed.packets);
  const events = buildPcapTimelineEvents(parsed.packets, conversations, httpItems, dnsItems, extractedFiles, iocs, findings, timeline);

  if (pcapMagic.format === "PCAPNG") {
    return {
      name,
      size,
      signature,
      format: pcapMagic.format,
      endian: "section-defined",
      version: "--",
      snaplen: parsed.snaplen,
      linkType: parsed.linkType,
      sha256,
      summary,
      packetLimitReached: parsed.packetLimitReached,
      captureBytesParsed: parsed.captureBytesParsed,
      captureStopReason: parsed.captureStopReason,
      packets: parsed.packets,
      conversations,
      tcpStreams,
      endpoints,
      portStats,
      httpItems,
      dnsItems,
      tlsItems,
      extractedFiles,
      iocs,
      timeline,
      events,
      evidenceMatrix,
      briefing,
      findings
    };
  }

  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const little = pcapMagic.littleEndian;
  return {
    name,
    size,
    signature,
    format: pcapMagic.format,
    endian: little ? "little-endian" : "big-endian",
    version: `${view.getUint16(4, little)}.${view.getUint16(6, little)}`,
    snaplen: view.getUint32(16, little),
    linkType: parsed.linkType,
    sha256,
    summary,
    packetLimitReached: parsed.packetLimitReached,
    captureBytesParsed: parsed.captureBytesParsed,
    captureStopReason: parsed.captureStopReason,
    packets: parsed.packets,
    conversations,
    tcpStreams,
    endpoints,
    portStats,
    httpItems,
    dnsItems,
    tlsItems,
    extractedFiles,
    iocs,
    timeline,
    events,
    evidenceMatrix,
    briefing,
    findings
  };
}

export function tcpFlags(byte: number) {
  return [
    byte & 0x01 ? "FIN" : "",
    byte & 0x02 ? "SYN" : "",
    byte & 0x04 ? "RST" : "",
    byte & 0x08 ? "PSH" : "",
    byte & 0x10 ? "ACK" : "",
    byte & 0x20 ? "URG" : "",
    byte & 0x40 ? "ECE" : "",
    byte & 0x80 ? "CWR" : ""
  ].filter(Boolean).join(",");
}

type PcapTransportMetadata = Pick<PcapPacket, "transportProtocol" | "tcpSequence" | "tcpAcknowledgment" | "tcpFlags" | "tcpPayloadSequence" | "tcpPayloadLength" | "tcpFinSequence">;

export function inspectFrame(frame: Uint8Array, packetNo: number, timestamp: string, deltaMs: number | null, captured: number, original: number, linkType: number | null) {
  const view = new DataView(frame.buffer, frame.byteOffset, frame.byteLength);
  const link = readFrameLink(view, linkType);
  if (!link) {
    return {
      packet: makePcapPacket(packetNo, timestamp, deltaMs, captured, original, `LinkType-${linkType}`, "--", "--", null, null, "", `${captured} bytes`, frame.slice()),
      http: null, dns: null,
    };
  }

  let protocol = "Frame";
  let source = "--";
  let destination = "--";
  let sourcePort: number | null = null;
  let destinationPort: number | null = null;
  let info = `${captured} bytes`;
  let payload: Uint8Array | undefined;
  let http: PcapHttpItem | null = null;
  let dns: PcapDnsItem | null = null;
  let transportMetadata: PcapTransportMetadata | undefined;

  const ip = readFrameIp(view, link);
  if (ip) {
    ({ source, destination } = readFrameIpAddresses(view, ip));
    const { transportOffset: offset, packetEnd } = ip;
    const transport = readFrameTransport(view, ip);
    if (transport?.kind === "tcp") {
      protocol = ip.version === 4 ? "TCP" : "TCPv6";
      ({ sourcePort, destinationPort } = transport);
      payload = frame.slice(offset + transport.headerLength, transport.payloadEnd);
      const flagByte = frame[offset + 13];
      const flags = tcpFlags(flagByte);
      const sequence = view.getUint32(offset + 4);
      const payloadSequence = (sequence + ((flagByte & 0x02) ? 1 : 0)) >>> 0;
      transportMetadata = {
        transportProtocol: "TCP",
        tcpSequence: sequence,
        tcpAcknowledgment: view.getUint32(offset + 8),
        tcpFlags: flags,
        tcpPayloadSequence: payloadSequence,
        ...((flagByte & 0x01) && !(flagByte & 0x04) && !ip.truncated ? { tcpFinSequence: (payloadSequence + payload.length) >>> 0 } : {}),
        tcpPayloadLength: payload.length,
      };
      info = `${sourcePort} -> ${destinationPort} ${flags}${payload.length ? ` Len=${payload.length}` : ""}`;
      const parsed = inspectHttpPrefix(payload);
      if (parsed) {
        protocol = "HTTP";
        http = {
          packetNo, timestamp,
          source: networkEndpoint(source, sourcePort), destination: networkEndpoint(destination, destinationPort),
          host: parsed.host, line: parsed.firstLine, method: parsed.method, path: parsed.path,
          userAgent: parsed.userAgent, contentType: parsed.contentType,
          bodySize: 0, bodyState: "unverified", bodyPreview: "", bodySha256: "--", risk: parsed.risk,
          streamKey: "", headers: "", role: parsed.method === "RESPONSE" ? "response" : "request",
        };
        info = parsed.host === "--" ? parsed.firstLine : `${parsed.firstLine} Host=${parsed.host}`;
      }
    } else if (transport?.kind === "udp") {
      protocol = ip.version === 4 ? "UDP" : "UDPv6";
      transportMetadata = { transportProtocol: "UDP" };
      ({ sourcePort, destinationPort } = transport);
      payload = frame.slice(offset + transport.headerLength, transport.payloadEnd);
      info = `${sourcePort} -> ${destinationPort} Len=${payload.length}`;
      const message = transport.dns && !ip.truncated ? parseDnsMessage(payload) : null;
      if (message) {
        const sourceEndpoint = networkEndpoint(source, sourcePort);
        const destinationEndpoint = networkEndpoint(destination, destinationPort);
        dns = { ...message, packetNo, timestamp, transport: "UDP", source: sourceEndpoint, destination: destinationEndpoint };
        protocol = "DNS";
        info = message.name === "--" ? message.responseCode ?? "DNS" : `${message.type} ${message.name}`;
      }
    } else if (transport?.kind === "icmp") {
      protocol = ip.version === 4 ? "ICMP" : "ICMPv6";
      payload = frame.slice(offset, transport.payloadEnd);
      info = `Type=${frame[offset]} Code=${frame[offset + 1]}`;
    } else {
      protocol = ip.fragmented ? `IPv${ip.version} fragment` : `IPv${ip.version}-${ip.protocol}`;
      payload = frame.slice(offset, packetEnd);
      if (ip.fragmented || ip.version === 6) info = `${source} -> ${destination}`;
    }
  } else if (link.etherType === 0x0806) {
    protocol = "ARP";
    const arp = readArpLayout(view, link.networkOffset);
    info = arp ? `ARP · Opcode ${arp.opcode}` : "ARP";
    if (arp && arp.capturedLength < arp.declaredLength) info += ` · ${arp.capturedLength}/${arp.declaredLength} B`;
  } else if (link.etherType) {
    protocol = `EtherType-0x${link.etherType.toString(16)}`;
  }

  const flow = `${networkEndpoint(source, sourcePort)} -> ${networkEndpoint(destination, destinationPort)}`;
  return { packet: makePcapPacket(packetNo, timestamp, deltaMs, captured, original, protocol, source, destination, sourcePort, destinationPort, flow, info, payload ?? frame.slice(), transportMetadata), http, dns };
}

export function makePcapPacket(no: number, timestamp: string, deltaMs: number | null, captured: number, original: number, protocol: string, source: string, destination: string, sourcePort: number | null, destinationPort: number | null, flow: string, info: string, previewBytes: Uint8Array, transportMetadata?: PcapTransportMetadata): PcapPacket {
  return {
    no,
    timestamp,
    deltaMs,
    captured,
    original,
    protocol,
    source,
    destination,
    sourcePort,
    destinationPort,
    flow,
    info,
    payloadPreview: previewText(previewBytes, 2048),
    payloadBytes: previewBytes,
    ...transportMetadata
  };
}

function pcapParseExtent(offset: number, byteLength: number, packetLimitReached: boolean) {
  return {
    packetLimitReached,
    captureBytesParsed: offset,
    captureStopReason: packetLimitReached ? "packet-limit" as const : offset < byteLength ? "invalid-record" as const : undefined,
  };
}

export function parseClassicPcapPackets(bytes: Uint8Array, little: boolean, nano: boolean) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const linkType = readClassicLinkType(view, little);
  const packets: PcapPacket[] = [];
  const httpItems: PcapHttpItem[] = [];
  const dnsItems: PcapDnsItem[] = [];
  let offset = 24;
  let first: { seconds: number; fraction: number } | undefined;
  const fractionPerMs = nano ? 1_000_000 : 1000;

  while (offset + 16 <= bytes.length && packets.length < MAX_PCAP_PACKETS) {
    const seconds = view.getUint32(offset, little);
    const fraction = view.getUint32(offset + 4, little);
    const captured = view.getUint32(offset + 8, little);
    const original = view.getUint32(offset + 12, little);
    const packetOffset = offset + 16;
    if (packetOffset + captured > bytes.length) break;
    const timestampMs = seconds * 1000 + Math.floor(fraction / fractionPerMs);
    first ??= { seconds, fraction };
    const deltaMs = (seconds - first.seconds) * 1000 + (fraction - first.fraction) / fractionPerMs;
    const inspected = inspectFrame(bytes.subarray(packetOffset, packetOffset + captured), packets.length + 1, new Date(timestampMs).toISOString(), deltaMs, captured, original, linkType);
    inspected.packet.frameOffset = packetOffset;
    inspected.packet.linkType = linkType;
    packets.push(inspected.packet);
    if (inspected.http) httpItems.push(inspected.http);
    if (inspected.dns) dnsItems.push(inspected.dns);
    offset = packetOffset + captured;
  }
  const packetLimitReached = packets.length === MAX_PCAP_PACKETS && offset + 16 <= bytes.length;
  return { packets, httpItems, dnsItems, linkType, snaplen: view.getUint32(16, little), ...pcapParseExtent(offset, bytes.length, packetLimitReached) };
}

function readPcapngInterface(view: DataView, start: number, end: number, little: boolean) {
  const info = readPcapngInterfaceHeader(view, start, little);
  for (let cursor = start + 16; cursor < end;) {
    if (cursor + 4 > end) return null;
    const code = view.getUint16(cursor, little);
    const length = view.getUint16(cursor + 2, little);
    if (code === 0) return length === 0 ? info : null;
    const data = cursor + 4;
    cursor = data + Math.ceil(length / 4) * 4;
    if (cursor > end) return null;
    if (code === 9 && length === 1) info.ticksPerMs = pcapngTicksPerMs(view.getUint8(data));
    else if (code === 14 && length === 8) info.offsetMs = Number(view.getBigInt64(data, little)) * 1000;
  }
  return info;
}

export function parsePcapngPackets(bytes: Uint8Array) {
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const packets: PcapPacket[] = [];
  const httpItems: PcapHttpItem[] = [];
  const dnsItems: PcapDnsItem[] = [];
  const interfaces: PcapngInterface[] = [];
  let firstInterface: PcapngInterface | undefined;
  let little: boolean | undefined;
  let offset = 0;
  let firstMs: number | undefined;
  let packetLimitReached = false;

  while (offset + 12 <= bytes.length) {
    const isSection = view.getUint32(offset) === PCAPNG_SECTION_HEADER;
    if (isSection) {
      const bom = view.getUint32(offset + 8, true);
      if (bom !== 0x1a2b3c4d && bom !== 0x4d3c2b1a) break;
      little = bom === 0x1a2b3c4d;
    }
    if (little === undefined) break;
    const blockType = view.getUint32(offset, little);
    const blockLength = view.getUint32(offset + 4, little);
    if (blockLength < pcapngMinimumBlockLength(blockType) || blockLength % 4 !== 0 || offset + blockLength > bytes.length ||
      view.getUint32(offset + blockLength - 4, little) !== blockLength) break;
    if (isSection) {
      interfaces.length = 0;
    } else if (blockType === 1) {
      const info = readPcapngInterface(view, offset, offset + blockLength - 4, little);
      if (!info) break;
      interfaces.push(info);
      firstInterface ??= info;
    } else if (isPcapngFrameBlock(blockType)) {
      const header = readPcapngFrameHeader(view, offset, blockLength, blockType, little, interfaces);
      if (!header) break;
      if (packets.length === MAX_PCAP_PACKETS) {
        packetLimitReached = true;
        break;
      }
      const { captured, original, timestampMs, linkType, dataOffset } = header;
      const packetOffset = offset + dataOffset;
      const timestamp = timestampMs === null ? "--" : new Date(timestampMs).toISOString();
      const deltaMs = timestampMs === null ? null : timestampMs - (firstMs ??= timestampMs);
      const inspected = inspectFrame(bytes.subarray(packetOffset, packetOffset + captured), packets.length + 1, timestamp, deltaMs, captured, original, linkType);
      inspected.packet.frameOffset = packetOffset;
      inspected.packet.linkType = linkType;
      packets.push(inspected.packet);
      if (inspected.http) httpItems.push(inspected.http);
      if (inspected.dns) dnsItems.push(inspected.dns);
    }
    offset += blockLength;
  }
  return {
    packets,
    httpItems,
    dnsItems,
    linkType: firstInterface?.linkType ?? null,
    snaplen: firstInterface?.snaplen ?? null,
    ...pcapParseExtent(offset, bytes.length, packetLimitReached)
  };
}

type TimestampRange = { firstTimestamp: string; lastTimestamp: string };

function compareKnownTimestamps(left: string, right: string) {
  // Four-digit UTC years sort lexically. Extended years require numeric comparison.
  return left.length === 24 && right.length === 24
    ? (left < right ? -1 : Number(left > right))
    : Date.parse(left) - Date.parse(right);
}

function recordTimestamp(range: TimestampRange, timestamp: string) {
  if (timestamp === "--") return;
  if (range.firstTimestamp === "--" || compareKnownTimestamps(timestamp, range.firstTimestamp) < 0) range.firstTimestamp = timestamp;
  if (range.lastTimestamp === "--" || compareKnownTimestamps(timestamp, range.lastTimestamp) > 0) range.lastTimestamp = timestamp;
}

export function summarizeParsedPackets(packets: PcapPacket[], evidence: ServiceEvidence = {}): PcapSummary {
  const protocols = new Map<string, number>();
  const talkers = new Map<string, number>();
  const dnsNames = new Set<string>();
  const httpHosts = new Set<string>();
  let totalCaptured = 0;
  const timeRange = { firstTimestamp: "--", lastTimestamp: "--" };
  for (const packet of packets) {
    protocols.set(packet.protocol, (protocols.get(packet.protocol) ?? 0) + 1);
    if (packet.source && packet.source !== "--") talkers.set(packet.source, (talkers.get(packet.source) ?? 0) + packet.captured);
    if (packet.destination && packet.destination !== "--") talkers.set(packet.destination, (talkers.get(packet.destination) ?? 0) + packet.captured);
    if (packet.protocol === "DNS") {
      const name = /^\S+\s+(.+)$/.exec(packet.info)?.[1];
      if (name && name !== "." && name !== "--") dnsNames.add(name);
    }
    if (packet.protocol === "HTTP") {
      const host = packet.info.match(/Host=([^\s]+)/)?.[1];
      if (host) httpHosts.add(host);
    }
    totalCaptured += packet.captured;
    recordTimestamp(timeRange, packet.timestamp);
  }

  const { serviceStats, unattributedTransport } = summarizePcapServices(packets, evidence);
  return {
    packetCount: packets.length,
    totalCaptured,
    ...timeRange,
    topTalkers: Array.from(talkers.entries()).sort((a, b) => b[1] - a[1]).slice(0, 10),
    topServices: serviceStats.slice(0, 12).map((item) => [`${item.protocol}/${item.port}`, item.bytes]),
    serviceStats,
    unattributedTransport,
    protocols: Array.from(protocols.entries()).sort((a, b) => b[1] - a[1]),
    dnsNames: Array.from(dnsNames).slice(0, 30),
    httpHosts: Array.from(httpHosts).slice(0, 30)
  };
}

export function buildPcapTcpStreams(packets: PcapPacket[]): PcapTcpStream[] {
  type StreamBuilder = {
    key: string;
    endpointA: string;
    endpointB: string;
    firstTimestamp: string;
    lastTimestamp: string;
    packetCount: number;
    aToB: TcpDirectionCapture;
    bToA: TcpDirectionCapture;
    initialSynSequence?: number;
    closed: boolean;
  };
  const streams: StreamBuilder[] = [];
  const currentByBase = new Map<string, StreamBuilder>();
  const countByBase = new Map<string, number>();

  for (const packet of packets) {
    if (packet.transportProtocol !== "TCP" || packet.sourcePort == null || packet.destinationPort == null) continue;
    const source = networkEndpoint(packet.source, packet.sourcePort);
    const destination = networkEndpoint(packet.destination, packet.destinationPort);
    const [endpointA, endpointB] = [source, destination].sort();
    const baseKey = `TCP|${endpointA}|${endpointB}`;
    const syn = packet.tcpFlags?.includes("SYN");
    const openingSyn = syn && !packet.tcpFlags?.includes("ACK");
    let current = currentByBase.get(baseKey);
    const startsNewConnection = openingSyn && current && (current.closed || (current.initialSynSequence != null && current.initialSynSequence !== packet.tcpSequence) || (current.initialSynSequence == null && current.packetCount > 0));
    if (!current || startsNewConnection) {
      const index = countByBase.get(baseKey) ?? 0;
      current = {
        key: `${baseKey}|${index}`,
        endpointA,
        endpointB,
        firstTimestamp: packet.timestamp,
        lastTimestamp: packet.timestamp,
        packetCount: 0,
        aToB: { packets: [] },
        bToA: { packets: [] },
        initialSynSequence: openingSyn ? packet.tcpSequence : undefined,
        closed: false
      };
      countByBase.set(baseKey, index + 1);
      currentByBase.set(baseKey, current);
      streams.push(current);
    } else if (openingSyn && current.initialSynSequence == null) current.initialSynSequence = packet.tcpSequence;
    packet.tcpStreamKey = current.key;
    current.packetCount += 1;
    recordTimestamp(current, packet.timestamp);
    const direction = source === endpointA ? current.aToB : current.bToA;
    if (syn) direction.startSequence ??= packet.tcpPayloadSequence;
    if (packet.tcpFinSequence != null) direction.finSequence = packet.tcpFinSequence;
    if (packet.payloadBytes.length && packet.tcpPayloadSequence != null) {
      direction.packets.push({
        packetNo: packet.no,
        timestamp: packet.timestamp,
        sequence: packet.tcpPayloadSequence,
        bytes: packet.payloadBytes,
      });
    }
    if (packet.tcpFlags?.includes("FIN") || packet.tcpFlags?.includes("RST")) current.closed = true;
  }

  return streams.map((stream): PcapTcpStream => {
    const aToB = reassembleTcpDirection(stream.aToB, "a-to-b");
    const bToA = reassembleTcpDirection(stream.bToA, "b-to-a");
    return {
      key: stream.key,
      endpointA: stream.endpointA,
      endpointB: stream.endpointB,
      firstTimestamp: stream.firstTimestamp,
      lastTimestamp: stream.lastTimestamp,
      packetCount: stream.packetCount,
      payloadPacketCount: stream.aToB.packets.length + stream.bToA.packets.length,
      bytesAtoB: aToB.bytes,
      bytesBtoA: bToA.bytes,
      retransmittedBytes: aToB.retransmittedBytes + bToA.retransmittedBytes,
      gapBytesAtoB: aToB.gapBytes,
      gapBytesBtoA: bToA.gapBytes,
      sequenceBoundsChecked: true,
      startSequenceAtoB: stream.aToB.startSequence,
      startSequenceBtoA: stream.bToA.startSequence,
      finSequenceAtoB: stream.aToB.finSequence,
      finSequenceBtoA: stream.bToA.finSequence,
      tailGapBytesAtoB: aToB.tailGapBytes,
      tailGapBytesBtoA: bToA.tailGapBytes,
      segments: [...aToB.segments, ...bToA.segments].sort((left, right) => left.packetNo - right.packetNo)
    };
  }).sort((left, right) => (right.bytesAtoB + right.bytesBtoA) - (left.bytesAtoB + left.bytesBtoA));
}

export function buildPcapConversations(packets: readonly PcapPacket[], evidence: Partial<Pick<PcapInfo, "dnsItems" | "httpItems" | "tlsItems">> = {}): PcapConversation[] {
  type Conversation = Omit<PcapConversation, "applicationProtocols"> & { applications?: Set<string> };
  const map = new Map<string, Conversation>();
  const dnsFrames = new Set(evidence.dnsItems?.map((item) => item.packetNo));
  const httpFrames = new Set(evidence.httpItems?.map((item) => item.packetNo));
  for (const packet of packets) {
    if (!packet.flow || packet.source === "--" || packet.destination === "--") continue;
    const left = networkEndpoint(packet.source, packet.sourcePort);
    const right = networkEndpoint(packet.destination, packet.destinationPort);
    const [endpointA, endpointB] = [left, right].sort();
    const protocol = pcapPacketTransport(packet) ?? packet.protocol;
    const key = packet.tcpStreamKey ?? `${protocol}|${endpointA}|${endpointB}`;
    const current: Conversation = map.get(key) ?? {
      key,
      protocol,
      endpointA,
      endpointB,
      packets: 0,
      bytes: 0,
      firstTimestamp: packet.timestamp,
      lastTimestamp: packet.timestamp,
      risk: [],
    };
    if (packet.protocol === "DNS" || dnsFrames.has(packet.no)) (current.applications ??= new Set()).add("DNS");
    if (packet.protocol === "HTTP" || httpFrames.has(packet.no)) (current.applications ??= new Set()).add("HTTP");
    current.packets += 1;
    current.bytes += packet.captured;
    recordTimestamp(current, packet.timestamp);
    map.set(key, current);
  }
  for (const item of evidence.tlsItems ?? []) {
    const conversation = map.get(item.streamKey);
    if (conversation) (conversation.applications ??= new Set()).add("TLS");
  }
  const conversations = Array.from(map.values(), ({ applications, ...item }) => applications
    ? { ...item, applicationProtocols: [...applications].sort() }
    : item);
  return updatePcapConversationRisk(conversations.sort((a, b) => b.bytes - a.bytes));
}

export function buildPcapEndpointStats(packets: PcapPacket[]): PcapEndpointStat[] {
  const map = new Map<string, {
    endpoint: string;
    packetsSent: number;
    packetsReceived: number;
    bytesSent: number;
    bytesReceived: number;
    protocols: Set<string>;
    ports: Set<string>;
    firstTimestamp: string;
    lastTimestamp: string;
  }>();
  const ensure = (endpoint: string, timestamp: string) => {
    const current = map.get(endpoint) ?? {
      endpoint,
      packetsSent: 0,
      packetsReceived: 0,
      bytesSent: 0,
      bytesReceived: 0,
      protocols: new Set<string>(),
      ports: new Set<string>(),
      firstTimestamp: timestamp,
      lastTimestamp: timestamp
    };
    recordTimestamp(current, timestamp);
    map.set(endpoint, current);
    return current;
  };
  for (const packet of packets) {
    if (packet.source && packet.source !== "--") {
      const source = ensure(packet.source, packet.timestamp);
      source.packetsSent += 1;
      source.bytesSent += packet.captured;
      source.protocols.add(packet.protocol);
      if (packet.sourcePort != null) source.ports.add(String(packet.sourcePort));
    }
    if (packet.destination && packet.destination !== "--") {
      const destination = ensure(packet.destination, packet.timestamp);
      destination.packetsReceived += 1;
      destination.bytesReceived += packet.captured;
      destination.protocols.add(packet.protocol);
      if (packet.destinationPort != null) destination.ports.add(String(packet.destinationPort));
    }
  }
  return Array.from(map.values())
    .map((item) => {
      const totalBytes = item.bytesSent + item.bytesReceived;
      const risk = [
        isPublicPcapHost(item.endpoint) ? PCAP_PUBLIC_ENDPOINT : "",
        totalBytes > 10 * 1024 * 1024 ? "large byte volume" : "",
        item.ports.has("23") || item.ports.has("21") || item.ports.has("110") || item.ports.has("143") ? "cleartext service" : "",
        item.ports.has("445") || item.ports.has("3389") ? "sensitive internal service" : "",
        item.packetsSent > item.packetsReceived * 10 && item.packetsSent > 50 ? "send-heavy endpoint" : "",
        item.packetsReceived > item.packetsSent * 10 && item.packetsReceived > 50 ? "receive-heavy endpoint" : ""
      ].filter(Boolean);
      return {
        endpoint: item.endpoint,
        packetsSent: item.packetsSent,
        packetsReceived: item.packetsReceived,
        bytesSent: item.bytesSent,
        bytesReceived: item.bytesReceived,
        protocols: Array.from(item.protocols).sort(),
        ports: Array.from(item.ports).sort((a, b) => Number(a) - Number(b)),
        firstTimestamp: item.firstTimestamp,
        lastTimestamp: item.lastTimestamp,
        risk: Array.from(new Set(risk))
      };
    })
    .sort((a, b) => (b.bytesSent + b.bytesReceived) - (a.bytesSent + a.bytesReceived))
    .slice(0, 300);
}

export function buildPcapPortStats(packets: PcapPacket[]): PcapPortStat[] {
  const map = new Map<string, { protocol: string; port: number; packets: number; bytes: number; endpoints: Set<string> }>();
  for (const packet of packets) {
    const candidates = [
      packet.sourcePort == null ? null : { port: packet.sourcePort, endpoint: packet.source },
      packet.destinationPort == null ? null : { port: packet.destinationPort, endpoint: packet.destination }
    ].filter(Boolean) as Array<{ port: number; endpoint: string }>;
    const protocol = pcapPacketTransport(packet) ?? packet.protocol;
    for (const [index, candidate] of candidates.entries()) {
      const key = `${protocol}/${candidate.port}`;
      const current = map.get(key) ?? { protocol, port: candidate.port, packets: 0, bytes: 0, endpoints: new Set<string>() };
      if (index === 0 || candidate.port !== candidates[0].port) {
        current.packets += 1;
        current.bytes += packet.captured;
      }
      if (candidate.endpoint && candidate.endpoint !== "--") current.endpoints.add(candidate.endpoint);
      map.set(key, current);
    }
  }
  return Array.from(map.values())
    .map((item) => {
      const risk = [
        [21, 23, 25, 80, 110, 143].includes(item.port) ? "cleartext service" : "",
        [139, 445, 3389, 5900].includes(item.port) ? "sensitive service" : "",
        item.bytes > 10 * 1024 * 1024 ? "large byte volume" : "",
        item.endpoints.size > 20 ? "many endpoints" : ""
      ].filter(Boolean);
      return {
        protocol: item.protocol,
        port: item.port,
        packets: item.packets,
        bytes: item.bytes,
        endpoints: Array.from(item.endpoints).sort().slice(0, 30),
        risk: Array.from(new Set(risk))
      };
    })
    .sort((a, b) => b.bytes - a.bytes)
    .slice(0, 200);
}

export function pcapEndpointHost(endpoint: string) {
  return parseNetworkEndpoint(endpoint).host;
}

export function pcapEndpointRisk(endpoint: string) {
  const { host, port } = parseNetworkEndpoint(endpoint);
  return [
    isPublicPcapHost(host) ? PCAP_PUBLIC_ENDPOINT : "",
    port != null && [21, 23, 25, 110, 139, 143, 445, 3389].includes(port) ? "sensitive service port" : "",
    port === 80 ? "cleartext web" : ""
  ].filter(Boolean);
}

export function updatePcapConversationRisk(conversations: PcapConversation[]) {
  conversations.forEach((conversation) => {
    conversation.risk = [
      ...pcapEndpointRisk(conversation.endpointA),
      ...pcapEndpointRisk(conversation.endpointB),
      conversation.packets === 1 ? "single-packet conversation" : "",
      conversation.bytes > 10 * 1024 * 1024 ? "large byte volume" : ""
    ].filter((item, index, items) => item && items.indexOf(item) === index);
  });
  return conversations;
}

export function buildPcapFindings(packets: PcapPacket[], conversations: PcapConversation[], httpItems: PcapHttpItem[], dnsItems: PcapDnsItem[], extractedFiles: PcapExtractedFile[], iocs: IocRecord[], format: string, endpoints: PcapEndpointStat[] = [], portStats: PcapPortStat[] = []) {
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  if (!packets.length) findings.push({ level: "warn", title: "No packets parsed", detail: `${format} header was recognized, but no packet records were decoded.` });
  const cleartextHttp = httpItems.filter((item) => item.host !== "--");
  if (cleartextHttp.length) findings.push({ level: "warn", title: "Cleartext HTTP traffic", detail: `${cleartextHttp.length} HTTP request/response candidates found.` });
  const riskyHttp = httpItems.filter((item) => item.risk.some((risk) => /auth|cookie|sensitive|traversal|double|punycode|IP host|HTTP [45]/i.test(risk)));
  if (riskyHttp.length) findings.push({ level: "warn", title: "HTTP payloads worth review", detail: riskyHttp.slice(0, 8).map((item) => `#${item.packetNo} ${item.host}${item.path !== "--" ? item.path : ""}: ${item.risk.join(", ")}`).join(" / ") });
  const suspiciousDns = dnsItems.filter((item) => /(?:xn--|\.top$|\.xyz$|\.cc$|\.tk$|\.zip$)/i.test(item.name));
  if (suspiciousDns.length) findings.push({ level: "warn", title: "DNS naming needs review", detail: suspiciousDns.slice(0, 6).map((item) => item.name).join(", ") });
  if (extractedFiles.length) findings.push({ level: "warn", title: "HTTP file candidates extracted", detail: extractedFiles.slice(0, 8).map((item) => `#${item.packetNo} ${item.filename} ${item.signature} ${formatBytes(item.size)}`).join(" / ") });
  const riskyFiles = extractedFiles.filter((item) => item.risk.length);
  if (riskyFiles.length) findings.push({ level: "warn", title: "HTTP downloads worth review", detail: riskyFiles.slice(0, 8).map((item) => `${item.filename}: ${item.risk.join(", ")}`).join(" / ") });
  if (iocs.length) findings.push({ level: "info", title: "Network IOC summary", detail: `${iocs.length} IOC-like value(s) extracted from HTTP, DNS, and endpoints.` });
  const resets = packets.filter((packet) => /\bRST\b/.test(packet.info)).length;
  if (resets > 10) findings.push({ level: "warn", title: "Many TCP resets", detail: `${resets} packets include RST.` });
  const sensitiveConversations = conversations.filter((conversation) => conversation.risk.some((risk) => /sensitive service|cleartext web|large byte/i.test(risk)));
  if (sensitiveConversations.length) findings.push({ level: "warn", title: "Conversations worth review", detail: sensitiveConversations.slice(0, 8).map((item) => `${item.endpointA} <-> ${item.endpointB}: ${item.risk.join(", ")}`).join(" / ") });
  const topConversation = conversations[0];
  if (topConversation && topConversation.bytes > Math.max(1024 * 1024, packets.reduce((sum, packet) => sum + packet.captured, 0) * 0.4)) {
    findings.push({ level: "info", title: "Dominant traffic flow", detail: `${topConversation.endpointA} <-> ${topConversation.endpointB}, ${formatBytes(topConversation.bytes)}.` });
  }
  const topEndpoint = endpoints[0];
  if (topEndpoint) findings.push({ level: "info", title: "Top traffic endpoint", detail: `${topEndpoint.endpoint}: sent ${formatBytes(topEndpoint.bytesSent)}, received ${formatBytes(topEndpoint.bytesReceived)}, packets ${topEndpoint.packetsSent + topEndpoint.packetsReceived}.` });
  const riskyEndpoints = endpoints.filter((endpoint) => endpoint.risk.length);
  if (riskyEndpoints.length) findings.push({ level: "warn", title: "Endpoints worth review", detail: riskyEndpoints.slice(0, 8).map((endpoint) => `${endpoint.endpoint}: ${endpoint.risk.join(", ")}`).join(" / ") });
  const riskyPorts = portStats.filter((item) => item.risk.length);
  if (riskyPorts.length) findings.push({ level: "warn", title: "Services worth review", detail: riskyPorts.slice(0, 8).map((item) => `${item.protocol}/${item.port}: ${item.risk.join(", ")}`).join(" / ") });
  return findings;
}

export function pcapShortTime(timestamp: string) {
  const parsed = Date.parse(timestamp);
  if (!Number.isFinite(parsed)) return timestamp;
  return new Date(parsed).toISOString().split("T")[1]?.replace("Z", "") ?? timestamp;
}

export function buildPcapTimeline(packets: PcapPacket[]): PcapTimelineBucket[] {
  const parsed = packets
    .map((packet) => ({ packet, ms: Date.parse(packet.timestamp) }))
    .filter((item) => Number.isFinite(item.ms));
  if (!parsed.length) return [];
  let first = parsed[0].ms;
  let last = first;
  for (const { ms } of parsed) {
    first = Math.min(first, ms);
    last = Math.max(last, ms);
  }
  const duration = last - first;
  const targetBuckets = Math.min(48, Math.max(8, Math.ceil(Math.sqrt(parsed.length))));
  const bucketSize = Math.ceil((duration + 1) / targetBuckets);
  const bucketCount = Math.floor(duration / bucketSize) + 1;
  const buckets = Array.from({ length: bucketCount }, () => ({ packets: 0, bytes: 0, protocols: new Map<string, number>() }));
  for (const { packet, ms } of parsed) {
    const current = buckets[Math.floor((ms - first) / bucketSize)];
    current.packets += 1;
    current.bytes += packet.captured;
    current.protocols.set(packet.protocol, (current.protocols.get(packet.protocol) ?? 0) + 1);
  }
  return buckets.map((current, index) => {
    const start = first + index * bucketSize;
    const end = Math.min(last, start + bucketSize);
    const protocols = Array.from(current.protocols.entries()).sort((a, b) => b[1] - a[1]);
    return {
      index,
      label: pcapShortTime(new Date(start).toISOString()),
      startTimestamp: new Date(start).toISOString(),
      endTimestamp: new Date(end).toISOString(),
      packets: current.packets,
      bytes: current.bytes,
      protocols,
      topProtocol: protocols[0]?.[0] ?? "--"
    };
  });
}

export function buildPcapTimelineEvents(
  packets: PcapPacket[],
  conversations: PcapConversation[],
  httpItems: PcapHttpItem[],
  dnsItems: PcapDnsItem[],
  extractedFiles: PcapExtractedFile[],
  iocs: IocRecord[],
  findings: Array<{ level: string; title: string; detail: string }>,
  timeline: PcapTimelineBucket[]
) {
  const events: PcapTimelineEvent[] = [];
  const firstTimestamp = packets.find((packet) => packet.timestamp !== "--")?.timestamp ?? "--";
  const packetMap = new Map(packets.map((packet) => [packet.no, packet]));
  const add = (event: PcapTimelineEvent) => {
    const key = `${event.timestamp}|${event.title}|${event.packetNo ?? ""}|${event.detail.slice(0, 160)}`;
    if (events.some((item) => `${item.timestamp}|${item.title}|${item.packetNo ?? ""}|${item.detail.slice(0, 160)}` === key)) return;
    events.push(event);
  };

  const nonEmpty = timeline.filter((bucket) => bucket.packets);
  const averageBytes = nonEmpty.length ? nonEmpty.reduce((sum, bucket) => sum + bucket.bytes, 0) / nonEmpty.length : 0;
  for (const bucket of nonEmpty.filter((item) => item.bytes > Math.max(64 * 1024, averageBytes * 2.5)).slice(0, 8)) {
    add({
      level: "warn",
      timestamp: bucket.startTimestamp,
      title: "Traffic burst",
      detail: `${formatBytes(bucket.bytes)} across ${bucket.packets} packet(s); top protocol ${bucket.topProtocol}.`
    });
  }

  for (const item of httpItems.filter((entry) => entry.risk.length).slice(0, 24)) {
    const packet = packetMap.get(item.packetNo);
    add({
      level: "warn",
      timestamp: item.timestamp,
      title: "HTTP worth review",
      detail: `${item.method} ${item.host}${item.path !== "--" ? item.path : ""}: ${item.risk.join(", ")}`,
      packetNo: item.packetNo,
      flow: packet?.flow
    });
  }

  for (const item of extractedFiles.slice(0, 20)) {
    add({
      level: "warn",
      timestamp: item.timestamp,
      title: "HTTP file candidate",
      detail: `${item.filename} / ${item.signature} / ${formatBytes(item.size)} / ${item.host}${item.path !== "--" ? item.path : ""}`,
      packetNo: item.packetNo,
      flow: `${item.source} -> ${item.destination}`
    });
  }

  for (const item of dnsItems.filter((entry) => /(?:xn--|\.top$|\.xyz$|\.cc$|\.tk$|\.zip$)/i.test(entry.name)).slice(0, 16)) {
    add({
      level: "warn",
      timestamp: item.timestamp,
      title: "Suspicious DNS name",
      detail: `${item.type} ${item.name}`,
      packetNo: item.packetNo,
      flow: `${item.source} -> ${item.destination}`
    });
  }

  for (const conversation of conversations.filter((item) => item.risk.length).slice(0, 20)) {
    add({
      level: conversation.risk.some((risk) => /sensitive|large|cleartext/i.test(risk)) ? "warn" : "info",
      timestamp: conversation.firstTimestamp,
      title: "Conversation worth review",
      detail: `${conversation.protocol} ${conversation.endpointA} <-> ${conversation.endpointB}; ${formatBytes(conversation.bytes)}; ${conversation.risk.join(", ")}`,
      flow: `${conversation.endpointA} <-> ${conversation.endpointB}`
    });
  }

  for (const item of iocs.filter((entry) => entry.risk.length).slice(0, 20)) {
    add({
      level: "warn",
      timestamp: firstTimestamp,
      title: "IOC worth review",
      detail: `${item.type} ${item.value}: ${item.risk.join(", ")}`
    });
  }

  for (const finding of findings.filter((item) => item.level === "danger").slice(0, 8)) {
    add({
      level: "warn",
      timestamp: firstTimestamp,
      title: finding.title,
      detail: finding.detail
    });
  }

  return events
    .sort((a, b) => {
      const left = Date.parse(a.timestamp);
      const right = Date.parse(b.timestamp);
      return (Number.isFinite(left) ? left : Infinity) - (Number.isFinite(right) ? right : Infinity);
    })
    .slice(0, 120);
}

export function pcapTimelineToCsv(items: PcapTimelineBucket[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["index", "start", "end", "packets", "bytes", "top_protocol", "protocols"].join(","),
    ...items.map((item) => [item.index, item.startTimestamp, item.endTimestamp, item.packets, item.bytes, item.topProtocol, item.protocols.map(([name, count]) => `${name}:${count}`).join("; ")].map(escape).join(","))
  ].join("\n");
}

export function pcapEventsToCsv(items: PcapTimelineEvent[]) {
  const escape = (value: string | number | undefined) => {
    const text = String(value ?? "");
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["level", "timestamp", "title", "detail", "packet_no", "flow"].join(","),
    ...items.map((item) => [item.level, item.timestamp, item.title, item.detail, item.packetNo, item.flow].map(escape).join(","))
  ].join("\n");
}

export function buildPcapBriefing(info: {
  name: string;
  size: number;
  format: string;
  sha256: string;
  summary: PcapSummary;
  conversations: PcapConversation[];
  endpoints: PcapEndpointStat[];
  portStats: PcapPortStat[];
  httpItems: PcapHttpItem[];
  dnsItems: PcapDnsItem[];
  extractedFiles: PcapExtractedFile[];
  iocs: IocRecord[];
  findings: Array<{ level: string; title: string; detail: string }>;
  timeline: PcapTimelineBucket[];
  events: PcapTimelineEvent[];
}) {
  const topBucket = info.timeline.slice().sort((a, b) => b.bytes - a.bytes)[0];
  const topFlow = info.conversations[0];
  const topEndpoint = info.endpoints[0];
  return [
    "# PCAP Traffic Summary",
    "",
    `File: ${info.name} (${formatBytes(info.size)})`,
    `Format: ${info.format}`,
    ...(info.sha256 ? [`SHA256: ${info.sha256}`] : []),
    `Packets: ${info.summary.packetCount}`,
    `Captured bytes: ${formatBytes(info.summary.totalCaptured)}`,
    `Time range: ${info.summary.firstTimestamp} -> ${info.summary.lastTimestamp}`,
    "",
    "## First Look",
    `Notes: ${info.findings.filter((item) => item.level === "danger" || item.level === "warn").length}`,
    `Top flow: ${topFlow ? `${topFlow.protocol} ${topFlow.endpointA} <-> ${topFlow.endpointB}, ${formatBytes(topFlow.bytes)}` : "--"}`,
    `Top endpoint: ${topEndpoint ? `${topEndpoint.endpoint}, ${formatBytes(topEndpoint.bytesSent + topEndpoint.bytesReceived)}` : "--"}`,
    `Peak bucket: ${topBucket ? `${topBucket.label}, ${formatBytes(topBucket.bytes)}, ${topBucket.packets} packet(s), ${topBucket.topProtocol}` : "--"}`,
    `HTTP / DNS / files / IOC: ${info.httpItems.length} / ${info.dnsItems.length} / ${info.extractedFiles.length} / ${info.iocs.length}`,
    "",
    "## Priority events",
    ...(info.events.length ? info.events.slice(0, 20).map((event, index) => `${index + 1}. [${event.level}] ${event.timestamp} ${event.title}${event.packetNo ? ` #${event.packetNo}` : ""}\n   ${limitReportText(event.detail, 700)}`) : ["- none"]),
    "",
    "## Findings",
    ...(info.findings.length ? info.findings.map((finding) => `- [${finding.level}] ${finding.title}: ${limitReportText(finding.detail, 700)}`) : ["- none"])
  ].join("\n");
}

export function pcapPacketsToCsv(packets: readonly PcapPacket[]) {
  const escape = (value: string | number | null) => {
    const text = String(value ?? "");
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["no", "timestamp", "delta_ms", "captured", "original", "protocol", "source", "source_port", "destination", "destination_port", "flow", "info", "byte_offset", "link_type", "transport_protocol", "application_protocols"].join(","),
    ...packets.map((packet) => [
      packet.no,
      packet.timestamp === "--" ? null : packet.timestamp,
      packet.deltaMs,
      packet.captured,
      packet.original,
      packet.protocol,
      packet.source,
      packet.sourcePort,
      packet.destination,
      packet.destinationPort,
      packet.flow,
      packet.info,
      packet.frameOffset ?? null,
      packet.linkType ?? null,
      pcapPacketTransport(packet) ?? null,
      pcapPacketApplications(packet).join("; "),
    ].map(escape).join(","))
  ].join("\n");
}

export function pcapExtractedFilesToCsv(items: PcapExtractedFile[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  const includeHashes = items.some((item) => Boolean(item.sha256 && item.sha256 !== "--"));
  return [
    ["packet_no", "timestamp", "source", "destination", "host", "path", "filename", "content_type", "size", ...(includeHashes ? ["sha256"] : []), "signature", "risk", "preview"].join(","),
    ...items.map((item) => [item.packetNo, item.timestamp, item.source, item.destination, item.host, item.path, item.filename, item.contentType, item.size, ...(includeHashes ? [item.sha256] : []), item.signature, item.risk.join("; "), item.preview.slice(0, 1000)].map(escape).join(","))
  ].join("\n");
}

export function pcapConversationsToCsv(conversations: PcapConversation[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["protocol", "endpoint_a", "endpoint_b", "packets", "bytes", "first_timestamp", "last_timestamp", "risk", "application_protocols"].join(","),
    ...conversations.map((item) => [item.protocol, item.endpointA, item.endpointB, item.packets, item.bytes, item.firstTimestamp, item.lastTimestamp, item.risk.join("; "), item.applicationProtocols?.join("; ") ?? ""].map(escape).join(","))
  ].join("\n");
}

export function pcapEndpointsToCsv(endpoints: PcapEndpointStat[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["endpoint", "packets_sent", "packets_received", "bytes_sent", "bytes_received", "total_bytes", "protocols", "ports", "first_timestamp", "last_timestamp", "risk"].join(","),
    ...endpoints.map((item) => [
      item.endpoint,
      item.packetsSent,
      item.packetsReceived,
      item.bytesSent,
      item.bytesReceived,
      item.bytesSent + item.bytesReceived,
      item.protocols.join("; "),
      item.ports.join("; "),
      item.firstTimestamp,
      item.lastTimestamp,
      item.risk.join("; ")
    ].map(escape).join(","))
  ].join("\n");
}

export function pcapPortsToCsv(ports: PcapPortStat[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["protocol", "port", "packets", "bytes", "endpoints", "risk"].join(","),
    ...ports.map((item) => [item.protocol, item.port, item.packets, item.bytes, item.endpoints.join("; "), item.risk.join("; ")].map(escape).join(","))
  ].join("\n");
}

export function pcapHttpToCsv(items: PcapHttpItem[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  const includeHashes = items.some((item) => Boolean(item.bodySha256 && item.bodySha256 !== "--"));
  const includeCoverage = items.some((item) => item.bodyState !== undefined || item.expectedBodySize !== undefined);
  return [
    ["packet_no", "timestamp", "source", "destination", "method", "host", "path", "line", "user_agent", "content_type", "body_size", ...(includeCoverage ? ["body_state", "expected_body_size"] : []), ...(includeHashes ? ["body_sha256"] : []), "risk"].join(","),
    ...items.map((item) => [item.packetNo, item.timestamp, item.source, item.destination, item.method, item.host, item.path, item.line, item.userAgent, item.contentType, item.bodySize, ...(includeCoverage ? [item.bodyState ?? "", item.expectedBodySize ?? ""] : []), ...(includeHashes ? [item.bodySha256] : []), item.risk.join("; ")].map(escape).join(","))
  ].join("\n");
}

export function pcapDnsToCsv(items: PcapDnsItem[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  const includeMessage = items.some((item) => item.transport);
  const header = ["packet_no", "timestamp", "source", "destination", "name", "type"];
  if (includeMessage) header.push("transport", "role", "transaction_id", "response_code", "truncated", "end_packet_no", "answer_count", "answers");
  return [
    header.join(","),
    ...items.map((item) => {
      const fields = [item.packetNo, item.timestamp, item.source, item.destination, item.name, item.type];
      if (includeMessage) fields.push(item.transport ?? "", item.role ?? "", item.transactionId ?? "", item.responseCode ?? "",
        item.truncated == null ? "" : String(item.truncated), item.endPacketNo ?? "", item.answerCount ?? "", item.answers ? JSON.stringify(item.answers) : "");
      return fields.map(escape).join(",");
    })
  ].join("\n");
}

export function pcapReportText(pcap: PcapInfo) {
  return [
    "# PCAP Traffic Summary",
    "",
    `Name: ${pcap.name}`,
    `Size: ${formatBytes(pcap.size)}`,
    `Format: ${pcap.format}`,
    ...(pcap.sha256 ? [`SHA256: ${pcap.sha256}`] : []),
    "",
    "## Summary",
    `- Packets: ${pcap.summary?.packetCount ?? 0}`,
    `- Captured bytes: ${pcap.summary ? formatBytes(pcap.summary.totalCaptured) : "--"}`,
    `- First: ${pcap.summary?.firstTimestamp ?? "--"}`,
    `- Last: ${pcap.summary?.lastTimestamp ?? "--"}`,
    `- Protocols: ${pcap.summary?.protocols.map(([name, count]) => `${name}: ${count}`).join(", ") || "--"}`,
    "",
    "## Findings",
    ...(pcap.findings.length ? pcap.findings.map((finding) => `- [${finding.level}] ${finding.title}: ${limitReportText(finding.detail, 1000)}`) : ["- none"]),
    "",
    "## Traffic Details",
    ...(pcap.evidenceMatrix.length ? pcap.evidenceMatrix.map((row) => `- [${row.level}] ${row.area}: ${row.verdict}; ${row.metric}\n  Evidence: ${limitReportText(row.evidence, 900)}\n  Action: ${row.action}`) : ["- none"]),
    "",
    "## Timeline Peaks",
    ...(pcap.timeline.length ? pcap.timeline.slice().sort((a, b) => b.bytes - a.bytes).slice(0, 12).map((item) => `- ${item.startTimestamp} -> ${item.endTimestamp}: ${formatBytes(item.bytes)}, packets=${item.packets}, top=${item.topProtocol}`) : ["- none"]),
    "",
    "## Priority Events",
    ...(pcap.events.length ? pcap.events.slice(0, 40).map((item) => `- [${item.level}] ${item.timestamp}${item.packetNo ? ` #${item.packetNo}` : ""} ${item.title}: ${limitReportText(item.detail, 800)}`) : ["- none"]),
    "",
    "## Top Conversations",
    ...(pcap.conversations.length ? pcap.conversations.slice(0, 50).map((item) => `- ${item.protocol} ${item.endpointA} <-> ${item.endpointB} packets=${item.packets} bytes=${formatBytes(item.bytes)}${item.applicationProtocols?.length ? ` applications=${item.applicationProtocols.join(", ")}` : ""}${item.risk.length ? ` notes=${item.risk.join(", ")}` : ""}`) : ["- none"]),
    "",
    "## Top Endpoints",
    ...(pcap.endpoints.length ? pcap.endpoints.slice(0, 40).map((item) => `- ${item.endpoint} sent=${formatBytes(item.bytesSent)} received=${formatBytes(item.bytesReceived)} packets=${item.packetsSent + item.packetsReceived}${item.risk.length ? ` notes=${item.risk.join(", ")}` : ""}`) : ["- none"]),
    "",
    "## Top Services",
    ...(pcap.summary?.serviceStats?.length ? pcap.summary.serviceStats.slice(0, 40).map((item) => `- ${item.protocol}/${item.port} packets=${item.packets} bytes=${formatBytes(item.bytes)} endpoints=${item.endpoints.slice(0, 8).join(", ")}`) : ["- none"]),
    ...(pcap.summary?.unattributedTransport?.packets ? [`- Service undetermined: ${pcap.summary.unattributedTransport.packets} packet(s), ${formatBytes(pcap.summary.unattributedTransport.bytes)}`] : []),
    "",
    "## Observed Ports",
    "A packet with distinct source and destination ports can appear in two rows.",
    ...(pcap.portStats.length ? pcap.portStats.slice(0, 40).map((item) => `- ${item.protocol}/${item.port} packets=${item.packets} bytes=${formatBytes(item.bytes)} endpoints=${item.endpoints.slice(0, 8).join(", ")}${item.risk.length ? ` notes=${item.risk.join(", ")}` : ""}`) : ["- none"]),
    "",
    "## HTTP Extracted Files",
    ...(pcap.extractedFiles.length ? pcap.extractedFiles.map((item) => `- #${item.packetNo} ${item.filename} ${item.signature} ${formatBytes(item.size)}${item.sha256 ? ` sha256=${item.sha256}` : ""}${item.risk.length ? ` notes=${item.risk.join(", ")}` : ""}`) : ["- none"]),
    "",
    "## TLS Handshakes",
    ...(pcap.tlsItems.length ? pcap.tlsItems.slice(0, 100).map((item) => `- ${item.timestamp} ${item.type} ${item.source} -> ${item.destination}${item.sni ? ` sni=${item.sni}` : ""}${item.negotiatedVersion ? ` version=${item.negotiatedVersion}` : ""}${item.alpn.length ? ` alpn=${item.alpn.join("|")}` : ""}${item.ja3Hash ? ` ja3=${item.ja3Hash}` : ""}${item.ja3sHash ? ` ja3s=${item.ja3sHash}` : ""}${item.certificates.length ? ` certs=${item.certificates.map((cert) => cert.sha256).join(",")}` : ""}`) : ["- none"]),
    "",
    "## IOC Preview",
    ...(pcap.iocs.length ? pcap.iocs.slice(0, 100).map((item) => `- ${item.type}: ${item.value}${item.risk.length ? ` (${item.risk.join(", ")})` : ""}`) : ["- none"])
  ].join("\n");
}

export function serializablePcapInfo(pcap: PcapInfo) {
  return {
    ...pcap,
    packets: pcap.packets.map(({ payloadBytes, ...packet }) => ({
      ...packet,
      hexPreview: packet.hexPreview ?? hexPreview(payloadBytes, 256),
      payloadBytes: {
        size: payloadBytes.length
      }
    })),
    extractedFiles: pcap.extractedFiles.map(({ bytes, ...item }) => ({
      ...item,
      bytes: {
        size: bytes.length,
        sha256: item.sha256
      }
    }))
  };
}

// Preserve text previews and a bounded amount of stream and extracted-file data.
// The open capture supplies original frame bytes on demand.
const MAX_PERSISTED_STREAM_BYTES = 8 * 1024 * 1024;
const MAX_PERSISTED_EXTRACTED_BYTES = 8 * 1024 * 1024;

export function persistablePcapInfo(pcap: PcapInfo): PcapInfo {
  let retainedStreamBytes = 0;
  let streamBytesLimited = false;
  const tcpStreams = pcap.tcpStreams.map((stream) => ({
    ...stream,
    segments: stream.segments.map((segment) => {
      const remaining = MAX_PERSISTED_STREAM_BYTES - retainedStreamBytes;
      if (segment.bytes.byteLength <= remaining) {
        retainedStreamBytes += segment.bytes.byteLength;
        return { ...segment, bytes: segment.bytes.slice() };
      }
      streamBytesLimited = true;
      return { ...segment, bytes: new Uint8Array() };
    })
  }));
  let retainedExtractedBytes = 0;
  let extractedBytesLimited = false;
  const extractedFiles = pcap.extractedFiles.map((file) => {
    const remaining = MAX_PERSISTED_EXTRACTED_BYTES - retainedExtractedBytes;
    if (file.bytes.byteLength <= remaining) {
      retainedExtractedBytes += file.bytes.byteLength;
      return { ...file, bytes: file.bytes.slice() };
    }
    extractedBytesLimited = true;
    return { ...file, bytes: new Uint8Array() };
  });
  return {
    ...pcap,
    packets: pcap.packets.map((packet) => packet.payloadBytes.length ? { ...packet, payloadBytes: EMPTY_PACKET_PAYLOAD } : packet),
    tcpStreams,
    extractedFiles,
    streamBytesLimited,
    extractedBytesLimited
  };
}

export function pcapEndpointForPacket(packet: PcapPacket, side: "source" | "destination") {
  const host = side === "source" ? packet.source : packet.destination;
  const port = side === "source" ? packet.sourcePort : packet.destinationPort;
  return networkEndpoint(host, port);
}

export function pcapConversationPacketMatch(conversation: PcapConversation, packet: PcapPacket) {
  if (packet.tcpStreamKey && packet.tcpStreamKey !== conversation.key) return false;
  const protocol = pcapPacketTransport(packet) ?? packet.protocol;
  if (protocol !== conversation.protocol && (conversation.applicationProtocols != null
    || (packet.transportProtocol ?? packet.protocol) !== conversation.protocol)) return false;
  const source = pcapEndpointForPacket(packet, "source");
  const destination = pcapEndpointForPacket(packet, "destination");
  return (source === conversation.endpointA && destination === conversation.endpointB) || (source === conversation.endpointB && destination === conversation.endpointA);
}

export function pcapConversationHostSet(conversation: PcapConversation) {
  return new Set([pcapEndpointHost(conversation.endpointA), pcapEndpointHost(conversation.endpointB), conversation.endpointA, conversation.endpointB]);
}

export function pcapTriageCards(pcap: PcapInfo) {
  const danger = pcap.findings.filter((finding) => finding.level === "danger").length;
  const warn = pcap.findings.filter((finding) => finding.level === "warn").length;
  const topFlow = pcap.conversations[0];
  const topEndpoint = pcap.endpoints[0];
  const cleartext = pcap.httpItems.length + (pcap.summary?.serviceStats ?? []).filter((item) => [21, 23, 25, 80, 110, 143].includes(item.port)).length;
  return [
    {
      label: "Notes",
      value: `${danger + warn} item(s)`,
      level: danger ? "danger" : warn ? "warn" : "info",
      detail: pcap.findings.slice(0, 2).map((finding) => finding.title).join(" / ") || "No local note in parsed traffic."
    },
    {
      label: "Top flow",
      value: topFlow ? formatBytes(topFlow.bytes) : "--",
      level: topFlow?.risk.length ? "warn" : "info",
      detail: topFlow ? `${topFlow.protocol} ${topFlow.endpointA} <-> ${topFlow.endpointB}` : "No conversation decoded."
    },
    {
      label: "Top endpoint",
      value: topEndpoint ? formatBytes(topEndpoint.bytesSent + topEndpoint.bytesReceived) : "--",
      level: topEndpoint?.risk.length ? "warn" : "info",
      detail: topEndpoint ? `${topEndpoint.endpoint}; sent ${formatBytes(topEndpoint.bytesSent)}, received ${formatBytes(topEndpoint.bytesReceived)}` : "--"
    },
    {
      label: "Extracted",
      value: `${pcap.extractedFiles.length} files / ${pcap.iocs.length} IOC`,
      level: pcap.extractedFiles.some((item) => item.risk.length) || pcap.iocs.some((item) => item.risk.length) ? "warn" : pcap.extractedFiles.length || pcap.iocs.length ? "warn" : "info",
      detail: `${pcap.httpItems.length} HTTP item(s), ${pcap.dnsItems.length} DNS item(s), ${cleartext} cleartext/service signal(s).`
    }
  ];
}

export function pcapHostOnly(endpoint: string) {
  return pcapEndpointHost(endpoint);
}

export function pcapTrafficShare(bytes: number, total: number) {
  if (!total) return "--";
  return `${((bytes / total) * 100).toFixed(bytes / total >= 0.1 ? 1 : 2)}%`;
}

export function pcapEvidenceMatrixRows(info: {
  summary: PcapSummary | null;
  packets: PcapPacket[];
  conversations: PcapConversation[];
  endpoints: PcapEndpointStat[];
  portStats: PcapPortStat[];
  httpItems: PcapHttpItem[];
  dnsItems: PcapDnsItem[];
  extractedFiles: PcapExtractedFile[];
  iocs: IocRecord[];
  timeline: PcapTimelineBucket[];
  events: PcapTimelineEvent[];
  findings: Array<{ level: string; title: string; detail: string }>;
}) {
  const totalBytes = info.summary?.totalCaptured ?? info.packets.reduce((sum, packet) => sum + packet.captured, 0);
  const dangerFindings = info.findings.filter((finding) => finding.level === "danger").length;
  const warnFindings = info.findings.filter((finding) => finding.level === "warn").length;
  const topConversation = info.conversations[0];
  const topEndpoint = info.endpoints[0];
  const topService = info.portStats[0];
  const riskyServices = info.portStats.filter((service) => service.risk.length);
  const cleartextServices = info.portStats.filter((service) => [21, 23, 25, 80, 110, 143].includes(service.port));
  const riskyHttp = info.httpItems.filter((item) => item.risk.length);
  const uniqueDns = new Set(info.dnsItems.map((item) => item.name.toLowerCase())).size;
  const suspiciousDns = info.dnsItems.filter((item) => /xn--|\.top$|\.xyz$|\.cc$|\.tk$|\.zip$|\.mov$|\.click$|\.work$/i.test(item.name));
  const riskyFiles = info.extractedFiles.filter((item) => item.risk.length);
  const totalFileBytes = info.extractedFiles.reduce((sum, item) => sum + item.size, 0);
  const riskyIocs = info.iocs.filter((item) => item.risk.length);
  const peak = info.timeline.slice().sort((a, b) => b.bytes - a.bytes)[0];
  const dangerEvents = info.events.filter((event) => event.level === "danger").length;
  const warnEvents = info.events.filter((event) => event.level === "warn").length;
  const rows: PcapEvidenceMatrixRow[] = [];

  rows.push({
    area: "Capture Scope",
    verdict: info.packets.length ? "可分析" : "无可解析包",
    level: info.packets.length ? dangerFindings ? "warn" : "info" : "danger",
    metric: `${info.packets.length} packets / ${formatBytes(totalBytes)}`,
    evidence: info.summary ? `${info.summary.firstTimestamp} -> ${info.summary.lastTimestamp}; ${info.summary.protocols.map(([name, count]) => `${name}:${count}`).join(" / ") || "no protocol summary"}` : "No packet summary was produced.",
    action: info.packets.length ? "先记录文件名、大小和格式，再从高流量、异常项和明文服务开始检查。" : "确认文件格式、链路类型和截获完整性。"
  });

  rows.push({
    area: "Top Conversation",
    verdict: topConversation ? `${pcapTrafficShare(topConversation.bytes, totalBytes)} of bytes` : "无会话",
    level: topConversation?.risk.length || (topConversation && totalBytes && topConversation.bytes / totalBytes > 0.55) ? "warn" : "info",
    metric: topConversation ? `${formatBytes(topConversation.bytes)} / ${topConversation.packets} packets` : "--",
    evidence: topConversation ? `${topConversation.protocol} ${topConversation.endpointA} <-> ${topConversation.endpointB}${topConversation.risk.length ? `; ${topConversation.risk.join(" / ")}` : ""}` : "No bidirectional conversation decoded.",
    action: topConversation ? "点击 Top Conversation 相关包，交叉查看 HTTP/DNS/文件和 IOC。" : "检查链路类型是否已支持。"
  });

  rows.push({
    area: "Top Endpoint",
    verdict: topEndpoint ? `${pcapTrafficShare(topEndpoint.bytesSent + topEndpoint.bytesReceived, totalBytes)} of bytes` : "无端点",
    level: topEndpoint?.risk.length || (topEndpoint && isPublicPcapHost(pcapHostOnly(topEndpoint.endpoint)) && topEndpoint.bytesSent > topEndpoint.bytesReceived * 2) ? "warn" : "info",
    metric: topEndpoint ? `${formatBytes(topEndpoint.bytesSent)} sent / ${formatBytes(topEndpoint.bytesReceived)} received` : "--",
    evidence: topEndpoint ? `${topEndpoint.endpoint}; protocols=${topEndpoint.protocols.join(", ") || "--"}; ports=${topEndpoint.ports.slice(0, 8).join(", ") || "--"}${topEndpoint.risk.length ? `; ${topEndpoint.risk.join(" / ")}` : ""}` : "No endpoint stats.",
    action: topEndpoint ? "优先判断该端点是内网主机、外部服务器还是异常高上传目标。" : "检查解析范围。"
  });

  rows.push({
    area: "Observed Ports",
    verdict: riskyServices.length || cleartextServices.length ? "存在需检查端口" : "未见明显端口提示",
    level: riskyServices.length || cleartextServices.length ? "warn" : "info",
    metric: topService ? `${topService.protocol}/${topService.port} ${formatBytes(topService.bytes)}` : "--",
    evidence: [
      topService ? `Top ${topService.protocol}/${topService.port}, endpoints=${topService.endpoints.slice(0, 6).join(", ")}` : "No observed ports",
      riskyServices.length ? `${riskyServices.length} port note(s)` : "",
      cleartextServices.length ? `${cleartextServices.length} ports associated with cleartext protocols` : ""
    ].filter(Boolean).join("; "),
    action: "优先检查明文、管理端口、文件传输和异常高流量服务。"
  });

  rows.push({
    area: "HTTP",
    verdict: info.httpItems.length ? `${info.httpItems.length} item(s)` : "未解析到 HTTP",
    level: riskyHttp.length ? "warn" : info.httpItems.length ? "info" : "info",
    metric: `${formatBytes(info.httpItems.reduce((sum, item) => sum + item.bodySize, 0))} body bytes`,
    evidence: info.httpItems.length ? `${riskyHttp.length} note(s); ${info.httpItems.slice(0, 4).map((item) => `${item.method} ${item.host}${item.path}`).join(" / ")}` : "No HTTP request/response candidates decoded from payloads.",
    action: info.httpItems.length ? "查看 Host、Path、User-Agent、Cookie/凭据、下载体和 HTTP 明文内容。" : "若预期有 Web 流量，检查非标准端口或 TLS 加密。"
  });

  rows.push({
    area: "DNS",
    verdict: info.dnsItems.length ? `${uniqueDns} unique name(s)` : "未解析到 DNS",
    level: suspiciousDns.length ? "warn" : "info",
    metric: `${info.dnsItems.length} DNS record(s)`,
    evidence: info.dnsItems.length ? `${suspiciousDns.length} special TLD/punycode marker(s); ${info.dnsItems.slice(0, 5).map((item) => item.name).join(" / ")}` : "No DNS messages decoded.",
    action: "把相关域名与 HTTP Host、IOC 表和时间线峰值互相印证。"
  });

  rows.push({
    area: "Extracted Files",
    verdict: info.extractedFiles.length ? `${info.extractedFiles.length} candidate(s)` : "未提取到文件候选",
    level: riskyFiles.length || info.extractedFiles.length ? "warn" : "info",
    metric: `${formatBytes(totalFileBytes)} total`,
    evidence: info.extractedFiles.length ? `${riskyFiles.length} note(s); ${info.extractedFiles.slice(0, 4).map((item) => `${item.filename} ${item.signature} ${formatBytes(item.size)}`).join(" / ")}` : "HTTP payload/file signature carving did not produce candidates.",
    action: info.extractedFiles.length ? "下载候选文件，单独计算哈希，并送 File ID / Archive / YARA / Image 工具继续检查。" : "继续从 HTTP body、流量峰值和包预览寻找载荷。"
  });

  rows.push({
    area: "IOC",
    verdict: info.iocs.length ? `${info.iocs.length} indicator(s)` : "未提取到 IOC",
    level: riskyIocs.length ? "warn" : info.iocs.length ? "info" : "info",
    metric: `${riskyIocs.length} note(s)`,
    evidence: info.iocs.length ? info.iocs.slice(0, 6).map((item) => `${item.type}:${item.normalized}`).join(" / ") : "No URL/domain/IP/email indicator emitted by quick extraction.",
    action: info.iocs.length ? "导出 IOC CSV，去重、defang，并把上下文回链到包号/会话/HTTP/DNS。" : "未提取到 IOC 只代表快速规则未命中，仍需结合会话、端点、HTTP/DNS 和时间线检查。"
  });

  rows.push({
    area: "Timeline",
    verdict: peak ? "已生成峰值窗口" : "无时间线",
    level: dangerEvents || warnEvents || (peak && totalBytes && peak.bytes / totalBytes > 0.45) ? "warn" : "info",
    metric: peak ? `${peak.label}: ${formatBytes(peak.bytes)} / ${peak.packets} packets` : "--",
    evidence: peak ? `${dangerEvents + warnEvents} event note(s); peak protocol=${peak.topProtocol}; ${peak.startTimestamp} -> ${peak.endTimestamp}` : "No timeline bucket generated.",
    action: "从峰值 bucket 和 priority events 定位相关包号，再回看会话、文件和 IOC。"
  });

  return rows;
}

export function pcapEvidenceMatrixToCsv(rows: PcapEvidenceMatrixRow[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["area", "verdict", "level", "metric", "evidence", "action"].join(","),
    ...rows.map((row) => [row.area, row.verdict, row.level, row.metric, row.evidence, row.action].map(escape).join(","))
  ].join("\n");
}

export function pcapWorkItemRows(pcap: PcapInfo) {
  const riskCount = (items: Array<{ risk?: string[] }>) => items.filter((item) => item.risk?.length).length;
  const dangerEvents = pcap.events.filter((event) => event.level === "danger").length;
  const warnEvents = pcap.events.filter((event) => event.level === "warn").length;
  return [
    {
      section: "Conversations",
      count: pcap.conversations.length,
      primary: pcap.conversations[0] ? `${pcap.conversations[0].protocol} ${pcap.conversations[0].endpointA} <-> ${pcap.conversations[0].endpointB}` : "--",
      volume: pcap.conversations[0] ? formatBytes(pcap.conversations[0].bytes) : "--",
      risk: riskCount(pcap.conversations),
      action: "Check top flows by bytes and local notes; pivot into related HTTP/DNS/files."
    },
    {
      section: "Endpoints",
      count: pcap.endpoints.length,
      primary: pcap.endpoints[0]?.endpoint ?? "--",
      volume: pcap.endpoints[0] ? formatBytes(pcap.endpoints[0].bytesSent + pcap.endpoints[0].bytesReceived) : "--",
      risk: riskCount(pcap.endpoints),
      action: "Identify highest traffic hosts and cleartext/private/public boundary markers."
    },
    {
      section: "Observed Ports",
      count: pcap.portStats.length,
      primary: pcap.portStats[0] ? `${pcap.portStats[0].protocol}/${pcap.portStats[0].port}` : "--",
      volume: pcap.portStats[0] ? formatBytes(pcap.portStats[0].bytes) : "--",
      risk: riskCount(pcap.portStats),
      action: "Check which observed ports correspond to identified services."
    },
    {
      section: "HTTP",
      count: pcap.httpItems.length,
      primary: pcap.httpItems[0] ? `${pcap.httpItems[0].method} ${pcap.httpItems[0].host}${pcap.httpItems[0].path}` : "--",
      volume: formatBytes(pcap.httpItems.reduce((sum, item) => sum + item.bodySize, 0)),
      risk: riskCount(pcap.httpItems),
      action: "Check hosts, paths, credentials/cookies, cleartext downloads, and HTTP errors."
    },
    {
      section: "DNS",
      count: pcap.dnsItems.length,
      primary: pcap.dnsItems[0]?.name ?? "--",
      volume: `${new Set(pcap.dnsItems.map((item) => item.name)).size} unique name(s)`,
      risk: pcap.dnsItems.filter((item) => /xn--|\.top$|\.xyz$|\.cc$|\.tk$|\.zip$/i.test(item.name)).length,
      action: "Pivot special TLD, punycode, rare names, and domains also seen in HTTP/IOC tables."
    },
    {
      section: "Files",
      count: pcap.extractedFiles.length,
      primary: pcap.extractedFiles[0]?.filename ?? "--",
      volume: formatBytes(pcap.extractedFiles.reduce((sum, item) => sum + item.size, 0)),
      risk: riskCount(pcap.extractedFiles),
      action: "Download candidates, hash-register, and send noted files to File ID/YARA/Image/Archive tools."
    },
    {
      section: "IOC",
      count: pcap.iocs.length,
      primary: pcap.iocs[0]?.normalized ?? "--",
      volume: `${pcap.iocs.filter((item) => item.risk.length).length} note(s)`,
      risk: pcap.iocs.filter((item) => item.risk.length).length,
      action: "Export IOC CSV and normalize/defang before adding to case notes."
    },
    {
      section: "Timeline",
      count: pcap.events.length,
      primary: pcap.timeline.slice().sort((a, b) => b.bytes - a.bytes)[0]?.label ?? "--",
      volume: `${dangerEvents + warnEvents} event note(s)`,
      risk: dangerEvents + warnEvents,
      action: "Use peak buckets and priority events to locate burst windows and relevant packet numbers."
    }
  ];
}

export function pcapWorkItemsToCsv(pcap: PcapInfo) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["section", "count", "primary", "volume", "risk_count", "action"].join(","),
    ...pcapWorkItemRows(pcap).map((row) => [row.section, row.count, row.primary, row.volume, row.risk, row.action].map(escape).join(","))
  ].join("\n");
}

export function pcapExtractionManifestText(pcap: PcapInfo) {
  const rows = pcapWorkItemRows(pcap);
  return [
    "# PCAP Extraction Items",
    "",
    `Generated: ${new Date().toISOString()}`,
    `File: ${pcap.name}`,
    ...(pcap.sha256 ? [`SHA256: ${pcap.sha256}`] : []),
    "",
    "## Work Items",
    ...rows.map((row) => `- ${row.section}: count=${row.count}; primary=${row.primary}; volume=${row.volume}; notes=${row.risk}\n  Action: ${row.action}`),
    "",
    "## Top Conversations",
    ...(pcap.conversations.length ? pcap.conversations.slice(0, 20).map((item) => `- ${item.protocol} ${item.endpointA} <-> ${item.endpointB}; ${formatBytes(item.bytes)}; packets=${item.packets}; notes=${item.risk.join(", ") || "--"}`) : ["- --"]),
    "",
    "## Extracted File Candidates",
    ...(pcap.extractedFiles.length ? pcap.extractedFiles.map((item) => `- #${item.packetNo} ${item.filename}; ${item.signature}; ${formatBytes(item.size)}${item.sha256 ? `; sha256=${item.sha256}` : ""}; notes=${item.risk.join(", ") || "--"}`) : ["- --"]),
    "",
    "## Priority Events",
    ...(pcap.events.length ? pcap.events.slice(0, 40).map((event) => `- [${event.level}] ${event.timestamp}${event.packetNo ? ` #${event.packetNo}` : ""} ${event.title}: ${limitReportText(event.detail, 700)}`) : ["- --"])
  ].join("\n");
}

export function pcapWorkbenchBundle(pcap: PcapInfo) {
  return {
    generatedAt: new Date().toISOString(),
    evidence: {
      name: pcap.name,
      size: pcap.size,
      format: pcap.format,
      ...(pcap.sha256 ? { sha256: pcap.sha256 } : {}),
      signature: pcap.signature
    },
    summary: pcap.summary,
    trafficDetails: pcap.evidenceMatrix,
    extractionItems: pcapWorkItemRows(pcap),
    findings: pcap.findings,
    priorityEvents: pcap.events,
    topConversations: pcap.conversations.slice(0, 200),
    topEndpoints: pcap.endpoints.slice(0, 200),
    services: pcap.portStats.slice(0, 200),
    serviceAttribution: pcap.summary?.serviceStats ?? [],
    http: pcap.httpItems,
    dns: pcap.dnsItems,
    extractedFiles: pcap.extractedFiles.map(({ bytes, ...item }) => ({
      ...item,
      bytes: { size: bytes.length, ...(item.sha256 ? { sha256: item.sha256 } : {}) }
    })),
    iocs: pcap.iocs,
    summaryText: pcap.briefing,
    extractionManifest: pcapExtractionManifestText(pcap)
  };
}

export function pcapRelatedForConversation(pcap: PcapInfo, conversation: PcapConversation | null) {
  if (!conversation) return { packets: [] as PcapPacket[], http: [] as PcapHttpItem[], dns: [] as PcapDnsItem[], files: [] as PcapExtractedFile[], iocs: [] as IocRecord[] };
  const hosts = new Set(Array.from(pcapConversationHostSet(conversation), pcapEndpointIdentity));
  const packets = pcap.packets.filter((packet) => pcapConversationPacketMatch(conversation, packet));
  const packetNos = new Set(packets.map((packet) => packet.no));
  const indexedNos = new Set(pcap.packets.map((packet) => packet.no));
  return {
    packets,
    http: pcap.httpItems.filter((item) => packetNos.has(item.packetNo) || (!indexedNos.has(item.packetNo) && item.streamKey === conversation.key)).slice(0, 120),
    dns: pcap.dnsItems.filter((item) => packetNos.has(item.packetNo)).slice(0, 120),
    files: pcap.extractedFiles.filter((item) => packetNos.has(item.packetNo)).slice(0, 60),
    iocs: pcap.iocs.filter((item) => [item.normalized, item.value].some((value) => hosts.has(pcapEndpointIdentity(value)))).slice(0, 80)
  };
}
