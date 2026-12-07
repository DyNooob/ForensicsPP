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

import { describe, expect, it } from "vitest";
import {
  buildPcapConversations,
  buildPcapTimeline,
  parsePcap,
  pcapConversationHostSet,
  pcapConversationPacketMatch,
  pcapConversationsToCsv,
  pcapDnsToCsv,
  pcapEndpointsToCsv,
  pcapExtractedFilesToCsv,
  pcapEndpointRisk,
  pcapHostOnly,
  pcapHttpToCsv,
  pcapPacketsToCsv,
  pcapRelatedForConversation,
  pcapReportText,
  persistablePcapInfo,
  serializablePcapInfo,
  summarizeParsedPackets
} from "../src/features/pcap/analyzer";
import { buildStreamPreview, findStreamMatches } from "../src/features/pcap/streamPreview";
import { filterTcpStreams, tcpStreamPage } from "../src/features/pcap/streamDirectory";
import { parseDnsMessage } from "../src/features/pcap/dns";
import { emptyPacketFilters, filterPcapPackets, locatePcapPacket, pcapTimelineRange, sortPcapPackets } from "../src/features/pcap/packetDirectory";
import { copy } from "../src/i18n";
import { isPrivateHost, normalizeIpv6Host, readIpv6Address } from "../src/utils/forensics";
import { filterPcapFlowsByEndpoint, parseNetworkEndpoint } from "../src/features/pcap/endpoint";
import { annotatePcapPacketApplications, pcapPacketProtocolOptions } from "../src/features/pcap/packetProtocols";
import { decodePacketFrame } from "../src/features/pcap/packetDetail";
import { restorePcapWorkspace } from "../src/features/pcap/workspace";
import { filterPcapProtocols, pcapProtocolPage } from "../src/features/pcap/protocolDirectory";

function dnsQuestionFixture() {
  const qname = new Uint8Array([7, ...new TextEncoder().encode("example"), 3, ...new TextEncoder().encode("com"), 0]);
  const dns = new Uint8Array(12 + qname.length + 4);
  const dnsView = new DataView(dns.buffer);
  dnsView.setUint16(0, 0x1234, false);
  dnsView.setUint16(4, 1, false);
  dns.set(qname, 12);
  dnsView.setUint16(12 + qname.length, 1, false);
  dnsView.setUint16(14 + qname.length, 1, false);
  return dns;
}

describe("pcap protocol directory", () => {
  it("matches related flows by exact host or socket in either direction", () => {
    const flows = [
      { endpointA: "192.0.2.2:62000", endpointB: "192.0.2.1:80" },
      { endpointA: "192.0.2.1:80", endpointB: "192.0.2.2:61000" },
      { endpointA: "192.0.2.20:61000", endpointB: "192.0.2.1:80" },
      { endpointA: "[2001:db8::2]:443", endpointB: "[2001:db8::3]:61000" },
    ];
    expect(filterPcapFlowsByEndpoint(flows, "192.0.2.2")).toEqual([flows[0], flows[1]]);
    expect(filterPcapFlowsByEndpoint(flows, "192.0.2.2:61000")).toEqual([flows[1]]);
    expect(filterPcapFlowsByEndpoint(flows, "[2001:0DB8:0000:0000:0000:0000:0000:0002]:443")).toEqual([flows[3]]);
    expect(filterPcapFlowsByEndpoint(flows, null)).toBe(flows);
  });

  it("reaches every record in a bounded page, including the final partial page", () => {
    const rows = Array.from({ length: 2051 }, (_, index) => index + 1);
    const page = pcapProtocolPage(rows, 41);
    expect(page).toEqual({ rows: [2051], index: 41, first: 2050, pageCount: 42, total: 2051 });
    expect(Array.from({ length: page.pageCount }, (_, index) => pcapProtocolPage(rows, index).rows).flat()).toEqual(rows);
    expect(pcapProtocolPage(rows, 99)).toEqual(page);
    expect(pcapProtocolPage([], 20)).toEqual({ rows: [], index: 0, first: 0, pageCount: 1, total: 0 });
  });

  it("matches an exact frame across protocol fragments and preserves IPv6 and text search", () => {
    const base = { timestamp: "", source: "[2001:db8::1]:12345", destination: "192.0.2.2:53" };
    const http = { ...base, packetNo: 6, frameNumbers: [6, 9], host: "files.example.test", line: "GET /doc HTTP/1.1",
      method: "GET", path: "/doc", userAgent: "", contentType: "", bodySize: 0, bodyPreview: "", bodySha256: "",
      risk: [], streamKey: "http", headers: "", role: "request" as const };
    const dns = { ...base, packetNo: 8, endPacketNo: 9, name: "query.example.test", type: "AAAA", transactionId: 9,
      answers: [{ name: "query.example.test", type: "AAAA", value: "2001:db8::2", ttl: 1 }] };
    const tls = { ...base, packetNo: 4, frameNumbers: [4, 9], streamKey: "tls", direction: "a-to-b" as const,
      type: "ClientHello" as const, recordVersion: "TLS 1.2", negotiatedVersion: "", sni: "tls.example.test", alpn: ["h2"],
      cipherSuites: [], extensions: [], certificates: [] };
    const capture = { httpItems: [http, { ...http, packetNo: 90, frameNumbers: [90] }], dnsItems: [dns], tlsItems: [tls] };
    expect(filterPcapProtocols(capture, "#009")).toEqual({ http: [http], dns: [dns], tls: [tls] });
    expect(filterPcapProtocols(capture, "#10")).toEqual({ http: [], dns: [], tls: [] });
    expect(filterPcapProtocols(capture, "2001:db8:0:0:0:0:0:2")).toEqual({ http: [], dns: [dns], tls: [] });
    expect(filterPcapProtocols(capture, "EXAMPLE.TEST")).toEqual({ http: capture.httpItems, dns: [dns], tls: [tls] });
  });
});

function dnsPcapFixture() {
  const dns = dnsQuestionFixture();
  const frame = new Uint8Array(14 + 20 + 8 + dns.length);
  frame.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]);
  const ip = 14;
  frame[ip] = 0x45;
  new DataView(frame.buffer).setUint16(ip + 2, 20 + 8 + dns.length, false);
  frame[ip + 8] = 64;
  frame[ip + 9] = 17;
  frame.set([10, 0, 0, 1], ip + 12);
  frame.set([8, 8, 8, 8], ip + 16);
  const udp = ip + 20;
  new DataView(frame.buffer).setUint16(udp, 53000, false);
  new DataView(frame.buffer).setUint16(udp + 2, 53, false);
  new DataView(frame.buffer).setUint16(udp + 4, 8 + dns.length, false);
  frame.set(dns, udp + 8);

  const bytes = new Uint8Array(24 + 16 + frame.length);
  const view = new DataView(bytes.buffer);
  bytes.set([0xd4, 0xc3, 0xb2, 0xa1]);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true);
  view.setUint32(24, 1, true);
  view.setUint32(32, frame.length, true);
  view.setUint32(36, frame.length, true);
  bytes.set(frame, 40);
  return bytes;
}

function tcpFrame(source: number[], destination: number[], sourcePort: number, destinationPort: number, sequence: number, payload: string | Uint8Array, flags = 0x18) {
  const data = typeof payload === "string" ? new TextEncoder().encode(payload) : payload;
  const frame = new Uint8Array(14 + 20 + 20 + data.length);
  frame.set([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 0x08, 0x00]);
  const view = new DataView(frame.buffer);
  const ip = 14;
  frame[ip] = 0x45;
  view.setUint16(ip + 2, 20 + 20 + data.length, false);
  frame[ip + 8] = 64;
  frame[ip + 9] = 6;
  frame.set(source, ip + 12);
  frame.set(destination, ip + 16);
  const tcp = ip + 20;
  view.setUint16(tcp, sourcePort, false);
  view.setUint16(tcp + 2, destinationPort, false);
  view.setUint32(tcp + 4, sequence, false);
  view.setUint32(tcp + 8, 1, false);
  frame[tcp + 12] = 0x50;
  frame[tcp + 13] = flags;
  frame.set(data, tcp + 20);
  return frame;
}

function ipv6Frame(source: number[], destination: number[], nextHeader: number, payload: Uint8Array) {
  const frame = new Uint8Array(54 + payload.length);
  const view = new DataView(frame.buffer);
  view.setUint16(12, 0x86dd);
  frame[14] = 0x60;
  view.setUint16(18, payload.length);
  frame[20] = nextHeader;
  frame[21] = 64;
  source.forEach((word, index) => view.setUint16(22 + index * 2, word));
  destination.forEach((word, index) => view.setUint16(38 + index * 2, word));
  frame.set(payload, 54);
  return frame;
}

function classicPcap(frames: Uint8Array[]) {
  const length = 24 + frames.reduce((sum, frame) => sum + 16 + frame.length, 0);
  const bytes = new Uint8Array(length);
  const view = new DataView(bytes.buffer);
  bytes.set([0xd4, 0xc3, 0xb2, 0xa1]);
  view.setUint16(4, 2, true);
  view.setUint16(6, 4, true);
  view.setUint32(16, 65535, true);
  view.setUint32(20, 1, true);
  let offset = 24;
  frames.forEach((frame, index) => {
    view.setUint32(offset, index + 1, true);
    view.setUint32(offset + 8, frame.length, true);
    view.setUint32(offset + 12, frame.length, true);
    bytes.set(frame, offset + 16);
    offset += 16 + frame.length;
  });
  return bytes;
}

function streamText(result: ReturnType<typeof parsePcap>, direction: "a-to-b" | "b-to-a") {
  return new TextDecoder().decode(Uint8Array.from(result.tcpStreams[0].segments
    .filter((segment) => segment.direction === direction)
    .sort((left, right) => left.streamOffset - right.streamOffset)
    .flatMap((segment) => Array.from(segment.bytes))));
}

const httpServer = [192, 0, 2, 1];
const httpClient = [192, 0, 2, 2];

function responsePacket(sequence: number, message: string, flags = 0x18) {
  return tcpFrame(httpServer, httpClient, 80, 52000, sequence, message, flags);
}

function dnsResponseFixture() {
  const question = dnsQuestionFixture();
  const answer = Uint8Array.of(0xc0, 0x0c, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4, 198, 51, 100, 7);
  const response = Uint8Array.from([...question, ...answer]);
  const view = new DataView(response.buffer);
  view.setUint16(2, 0x8180);
  view.setUint16(6, 1);
  return response;
}

function dnsAaaaResponseFixture(words: number[]) {
  const question = dnsQuestionFixture();
  new DataView(question.buffer).setUint16(question.length - 4, 28);
  const response = Uint8Array.from([...question, 0xc0, 0x0c, 0, 28, 0, 1, 0, 0, 0, 60, 0, 16, ...new Array(16).fill(0)]);
  const view = new DataView(response.buffer);
  view.setUint16(2, 0x8180);
  view.setUint16(6, 1);
  words.forEach((word, index) => view.setUint16(question.length + 12 + index * 2, word));
  return response;
}

function frameDns(payload: Uint8Array) {
  return Uint8Array.from([payload.length >>> 8, payload.length & 0xff, ...payload]);
}

function readHttpCapture(frames: Uint8Array[]) {
  const bytes = classicPcap(frames);
  return parsePcap(bytes, "http-assembly.pcap", bytes.length, "");
}

function attachment(headers: string, body: string, filename = "report.bin") {
  return `HTTP/1.1 200 OK\r\nContent-Type: application/octet-stream\r\nContent-Disposition: attachment; filename="${filename}"\r\n${headers}\r\n\r\n${body}`;
}

describe("PCAP parser", () => {
  it("retains decoded packets and reports the exact byte offset where a damaged tail stops parsing", () => {
    const fixture = dnsPcapFixture();
    const bytes = new Uint8Array(fixture.length + 18);
    bytes.set(fixture);
    new DataView(bytes.buffer).setUint32(fixture.length + 8, 64, true);
    const result = parsePcap(bytes, "damaged.pcap", bytes.length, "");
    expect(result.packets).toHaveLength(1);
    expect(result.captureBytesParsed).toBe(fixture.length);
    expect(result.captureStopReason).toBe("invalid-record");
    expect(result.findings.some((finding) => finding.title === "Capture data is incomplete")).toBe(true);
    expect(parsePcap(fixture, "complete.pcap", fixture.length, "").captureBytesParsed).toBe(fixture.length);
  });

  it("stops at a malformed PCAPNG block without marking its bytes analyzed", () => {
    const fixture = new Uint8Array(40);
    const view = new DataView(fixture.buffer);
    view.setUint32(0, 0x0a0d0d0a, true);
    view.setUint32(4, 28, true);
    view.setUint32(8, 0x1a2b3c4d, true);
    view.setUint16(12, 1, true);
    view.setBigInt64(16, -1n, true);
    view.setUint32(24, 28, true);
    view.setUint32(28, 0x00000001, true);
    view.setUint32(32, 12, true);
    view.setUint32(36, 12, true);
    const result = parsePcap(fixture, "damaged.pcapng", fixture.length, "");
    expect(result.captureBytesParsed).toBe(28);
    expect(result.captureStopReason).toBe("invalid-record");
  });

  it("plots out-of-order packets at their actual times without extending the capture", () => {
    const fixture = dnsPcapFixture();
    const [packet] = parsePcap(fixture, "dns.pcap", fixture.byteLength, "").packets;
    const start = Date.UTC(2026, 0, 1);
    const packets = [[4, 400], [0, 100], [3, 300], [1, 200]].map(([millis, captured]) => ({
      ...packet,
      timestamp: new Date(start + millis).toISOString(),
      captured,
    }));
    const buckets = buildPcapTimeline(packets);
    expect(buckets.map(({ bytes }) => bytes)).toEqual([100, 200, 0, 300, 400]);
    expect(buckets[0].startTimestamp).toBe(new Date(start).toISOString());
    expect(buckets.at(-1)?.endTimestamp).toBe(new Date(start + 4).toISOString());
    expect(summarizeParsedPackets(packets)).toMatchObject({
      packetCount: 4,
      totalCaptured: 1000,
      firstTimestamp: buckets[0].startTimestamp,
      lastTimestamp: buckets.at(-1)?.endTimestamp,
    });
  });

  it("places identical timestamps in one bucket with a zero-duration range", () => {
    const fixture = dnsPcapFixture();
    const [packet] = parsePcap(fixture, "dns.pcap", fixture.byteLength, "").packets;
    expect(buildPcapTimeline([packet, { ...packet, no: 2 }])).toMatchObject([{
      startTimestamp: packet.timestamp,
      endTimestamp: packet.timestamp,
      packets: 2,
      bytes: packet.captured * 2,
    }]);
  });

  it("drills into each traffic interval with exact boundary membership", () => {
    const fixture = dnsPcapFixture();
    const [packet] = parsePcap(fixture, "dns.pcap", fixture.length, "").packets;
    const start = Date.UTC(2026, 0, 1);
    const packets = [4, 0, 3, 3, 1, NaN].map((millis, index) => ({
      ...packet, no: index + 1, timestamp: Number.isNaN(millis) ? "--" : new Date(start + millis).toISOString(),
    }));
    const timeline = buildPcapTimeline(packets);
    const matches = timeline.map((bucket, index) => filterPcapPackets(packets, {
      ...emptyPacketFilters, timeRange: pcapTimelineRange(bucket, timeline[index + 1]),
    }));
    expect(matches.map(rows => rows.map(row => row.no))).toEqual([[2], [5], [], [3, 4], [1]]);
    expect(matches.map(rows => rows.length)).toEqual(timeline.map(bucket => bucket.packets));

    const filters = { ...emptyPacketFilters, query: "example.com", timeRange: pcapTimelineRange(timeline[3], timeline[4]) };
    expect(locatePcapPacket(packets, matches[3], packets[3], filters)?.filters).toBe(filters);
    expect(locatePcapPacket(packets, matches[3], packets[0], filters)?.filters).toEqual({ ...filters, timeRange: undefined });
    const single = buildPcapTimeline([packets[0]])[0];
    expect(pcapTimelineRange(single)).toEqual({ from: start + 4, through: start + 4 });
  });

  it("decodes a classic Ethernet IPv4 UDP DNS capture", () => {
    const bytes = dnsPcapFixture();
    const result = parsePcap(bytes, "dns.pcap", bytes.length, "");

    expect(result.format).toBe("PCAP");
    expect(result.version).toBe("2.4");
    expect(result.packets).toHaveLength(1);
    expect(result.packets[0].protocol).toBe("DNS");
    expect(result.dnsItems[0]).toMatchObject({ name: "example.com", type: "A" });
    expect(result.conversations).toHaveLength(1);
    expect(result.endpoints.map((item) => item.endpoint)).toEqual(expect.arrayContaining(["10.0.0.1", "8.8.8.8"]));
  });

  it.each(["IPv4", "IPv6"] as const)("keeps DNS and undecoded datagrams in the same %s UDP conversation", (family) => {
    const client = [192, 0, 2, 1];
    const server = [192, 0, 2, 2];
    const wrap = (payload: Uint8Array, protocol: number, reverse = false) => {
      if (family === "IPv6") {
        const client = [0xfe80, 0, 0, 0, 0, 0, 0, 1];
        const server = [0xfe80, 0, 0, 0, 0, 0, 0, 2];
        return ipv6Frame(reverse ? server : client, reverse ? client : server, protocol, payload);
      }
      const header = tcpFrame(reverse ? server : client, reverse ? client : server, 0, 0, 0, "").subarray(0, 34);
      header[23] = protocol;
      new DataView(header.buffer).setUint16(16, 20 + payload.length);
      return Uint8Array.from([...header, ...payload]);
    };
    const datagram = (sourcePort: number, destinationPort: number, data: Uint8Array, reverse = false) => {
      const bytes = new Uint8Array(8 + data.length);
      const view = new DataView(bytes.buffer);
      view.setUint16(0, sourcePort);
      view.setUint16(2, destinationPort);
      view.setUint16(4, bytes.length);
      bytes.set(data, 8);
      return wrap(bytes, 17, reverse);
    };
    const frames = [
      datagram(53000, 53, dnsQuestionFixture()),
      datagram(53000, 53, Uint8Array.of(0, 1)),
      datagram(53, 53000, dnsResponseFixture(), true),
      datagram(53001, 53, Uint8Array.of(0, 1)),
      wrap(tcpFrame(client, server, 53000, 53, 1000, "", 0x02).subarray(34), 6),
    ];
    const capture = readHttpCapture(frames);
    const [combined] = capture.conversations;
    expect(capture.conversations).toHaveLength(3);
    expect(combined).toMatchObject({ protocol: "UDP", applicationProtocols: ["DNS"], packets: 3,
      bytes: frames.slice(0, 3).reduce((sum, frame) => sum + frame.length, 0),
    });
    expect(capture.packets.slice(0, 3).map(({ protocol, transportProtocol }) => [protocol, transportProtocol])).toEqual([
      ["DNS", "UDP"], [family === "IPv6" ? "UDPv6" : "UDP", "UDP"], ["DNS", "UDP"],
    ]);
    expect(filterPcapPackets(capture.packets, { ...emptyPacketFilters, conversation: combined }).map((packet) => packet.no)).toEqual([1, 2, 3]);
    expect(pcapPacketProtocolOptions(capture.packets)).toEqual({ transports: ["TCP", "UDP"], protocols: ["DNS"] });
    const udp = { ...emptyPacketFilters, transports: ["UDP" as const] };
    expect(filterPcapPackets(capture.packets, { ...udp, conversation: combined }).map((packet) => packet.no)).toEqual([1, 2, 3]);
    expect(filterPcapPackets(capture.packets, { ...udp, protocols: ["DNS"] }).map((packet) => packet.no)).toEqual([1, 3]);
    expect(filterPcapPackets(capture.packets, { ...udp, query: "udp" }).map((packet) => packet.no)).toEqual([1, 2, 3, 4]);
    const csv = pcapPacketsToCsv(filterPcapPackets(capture.packets, { ...udp, protocols: ["DNS"] })).split("\n");
    expect(csv[0]).toMatch(/transport_protocol,application_protocols$/);
    expect(csv.slice(1).map((line) => [line.split(",")[0], line.endsWith(",UDP,DNS")])).toEqual([["1", true], ["3", true]]);
    expect(pcapRelatedForConversation(capture, combined).dns.map((item) => item.packetNo)).toEqual([1, 3]);
    expect(pcapConversationsToCsv([combined]).split("\n")[1]).toMatch(/^UDP,.*?,3,.*?,DNS$/);
    expect(pcapReportText(capture)).toMatch(/UDP .* packets=3 bytes=.* applications=DNS/);
    const legacyPackets = capture.packets.map((packet) => packet.transportProtocol === "UDP" ? { ...packet, transportProtocol: undefined } : packet);
    expect(buildPcapConversations(legacyPackets, capture)[0]).toEqual(combined);
  });

  it("marks an unrelated file as unknown", () => {
    const result = parsePcap(new TextEncoder().encode("not a capture"), "sample.bin", 13, "");
    expect(result.format).toBe("Unknown");
    expect(result.packets).toEqual([]);
  });

  it("reassembles bidirectional TCP payloads and removes retransmitted overlap", () => {
    const client = [10, 0, 0, 2];
    const server = [93, 184, 216, 34];
    const first = "GET / HTTP/1.1\r\nHost: ex";
    const second = "ample.com\r\n\r\n";
    const bytes = classicPcap([
      tcpFrame(client, server, 51000, 80, 1000 + first.length, second),
      tcpFrame(client, server, 51000, 80, 1000, first),
      tcpFrame(client, server, 51000, 80, 1000 + first.length, second),
      tcpFrame(server, client, 80, 51000, 9000, "HTTP/1.1 200 OK\r\n\r\n")
    ]);
    const result = parsePcap(bytes, "http.pcap", bytes.length, "");

    expect(result.tcpStreams).toHaveLength(1);
    expect(result.conversations).toHaveLength(1);
    expect(result.conversations[0].protocol).toBe("TCP");
    expect(result.conversations[0].applicationProtocols).toEqual(["HTTP"]);
    expect(result.httpItems.some((item) => item.host === "example.com")).toBe(true);
    expect(result.httpItems.find((item) => item.role === "request")?.frameNumbers).toEqual([2, 1]);
    expect(filterPcapPackets(result.packets, { ...emptyPacketFilters, protocols: ["HTTP"] }).map((packet) => packet.no)).toEqual([1, 2, 4]);
    expect(streamText(result, "a-to-b")).toBe(first + second);
    expect(streamText(result, "b-to-a")).toBe("HTTP/1.1 200 OK\r\n\r\n");
    expect(result.tcpStreams[0].retransmittedBytes).toBe(second.length);
    expect(result.tcpStreams[0].gapBytesAtoB).toBe(0);
  });

  it("links split and pipelined TCP DNS messages to their original frames", () => {
    const query = frameDns(dnsQuestionFixture());
    const response = frameDns(dnsResponseFixture());
    const client = [192, 0, 2, 1];
    const server = [192, 0, 2, 53];
    const capture = readHttpCapture([
      tcpFrame(client, server, 54000, 53, 1000, query.subarray(0, 1)),
      tcpFrame(client, server, 54000, 53, 1001, Uint8Array.from([...query.subarray(1), ...query])),
      tcpFrame(server, client, 53, 54000, 2000, response),
    ]);
    expect(capture.dnsItems).toMatchObject([
      { packetNo: 1, endPacketNo: 2, transport: "TCP", role: "query", transactionId: 0x1234, name: "example.com" },
      { packetNo: 2, transport: "TCP", role: "query", transactionId: 0x1234 },
      { packetNo: 3, transport: "TCP", role: "response", responseCode: "NOERROR", answerCount: 1,
        answers: [{ type: "A", name: "example.com", value: "198.51.100.7", ttl: 60 }] },
    ]);
    expect(capture.summary?.dnsNames).toEqual(["example.com"]);
    expect(capture.summary?.serviceStats).toEqual([{
      protocol: "TCP", port: 53, packets: 3, bytes: capture.summary.totalCaptured,
      endpoints: ["192.0.2.53:53"], evidence: ["application"],
    }]);
    expect(capture.summary?.unattributedTransport).toEqual({ packets: 0, bytes: 0 });
    expect(capture.portStats.map((entry) => entry.port)).toEqual([54000, 53]);
    expect(capture.conversations[0].protocol).toBe("TCP");
    expect(pcapDnsToCsv(capture.dnsItems)).toContain("transport,role,transaction_id,response_code");
    expect(pcapDnsToCsv(capture.dnsItems)).toContain("198.51.100.7");
  });

  it("recognizes all source frames of a TCP DNS message without including interleaved packets", () => {
    const query = frameDns(dnsQuestionFixture());
    const client = [192, 0, 2, 1];
    const server = [192, 0, 2, 53];
    const capture = readHttpCapture([
      tcpFrame(client, server, 54000, 53, 1000, query.subarray(0, 5)),
      tcpFrame(client, server, 54001, 53, 2000, "unrelated"),
      tcpFrame(client, server, 54000, 53, 1005, query.subarray(5, 11)),
      tcpFrame(client, server, 54000, 53, 1011, query.subarray(11)),
      dnsPcapFixture().subarray(40),
    ]);
    expect(capture.dnsItems[0]).toMatchObject({ packetNo: 1, endPacketNo: 4, frameNumbers: [1, 3, 4] });
    const dnsTcp = { ...emptyPacketFilters, protocols: ["DNS"], transports: ["TCP" as const] };
    const visible = filterPcapPackets(capture.packets, dnsTcp);
    expect(visible.map((packet) => packet.no)).toEqual([1, 3, 4]);
    expect(locatePcapPacket(capture.packets, visible, capture.packets[3], dnsTcp)?.filters).toBe(dnsTcp);
    expect(locatePcapPacket(capture.packets, visible, capture.packets[4], dnsTcp)?.filters).toEqual({ ...dnsTcp, transports: [] });
    expect(locatePcapPacket(capture.packets, visible, capture.packets[1], dnsTcp)?.filters).toEqual({ ...dnsTcp, protocols: [] });
    const legacyPackets = capture.packets.map((packet) => ({ ...packet, applicationProtocols: undefined }));
    const legacyDns = capture.dnsItems.map((item) => ({ ...item, frameNumbers: undefined }));
    const restored = annotatePcapPacketApplications(legacyPackets, { dnsItems: legacyDns });
    expect(filterPcapPackets(restored, dnsTcp).map((packet) => packet.no)).toEqual([1, 4]);
  });

  it("uses the TCP opening to attribute a high service port and leaves unrelated midstream traffic unassigned", () => {
    const client = [192, 0, 2, 1];
    const server = [192, 0, 2, 2];
    const capture = readHttpCapture([
      tcpFrame(client, server, 10001, 55000, 1000, "", 0x02),
      tcpFrame(server, client, 55000, 10001, 2000, "", 0x12),
      tcpFrame(client, server, 10001, 55000, 1001, "unrecognized data"),
      tcpFrame(client, server, 443, 443, 3100, "midstream"),
    ]);
    const bytes = capture.packets[3].captured;
    expect(capture.summary?.serviceStats).toEqual([{
      protocol: "TCP", port: 55000, packets: 3, bytes: capture.summary.totalCaptured - bytes,
      endpoints: ["192.0.2.2:55000"], evidence: ["tcp-opening"],
    }]);
    expect(capture.summary?.unattributedTransport).toEqual({ packets: 1, bytes });
    expect(capture.portStats.find((row) => row.port === 443)).toMatchObject({ packets: 1, bytes, endpoints: ["192.0.2.1", "192.0.2.2"] });
    expect(pcapReportText(capture)).toMatch(/## Top Services\n- TCP\/55000[^\n]*\n- Service undetermined: 1 packet/);
  });

  it("keeps service roles separate when the same TCP endpoint pair opens a new connection", () => {
    const first = [192, 0, 2, 1];
    const second = [192, 0, 2, 2];
    const capture = readHttpCapture([
      tcpFrame(first, second, 55000, 44000, 1000, "midstream"),
      tcpFrame(second, first, 44000, 55000, 2000, "", 0x02),
      tcpFrame(first, second, 55000, 44000, 3000, "", 0x12),
    ]);
    expect(capture.tcpStreams).toHaveLength(2);
    expect(capture.summary?.serviceStats).toMatchObject([{ protocol: "TCP", port: 55000, packets: 2 }]);
    expect(capture.summary?.unattributedTransport).toEqual({ packets: 1, bytes: capture.packets[0].captured });
  });

  it("does not join DNS data across missing TCP bytes and still reads the other direction", () => {
    const query = frameDns(dnsQuestionFixture());
    const response = frameDns(dnsResponseFixture());
    const client = [192, 0, 2, 1];
    const server = [192, 0, 2, 53];
    const capture = readHttpCapture([
      tcpFrame(client, server, 54000, 53, 1000, query.subarray(0, 5)),
      tcpFrame(client, server, 54000, 53, 1006, query.subarray(6)),
      tcpFrame(server, client, 53, 54000, 2000, response),
    ]);
    expect(capture.dnsItems).toMatchObject([{ packetNo: 3, transport: "TCP", role: "response" }]);
    expect(capture.packets.slice(0, 2).map((packet) => packet.protocol)).toEqual(["TCP", "TCP"]);
    expect(capture.tcpStreams[0].gapBytesAtoB + capture.tcpStreams[0].gapBytesBtoA).toBe(1);
  });

  it("parses complete DNS messages and rejects incomplete resource records", () => {
    const response = dnsResponseFixture();
    expect(parseDnsMessage(response)).toMatchObject({ type: "A", role: "response", answerCount: 1 });
    expect(parseDnsMessage(response.subarray(0, -1))).toBeNull();
    const errorResponse = Uint8Array.of(0x12, 0x34, 0x83, 3, 0, 0, 0, 0, 0, 0, 0, 0);
    expect(parseDnsMessage(errorResponse)).toMatchObject({ role: "response", responseCode: "NXDOMAIN", truncated: true });
    expect(pcapDnsToCsv([{ packetNo: 1, timestamp: "--", source: "a", destination: "b", name: "example.com", type: "A" }]).split("\n")[0])
      .toBe("packet_no,timestamp,source,destination,name,type");
  });

  it("marks missing TCP sequence ranges without inserting fabricated bytes", () => {
    const bytes = classicPcap([
      tcpFrame([10, 0, 0, 3], [10, 0, 0, 4], 40000, 9000, 100, "abc"),
      tcpFrame([10, 0, 0, 3], [10, 0, 0, 4], 40000, 9000, 106, "def")
    ]);
    const result = parsePcap(bytes, "gap.pcap", bytes.length, "");

    expect(streamText(result, "a-to-b")).toBe("abcdef");
    expect(result.tcpStreams[0].gapBytesAtoB).toBe(3);
    expect(result.tcpStreams[0].segments[1].gapBefore).toBe(3);
    expect(result.tcpStreams[0].startSequenceAtoB).toBeUndefined();
    expect(result.tcpStreams[0].segments[0].streamOffset).toBe(0);
  });

  it("uses captured SYN and SYN-ACK sequences to locate each direction independently", () => {
    const capture = readHttpCapture([
      responsePacket(999, "", 0x02),
      responsePacket(999, "", 0x02),
      tcpFrame(httpClient, httpServer, 52000, 80, 8999, "", 0x12),
      responsePacket(1004, "BODY"),
      tcpFrame(httpClient, httpServer, 52000, 80, 9000, "ACK"),
      responsePacket(1011, "", 0x11),
    ]);
    expect(capture.tcpStreams).toMatchObject([{
      packetCount: 6, sequenceBoundsChecked: true, startSequenceAtoB: 1000, startSequenceBtoA: 9000,
      bytesAtoB: 4, bytesBtoA: 3, gapBytesAtoB: 7, gapBytesBtoA: 0, tailGapBytesAtoB: 3, finSequenceAtoB: 1011,
      segments: [
        { packetNo: 4, streamOffset: 4, gapBefore: 4, sequence: 1004 },
        { packetNo: 5, streamOffset: 0, gapBefore: 0, sequence: 9000 },
      ],
    }]);
    expect(streamText(capture, "a-to-b")).toBe("BODY");
    expect(streamText(capture, "b-to-a")).toBe("ACK");
    expect(persistablePcapInfo(capture).tcpStreams).toEqual(capture.tcpStreams);
    expect(serializablePcapInfo(capture).tcpStreams[0]).toMatchObject({ gapBytesAtoB: 7, tailGapBytesAtoB: 3 });
  });

  it("counts a sequence range bounded by captured SYN and FIN even when all payload is missing", () => {
    const capture = readHttpCapture([responsePacket(100, "", 0x02), responsePacket(105, "", 0x11)]);
    expect(capture.tcpStreams).toMatchObject([{
      payloadPacketCount: 0, bytesAtoB: 0, gapBytesAtoB: 4, tailGapBytesAtoB: 4, segments: [],
    }]);
    const finOnly = readHttpCapture([responsePacket(105, "", 0x11)]);
    expect(finOnly.tcpStreams).toMatchObject([{ gapBytesAtoB: 0, tailGapBytesAtoB: 0 }]);
  });

  it("fills a leading gap when an earlier segment arrives later across TCP sequence wraparound", () => {
    const capture = readHttpCapture([
      responsePacket(0xfffffffd, "A", 0x02),
      responsePacket(1, "DEF"),
      responsePacket(0, "C"),
      responsePacket(0xfffffffe, "ABCD"),
      responsePacket(4, "", 0x11),
    ]);
    expect(streamText(capture, "a-to-b")).toBe("ABCDEF");
    expect(capture.tcpStreams[0]).toMatchObject({
      startSequenceAtoB: 0xfffffffe, gapBytesAtoB: 0, tailGapBytesAtoB: 0, retransmittedBytes: 3,
    });
  });

  it("counts a known trailing gap for a capture that begins after the SYN", () => {
    const capture = readHttpCapture([responsePacket(1000, "ABCD"), responsePacket(1008, "", 0x11)]);
    expect(capture.tcpStreams[0].startSequenceAtoB).toBeUndefined();
    expect(capture.tcpStreams[0]).toMatchObject({ gapBytesAtoB: 4, tailGapBytesAtoB: 4 });
  });

  it("reconstructs searchable UTF-8 and CRLF across reordered packets and interleaved directions", () => {
    const encoded = new TextEncoder().encode("İ\r\n调查记录📄[OK]");
    const stream = readHttpCapture([
      responsePacket(1000, encoded.slice(0, 3)),
      responsePacket(1009, encoded.slice(9)),
      tcpFrame(httpClient, httpServer, 52000, 80, 4100, "reply"),
      responsePacket(1003, encoded.slice(3, 9)),
    ]).tcpStreams[0];
    const preview = buildStreamPreview(stream, "both", "text", copy.en);
    expect(preview.text).toContain("İ\n调查记录📄[OK]");
    expect(preview.text).toContain("reply");
    expect(preview.text).toContain("#1 → #2");
    expect(preview.text).not.toContain("\ufffd");
    for (const [query, expected] of [["调查记录📄", "调查记录📄"], ["[ok]", "[OK]"], ["reply", "reply"]]) {
      const ranges = findStreamMatches(preview, query);
      expect(ranges.map(({ start, end }) => preview.text.slice(start, end))).toEqual([expected]);
    }
    expect(findStreamMatches(preview, "192.0.2.1")).toEqual([]);
    expect(findStreamMatches(preview, "[")).toHaveLength(1);

    const hex = buildStreamPreview(stream, "both", "hex", copy.en);
    const order = [...hex.text.matchAll(/ \| #(\d+) \| /g)].map((match) => Number(match[1]));
    expect(order).toEqual([1, 2, 3, 4]);
    expect(hex.text).toContain("00000009");
    expect(hex.text).toContain("00000003");
  });

  it("does not decode or match across missing data or different TCP directions", () => {
    const encoded = new TextEncoder().encode("调");
    const stream = readHttpCapture([
      responsePacket(1000, Uint8Array.of(65, encoded[0])),
      responsePacket(1007, Uint8Array.of(encoded[1], encoded[2], 66)),
      tcpFrame(httpClient, httpServer, 52000, 80, 4100, "C"),
      responsePacket(1013, "", 0x11),
    ]).tcpStreams[0];
    const preview = buildStreamPreview(stream, "both", "text", copy.en);
    expect(preview.text).toContain("Capture gaps · 5 Bytes");
    expect(preview.text).toContain("Gap before FIN · 3 Bytes");
    expect(preview.text).toContain("\ufffd");
    expect(findStreamMatches(preview, "调")).toEqual([]);
    expect(findStreamMatches(preview, "BC")).toEqual([]);
  });

  it("keeps both directions in a bounded preview and omits UTF-8 cut by the limit", () => {
    const stream = readHttpCapture([
      responsePacket(1000, "AT📄END"),
      tcpFrame(httpClient, httpServer, 52000, 80, 4000, "yes"),
    ]).tcpStreams[0];
    const preview = buildStreamPreview(stream, "both", "text", copy.en, 8);
    expect(preview.text).toContain("AT");
    expect(preview.text).toContain("yes");
    expect(preview.text).toContain("Preview byte limit · 8 B");
    expect(preview.text).not.toContain("END");
    expect(preview.text).not.toContain("\ufffd");
    expect(buildStreamPreview(stream, "b-to-a", "text", copy.en, 3).text).not.toContain("Preview byte limit");
  });

  it("selects from filtered TCP rows and clears the selection when no rows match", () => {
    const streams = readHttpCapture([
      tcpFrame([192, 0, 2, 1], [192, 0, 2, 10], 80, 61000, 1000, "first visible conversation"),
      tcpFrame([192, 0, 2, 1], [192, 0, 2, 20], 80, 62000, 1000, "unrelated"),
    ]).tcpStreams;
    const original = streams[0];
    const included = filterTcpStreams(streams, "  62000  192.0.2.1:80  ");
    const filtered = tcpStreamPage(included, original.key, null);
    expect(filtered.rows).toEqual([streams[1]]);
    expect(filtered.selected).toBe(streams[1]);
    expect(tcpStreamPage(filterTcpStreams(streams, "620000"), original.key, null)).toMatchObject({ rows: [], selected: undefined });
    expect(tcpStreamPage(filterTcpStreams(streams, ""), original.key, null).selected).toBe(original);
  });

  it("opens a selected TCP stream on its page and keeps manual page selection within visible rows", () => {
    const streams = readHttpCapture(Array.from({ length: 102 }, (_, index) =>
      tcpFrame(httpServer, httpClient, 80, 52000 + index, 1000, "data"))).tcpStreams;
    const last = streams.at(-1)!;
    const followed = tcpStreamPage(streams, last.key, null);
    expect(followed).toMatchObject({ first: 100, page: 2, lastPage: 2, selected: last });
    expect(followed.rows).toHaveLength(2);
    const previous = tcpStreamPage(streams, last.key, 1);
    expect(previous.rows).toHaveLength(50);
    expect(previous.selected).toBe(streams[50]);
    expect(tcpStreamPage(filterTcpStreams(streams, "52000"), last.key, 2)).toMatchObject({ page: 0, selected: streams[0] });
  });

  it("locates a source frame by its position in the current sort order", () => {
    const fixture = dnsPcapFixture();
    const [packet] = parsePcap(fixture, "dns.pcap", fixture.length, "").packets;
    const captured = Array.from({ length: 301 }, (_, index) => ({ ...packet, no: index + 1, captured: index + 64 }));
    const target = captured[300];
    const byNumber = sortPcapPackets(captured, "no");
    const bySize = sortPcapPackets(captured, "size");
    expect(locatePcapPacket(byNumber, byNumber, target, emptyPacketFilters)).toEqual({ page: 1, filters: emptyPacketFilters });
    expect(locatePcapPacket(bySize, bySize, target, emptyPacketFilters)).toEqual({ page: 0, filters: emptyPacketFilters });
    expect(captured[0].no).toBe(1);
  });

  it("removes conflicting packet filters individually when following a frame", () => {
    const fixture = dnsPcapFixture();
    const capture = parsePcap(fixture, "dns.pcap", fixture.length, "");
    const [packet] = capture.packets;
    const [conversation] = capture.conversations;
    const target = { ...packet, no: 301 };
    const packets = [target];
    const filters = { query: "missing", protocols: ["DNS", "TCP"], conversation, endpoint: "8.8.8.8:53" };
    expect(filterPcapPackets(packets, filters)).toEqual([]);
    expect(locatePcapPacket(packets, [], target, filters)).toEqual({
      page: 0, filters: { query: "", protocols: filters.protocols, conversation, endpoint: "8.8.8.8:53" },
    });
    const incompatible = { query: "example.com", protocols: ["TCP"], conversation: { ...conversation, protocol: "TCP" }, endpoint: "8.8.8.8:5353" };
    expect(locatePcapPacket(packets, [], target, incompatible)).toEqual({
      page: 0, filters: { query: "example.com", protocols: [], conversation: null, endpoint: null },
    });
    expect(locatePcapPacket([], [], target, filters)).toBeNull();
  });

  it("filters by an exact host or socket in both packet directions", () => {
    const fixture = dnsPcapFixture();
    const [request] = parsePcap(fixture, "dns.pcap", fixture.length, "").packets;
    const response = { ...request, no: 2, source: request.destination, destination: request.source,
      sourcePort: request.destinationPort, destinationPort: request.sourcePort };
    const differentPort = { ...request, no: 3, destinationPort: 5353 };
    const packets = [request, response, differentPort];
    expect(filterPcapPackets(packets, { ...emptyPacketFilters, endpoint: "8.8.8.8:53" })).toEqual([request, response]);
    expect(filterPcapPackets(packets, { ...emptyPacketFilters, endpoint: "8.8.8.8" })).toEqual(packets);
    expect(filterPcapPackets(packets, { ...emptyPacketFilters, endpoint: "8.8.8" })).toEqual([]);
    const outgoing = { ...emptyPacketFilters, endpoint: "8.8.8.8:53", endpointDirection: "source" as const };
    expect(filterPcapPackets(packets, outgoing)).toEqual([response]);
    expect(filterPcapPackets(packets, { ...outgoing, endpointDirection: "destination" })).toEqual([request]);
    expect(filterPcapPackets(packets, { ...outgoing, endpoint: "8.8.8.8", endpointDirection: "destination" })).toEqual([request, differentPort]);
    expect(locatePcapPacket(packets, [response], request, outgoing)?.filters).toMatchObject({
      endpoint: "8.8.8.8:53", endpointDirection: undefined,
    });
    expect(locatePcapPacket(packets, [response], differentPort, outgoing)?.filters).toMatchObject({
      endpoint: null, endpointDirection: undefined,
    });
  });

  it("keeps IPv6 address hextets separate from ports and identifies IPv6 local addresses", () => {
    for (const last of ["21", "23", "80", "445", "1234"]) {
      const address = `fe80::${last}`;
      expect(parseNetworkEndpoint(address)).toEqual({ host: address, port: null });
      expect(pcapHostOnly(address)).toBe(address);
      expect(pcapEndpointRisk(address)).toEqual([]);
    }
    expect(parseNetworkEndpoint("[fe80::80]:65536").port).toBeNull();
    expect(parseNetworkEndpoint("[fe80::80]:65535")).toEqual({ host: "fe80::80", port: 65535 });
    expect(pcapEndpointRisk("[fd00::80]:80")).toEqual(["cleartext web"]);
    expect(pcapEndpointRisk("2001:db8::80")).toEqual([]);
    expect(pcapEndpointRisk("ff02::1")).toEqual([]);
    expect(pcapEndpointRisk("2606:4700::1111")).toEqual(["public endpoint"]);
    expect(normalizeIpv6Host("::ffff:192.168.1.2")).toBe("::ffff:c0a8:102");
    expect(isPrivateHost("[::FFFF:192.168.1.2]")).toBe(true);
    expect(isPrivateHost("[FC00::1]")).toBe(true);
    expect(isPrivateHost("FE90:0000:0000:0000:0000:0000:0000:1")).toBe(true);
    expect(isPrivateHost("fe80::a::b")).toBe(false);
  });

  it("classifies valid IPv4 unicast addresses and handles special-use prefix boundaries", () => {
    for (const address of [
      "0.0.0.0", "0.255.255.255", "10.0.0.1", "100.64.0.0", "100.127.255.255", "127.1.2.3", "169.254.1.1",
      "172.31.255.255", "192.0.0.8", "192.0.0.11", "192.0.2.1", "192.88.99.1", "192.88.99.2", "192.168.1.1",
      "198.18.0.0", "198.19.255.255", "198.51.100.7", "203.0.113.8", "224.0.0.1", "239.255.255.255",
      "240.0.0.0", "255.255.255.255", "10.0.0.300", "8.8.8.256", "8.8.8.08", "8.8.8.8\n",
    ]) expect(pcapEndpointRisk(address), address).toEqual([]);
    for (const address of [
      "1.0.0.0", "8.8.8.8", "100.63.255.255", "100.128.0.0", "172.32.0.0", "192.0.0.9", "192.0.0.10",
      "192.0.3.0", "192.31.196.1", "192.52.193.1", "192.175.48.1", "198.17.255.255", "198.20.0.0", "223.255.255.255",
    ]) expect(pcapEndpointRisk(address), address).toEqual(["public endpoint"]);
    expect(pcapEndpointRisk("192.0.2.1:80")).toEqual(["cleartext web"]);
    expect(pcapEndpointRisk("8.8.8.8:80")).toEqual(["public endpoint", "cleartext web"]);
    expect(isPrivateHost("10.0.0.300")).toBe(false);
    expect(isPrivateHost("10..0.1")).toBe(false);
    expect(isPrivateHost("10.0.0.1")).toBe(true);
  });

  it("agrees on public IPv4 notes in parsed statistics, restored workspaces, CSV and reports", () => {
    const source = [10, 0, 0, 1];
    const destinations = [[192, 0, 2, 1], [224, 0, 0, 1], [8, 8, 8, 8]];
    const capture = readHttpCapture(destinations.flatMap((destination, index) => [
      tcpFrame(source, destination, 54000 + index, 5000, 1000, "", 0x02),
      tcpFrame(destination, source, 5000, 54000 + index, 2000, "", 0x12),
    ]));
    const legacy = persistablePcapInfo(capture);
    legacy.endpoints = legacy.endpoints.map((item) => ({ ...item, risk: ["public endpoint"] }));
    legacy.conversations = legacy.conversations.map((item) => ({ ...item, risk: ["public endpoint"] }));
    for (const result of [capture, restorePcapWorkspace(legacy)]) {
      expect(result.endpoints.filter((item) => item.risk.includes("public endpoint")).map((item) => item.endpoint)).toEqual(["8.8.8.8"]);
      expect(result.conversations.filter((item) => item.risk.includes("public endpoint")).map((item) => item.endpointA)).toEqual(["10.0.0.1:54002"]);
      expect(result.events.filter((event) => event.detail.includes("public endpoint")).map((event) => event.flow)).toEqual(["10.0.0.1:54002 <-> 8.8.8.8:5000"]);
      expect(pcapEndpointsToCsv(result.endpoints).split("\n").filter((line) => line.includes("public endpoint"))).toEqual([expect.stringMatching(/^8\.8\.8\.8,/)]);
      const reportNotes = pcapReportText(result).split("\n").filter((line) => line.includes("public endpoint"));
      expect(reportNotes.length).toBeGreaterThan(0);
      expect(reportNotes.every((line) => line.includes("8.8.8.8"))).toBe(true);
      expect(pcapConversationsToCsv(result.conversations)).toBe(pcapConversationsToCsv(capture.conversations));
    }
  });

  it.each([
    [[0x2001, 0xdb8, 0, 0, 1, 0, 0, 0], "2001:db8:0:0:1::"],
    [[0x2001, 0xdb8, 0, 0, 1, 0, 0, 1], "2001:db8::1:0:0:1"],
    [[0x2001, 0xdb8, 0, 0xab, 1, 2, 3, 4], "2001:db8:0:ab:1:2:3:4"],
    [[0, 0, 0, 0, 0, 0, 0, 0], "::"],
    [[0, 0, 0, 0, 0, 0, 0, 1], "::1"],
    [[0, 0, 0, 0, 0, 0xffff, 0xc0a8, 0x0102], "::ffff:c0a8:102"],
  ] as const)("formats IPv6 consistently from an unaligned byte view and DNS AAAA data", (words, expected) => {
    const bytes = new Uint8Array(20);
    const view = new DataView(bytes.buffer, 1, 18);
    words.forEach((word, index) => view.setUint16(1 + index * 2, word));
    expect(readIpv6Address(view, 1)).toBe(expected);
    expect(parseDnsMessage(dnsAaaaResponseFixture([...words]))?.answers[0].value).toBe(expected);
  });

  it("restores IPv6 displays and exports while preserving frame offsets and stream direction", () => {
    const legacyHost = "2001:db8::1:0:0:0";
    const canonical = "2001:db8:0:0:1::";
    const peer = "2001:db8:0:3:2:1:1:1";
    const ipv6 = [0x2001, 0xdb8, 0, 0, 1, 0, 0, 0];
    const peerWords = [0x2001, 0xdb8, 0, 3, 2, 1, 1, 1];
    const payload = dnsAaaaResponseFixture(ipv6);
    const datagram = new Uint8Array(8 + payload.length);
    const datagramView = new DataView(datagram.buffer);
    datagramView.setUint16(0, 53);
    datagramView.setUint16(2, 53000);
    datagramView.setUint16(4, datagram.length);
    datagram.set(payload, 8);
    const transport = tcpFrame([192, 0, 2, 1], [192, 0, 2, 2], 54000, 80, 1000, `GET / HTTP/1.1\r\nHost: [${legacyHost}]\r\n\r\n`);
    const tcp = ipv6Frame(ipv6, peerWords, 6, transport.subarray(34));
    const parsed = readHttpCapture([tcp, ipv6Frame(peerWords, ipv6, 17, datagram)]);
    const packetField = decodePacketFrame(tcp, 1).find((layer) => layer.en === "IPv6")?.fields.find((field) => field.en === "Source address");
    expect(packetField).toMatchObject({ value: canonical, offset: 22, length: 16 });
    expect(parsed.packets[0].source).toBe(canonical);
    expect(parsed.dnsItems[0].answers?.[0].value).toBe(canonical);

    const snapshot = persistablePcapInfo(parsed);
    const storedKey = `TCP|[${peer}]:80|[${legacyHost}]:54000|0`;
    const [first, second] = snapshot.packets;
    const [oldStream] = snapshot.tcpStreams;
    const legacy = {
      ...snapshot,
      packets: [
        { ...first, source: legacyHost, flow: `[${legacyHost}]:54000 -> [${peer}]:80`, tcpStreamKey: storedKey },
        { ...second, destination: legacyHost, flow: `[${peer}]:53 -> [${legacyHost}]:53000` },
      ],
      tcpStreams: [{ ...oldStream, key: storedKey, endpointA: `[${peer}]:80`, endpointB: `[${legacyHost}]:54000`,
        segments: oldStream.segments.map((segment) => ({ ...segment, direction: "b-to-a" as const })),
      }],
      httpItems: snapshot.httpItems.map((item) => ({ ...item, source: `[${legacyHost}]:54000`, streamKey: storedKey })),
      dnsItems: snapshot.dnsItems.map((item) => ({ ...item, destination: `[${legacyHost}]:53000`,
        answers: item.answers?.map((answer) => ({ ...answer, value: "2001:db8:0:0:1:0:0:0" })),
      })),
    };
    const restored = restorePcapWorkspace(legacy);
    expect(restored.packets[0]).toMatchObject({ source: canonical, frameOffset: first.frameOffset, tcpStreamKey: storedKey,
      flow: `[${canonical}]:54000 -> [${peer}]:80`,
    });
    expect(restored.tcpStreams[0]).toMatchObject({ key: storedKey, endpointA: `[${peer}]:80`, endpointB: `[${canonical}]:54000` });
    expect(restored.tcpStreams[0].segments).toBe(legacy.tcpStreams[0].segments);
    expect(restored.httpItems[0]).toMatchObject({ source: `[${canonical}]:54000`, streamKey: storedKey, host: `[${legacyHost}]` });
    expect(restored.dnsItems[0]).toMatchObject({ destination: `[${canonical}]:53000`, answers: [{ value: canonical }] });
    const tcpConversation = restored.conversations.find((conversation) => conversation.key === storedKey)!;
    expect(pcapConversationPacketMatch(tcpConversation, restored.packets[0])).toBe(true);
    expect(pcapPacketsToCsv(restored.packets)).toContain(`[${canonical}]:54000`);
    expect(pcapDnsToCsv(restored.dnsItems)).toContain(canonical);
    expect(legacy.packets[0].source).toBe(legacyHost);
  });

  it("matches expanded IPv6 searches and keeps socket filters exact across IPv6 flows", () => {
    const client = [0xfe80, 0, 0, 0, 0, 0, 0, 0x1234];
    const server = [0xfd00, 0, 0, 0, 0, 0, 0, 0x80];
    const source = [192, 0, 2, 1];
    const target = [192, 0, 2, 2];
    const capture = readHttpCapture([
      ipv6Frame(client, server, 58, Uint8Array.of(128, 0, 0, 0, 0, 0, 0, 1)),
      ipv6Frame(client, server, 6, tcpFrame(source, target, 53000, 80, 1000, "data").subarray(34)),
      ipv6Frame(server, client, 6, tcpFrame(target, source, 80, 53000, 2000, "reply").subarray(34)),
      ipv6Frame(client, server, 6, tcpFrame(source, target, 53001, 8080, 3000, "different service").subarray(34)),
    ]);
    const [icmp, request, reply, other] = capture.packets;
    const expanded = "FD00:0000:0000:0000:0000:0000:0000:0080";
    expect(icmp).toMatchObject({ source: "fe80::1234", destination: "fd00::80", sourcePort: null, destinationPort: null });
    expect(capture.conversations.find((item) => item.protocol === "ICMPv6")?.risk).toEqual(["single-packet conversation"]);
    expect(filterPcapPackets(capture.packets, { ...emptyPacketFilters, endpoint: expanded })).toEqual(capture.packets);
    expect(filterPcapPackets(capture.packets, { ...emptyPacketFilters, endpoint: `[${expanded}]:80` })).toEqual([request, reply]);
    expect(filterPcapPackets(capture.packets, { ...emptyPacketFilters, query: `[${expanded}]:8080` })).toEqual([other]);
    expect(filterPcapPackets(capture.packets, { ...emptyPacketFilters, query: "fd00::8" })).toEqual([]);
    expect(filterTcpStreams(capture.tcpStreams, `[${expanded}]:80`).map((stream) => stream.key)).toEqual([request.tcpStreamKey]);
    expect(filterTcpStreams(capture.tcpStreams, `${expanded} 53001`).map((stream) => stream.key)).toEqual([other.tcpStreamKey]);
  });

  it("links HTTP records and files to their source flow even when separate conversations share both hosts", () => {
    const client = [0xfe80, 0, 0, 0, 0, 0, 0, 0x1234];
    const server = [0xfd00, 0, 0, 0, 0, 0, 0, 0x80];
    const v4A = [192, 0, 2, 1];
    const v4B = [192, 0, 2, 2];
    const capture = readHttpCapture([53000, 53001].flatMap((port) => [
      ipv6Frame(client, server, 6, tcpFrame(v4A, v4B, port, 80, 1000, `GET /${port} HTTP/1.1\r\nHost: example.test\r\n\r\n`).subarray(34)),
      ipv6Frame(server, client, 6, tcpFrame(v4B, v4A, 80, port, 2000, attachment("Content-Length: 1", "x", `${port}.bin`)).subarray(34)),
    ]));
    const selected = capture.conversations.find((item) => item.endpointA.includes(":53000") || item.endpointB.includes(":53000"))!;
    expect([...pcapConversationHostSet(selected)]).toEqual(expect.arrayContaining(["fd00::80", "fe80::1234", "[fd00::80]:80", "[fe80::1234]:53000"]));
    const related = pcapRelatedForConversation(capture, selected);
    expect(related.http.map((item) => item.packetNo)).toEqual([1, 2]);
    expect(related.files.map((item) => item.filename)).toEqual(["53000.bin"]);
    expect(capture.httpItems.map((item) => item.packetNo)).toEqual([1, 2, 3, 4]);
  });

  it("does not calculate payload hashes during display serialization", () => {
    const result = parsePcap(dnsPcapFixture(), "dns.pcap", 1, "");
    const serializable = serializablePcapInfo(result) as { packets: Array<{ payloadBytes: { size: number; sha256?: string } }> };
    expect(serializable.packets[0].payloadBytes).toEqual(expect.objectContaining({ size: expect.any(Number) }));
    expect(serializable.packets[0].payloadBytes).not.toHaveProperty("sha256");
  });

  it("keeps protocol and stream results when display packets omit retained payload bytes", () => {
    const capture = classicPcap([
      tcpFrame([10, 0, 0, 5], [10, 0, 0, 6], 41000, 9000, 100, "payload")
    ]);
    const display = parsePcap(capture, "display.pcap", capture.byteLength, "", false);
    expect(display.packets[0]).toMatchObject({ payloadPreview: "payload", frameOffset: 40 });
    expect(display.packets[0].payloadBytes.byteLength).toBe(0);
    expect(streamText(display, "a-to-b")).toBe("payload");
  });

  it("does not duplicate packet payload bytes in a persisted workspace", () => {
    const result = parsePcap(dnsPcapFixture(), "dns.pcap", 1, "");
    const persisted = persistablePcapInfo(result);
    expect(persisted.packets[0].payloadBytes).toHaveLength(0);
    expect(persisted.packets[0].payloadPreview).toBe(result.packets[0].payloadPreview);
  });

  it("bounds raw stream and extracted-file bytes in a persisted workspace", () => {
    const source = parsePcap(classicPcap([
      tcpFrame([10, 0, 0, 5], [10, 0, 0, 6], 41000, 9000, 100, "payload")
    ]), "large.pcap", 1, "");
    const largeBytes = new Uint8Array(9 * 1024 * 1024);
    const result = {
      ...source,
      extractedFiles: [{
        packetNo: 1,
        timestamp: "2026-07-15T00:00:00.000Z",
        source: "10.0.0.5:41000",
        destination: "10.0.0.6:9000",
        host: "example.test",
        path: "/large.bin",
        contentType: "application/octet-stream",
        filename: "large.bin",
        size: largeBytes.byteLength,
        sha256: "",
        signature: "Binary",
        preview: "",
        risk: [],
        bytes: largeBytes
      }],
      tcpStreams: source.tcpStreams.map((stream) => ({
        ...stream,
        segments: stream.segments.map((segment) => ({ ...segment, bytes: largeBytes }))
      }))
    };
    const persisted = persistablePcapInfo(result);

    expect(persisted.streamBytesLimited).toBe(true);
    expect(persisted.extractedBytesLimited).toBe(true);
    expect(persisted.tcpStreams[0].segments[0].bytes).toHaveLength(0);
    expect(persisted.extractedFiles[0].bytes).toHaveLength(0);
  });

  it("handles TCP sequence wraparound", () => {
    const bytes = classicPcap([
      tcpFrame([192, 168, 1, 2], [192, 168, 1, 3], 4444, 5555, 0xfffffffc, "ABCD"),
      tcpFrame([192, 168, 1, 2], [192, 168, 1, 3], 4444, 5555, 0, "EFG")
    ]);
    const result = parsePcap(bytes, "wrap.pcap", bytes.length, "");

    expect(streamText(result, "a-to-b")).toBe("ABCDEFG");
    expect(result.tcpStreams[0].gapBytesAtoB).toBe(0);
  });

  it("extracts a file body whose HTTP response spans TCP packets", () => {
    const client = [10, 0, 0, 8];
    const server = [10, 0, 0, 9];
    const body = Uint8Array.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10]);
    const header = new TextEncoder().encode(`HTTP/1.1 200 OK\r\nContent-Type: image/png\r\nContent-Length: ${body.length}\r\nContent-Disposition: attachment; filename="capture.png"\r\n\r\n`);
    const response = new Uint8Array(header.length + body.length);
    response.set(header);
    response.set(body, header.length);
    const split = header.length + 4;
    const bytes = classicPcap([
      tcpFrame(client, server, 52000, 8080, 200, "GET /capture.png HTTP/1.1\r\nHost: local.test\r\n\r\n"),
      tcpFrame(server, client, 8080, 52000, 800, response.slice(0, split)),
      tcpFrame(server, client, 8080, 52000, 800 + split, response.slice(split))
    ]);
    const result = parsePcap(bytes, "download.pcap", bytes.length, "");

    expect(result.httpItems.some((item) => item.bodySize === body.length)).toBe(true);
    expect(result.extractedFiles).toHaveLength(1);
    expect(result.extractedFiles[0]).toMatchObject({ filename: "capture.png", signature: "PNG image", size: body.length });
    expect(Array.from(result.extractedFiles[0].bytes)).toEqual(Array.from(body));
  });

  it("retains the observed length of an incomplete HTTP body without exporting it", () => {
    const header = "Content-Length: 96";
    const partial = readHttpCapture([responsePacket(1000, attachment(header, ".".repeat(32)))]);
    expect(partial.httpItems).toMatchObject([{ bodySize: 32, expectedBodySize: 96, bodyState: "partial" }]);
    expect(partial.extractedFiles).toEqual([]);
    expect(pcapHttpToCsv(partial.httpItems).split("\n")[0]).toContain("body_size,body_state,expected_body_size");
    const complete = readHttpCapture([responsePacket(1000, attachment(header, ".".repeat(96), "100% report.bin"))]);
    expect(complete.httpItems).toMatchObject([{ bodySize: 96, expectedBodySize: 96, bodyState: "complete" }]);
    expect(complete.extractedFiles).toMatchObject([{ size: 96, filename: "100% report.bin", framing: "content-length" }]);
    expect(new TextDecoder().decode(complete.extractedFiles[0].bytes)).toBe(".".repeat(96));
  });

  it("exports a complete response in a later TCP range with its original packet number", () => {
    const partial = attachment("Content-Length: 96", ".".repeat(32));
    const complete = attachment("Content-Length: 24", "C".repeat(24), "second.bin");
    const next = 1000 + partial.length + 64;
    const result = readHttpCapture([
      responsePacket(1000, partial),
      responsePacket(next, complete.slice(0, 51)),
      responsePacket(next + 51, complete.slice(51)),
    ]);
    expect(result.tcpStreams[0].gapBytesAtoB).toBe(64);
    expect(result.httpItems).toMatchObject([{ packetNo: 1, bodyState: "partial" }, { packetNo: 2, bodyState: "complete" }]);
    expect(result.extractedFiles).toMatchObject([{ packetNo: 2, filename: "second.bin", size: 24 }]);
    expect(new TextDecoder().decode(result.extractedFiles[0].bytes)).toBe("C".repeat(24));
  });

  it("requires a chunk terminator and keeps a following response independently framed", () => {
    const first = attachment("Transfer-Encoding: chunked", `14\r\n${"A".repeat(20)}\r\n0\r\n`, "first.bin");
    const incomplete = readHttpCapture([responsePacket(1000, first)]);
    expect(incomplete.httpItems).toMatchObject([{ bodySize: 20, bodyState: "partial" }]);
    expect(incomplete.extractedFiles).toEqual([]);
    const next = attachment("Content-Length: 24", "B".repeat(24), "next.bin");
    const complete = readHttpCapture([responsePacket(1000, `${first}\r\n${next}`)]);
    expect(complete.httpItems).toMatchObject([{ bodySize: 20, bodyState: "complete" }, { bodySize: 24, bodyState: "complete" }]);
    expect(complete.extractedFiles).toMatchObject([
      { size: 20, filename: "first.bin", framing: "chunked" }, { size: 24, filename: "next.bin", framing: "content-length" },
    ]);
    expect(complete.extractedFiles.map((entry) => new TextDecoder().decode(entry.bytes))).toEqual(["A".repeat(20), "B".repeat(24)]);
    const withTrailer = readHttpCapture([responsePacket(1000, `${first}X-Report: complete\r\n\r\n${next}`)]);
    expect(withTrailer.extractedFiles).toMatchObject([{ filename: "first.bin" }, { filename: "next.bin" }]);
    const missingBlankLine = readHttpCapture([responsePacket(1000, first + next)]);
    expect(missingBlankLine.httpItems).toMatchObject([{ bodyState: "unverified" }]);
    expect(missingBlankLine.extractedFiles).toEqual([]);
  });

  it("handles a captured HEAD response before a GET response on the same connection", () => {
    const requests = "HEAD /probe.bin HTTP/1.1\r\nHost: test.example\r\n\r\nGET /real.bin HTTP/1.1\r\nHost: test.example\r\n\r\n";
    const head = attachment("Content-Length: 96", "", "probe.bin");
    const get = attachment("Content-Length: 4", "ABCD", "real.bin");
    const result = readHttpCapture([
      tcpFrame(httpClient, httpServer, 52000, 80, 1000, requests),
      responsePacket(5000, head + get),
      responsePacket(5000 + head.length + get.length + 5, "", 0x11),
    ]);
    expect(result.tcpStreams[0].tailGapBytesAtoB).toBe(5);
    expect(result.httpItems.filter((item) => item.role === "response")).toMatchObject([
      { path: "/probe.bin", bodyState: "complete", bodySize: 0 }, { path: "/real.bin", bodyState: "complete", bodySize: 4 },
    ]);
    expect(result.extractedFiles).toMatchObject([{ filename: "real.bin", size: 4 }]);
  });

  it("requires an observed matching FIN for a response framed by connection close", () => {
    const message = attachment("Connection: close", "C".repeat(24));
    const response = responsePacket(1000, message);
    const absent = readHttpCapture([response]);
    expect(absent.httpItems).toMatchObject([{ bodySize: 24, bodyState: "unverified" }]);
    expect(absent.extractedFiles).toEqual([]);
    const mismatched = readHttpCapture([response, responsePacket(1000 + message.length + 20, "", 0x11)]);
    expect(mismatched.extractedFiles).toEqual([]);
    const clipped = responsePacket(1000, message, 0x19).subarray(0, response.length - 4);
    expect(readHttpCapture([clipped]).extractedFiles).toEqual([]);
    const exact = readHttpCapture([response, responsePacket(1000 + message.length, "", 0x11)]);
    expect(exact.httpItems).toMatchObject([{ bodySize: 24, bodyState: "complete" }]);
    expect(exact.extractedFiles).toMatchObject([{ size: 24, framing: "connection-close" }]);
  });

  it("keeps reused TCP four-tuples as separate connection instances", () => {
    const source = [10, 10, 0, 1];
    const destination = [10, 10, 0, 2];
    const bytes = classicPcap([
      tcpFrame(source, destination, 53000, 443, 100, "", 0x02),
      tcpFrame(source, destination, 53000, 443, 101, "first"),
      tcpFrame(source, destination, 53000, 443, 106, "", 0x11),
      tcpFrame(source, destination, 53000, 443, 500, "", 0x02),
      tcpFrame(source, destination, 53000, 443, 501, "second")
    ]);
    const result = parsePcap(bytes, "port-reuse.pcap", bytes.length, "");
    const texts = result.tcpStreams.map((stream) => new TextDecoder().decode(Uint8Array.from(stream.segments.flatMap((segment) => Array.from(segment.bytes)))));

    expect(result.tcpStreams).toHaveLength(2);
    expect(result.conversations).toHaveLength(2);
    expect(result.conversations.map((conversation) => result.packets.filter((packet) =>
      pcapConversationPacketMatch(conversation, packet)).map(({ no }) => no))).toEqual([[1, 2, 3], [4, 5]]);
    expect(new Set(result.tcpStreams.map((stream) => stream.key)).size).toBe(2);
    expect(texts.sort()).toEqual(["first", "second"]);
  });

  it("does not claim hashes that were not calculated", () => {
    const bytes = classicPcap([]);
    const result = parsePcap(bytes, "empty.pcap", bytes.length, "");

    expect(pcapReportText(result)).not.toContain("SHA256:");
    expect(pcapExtractedFilesToCsv([])).toBe("packet_no,timestamp,source,destination,host,path,filename,content_type,size,signature,risk,preview");
    expect(pcapHttpToCsv([])).toBe("packet_no,timestamp,source,destination,method,host,path,line,user_agent,content_type,body_size,risk");

    const extracted = pcapExtractedFilesToCsv([{
      packetNo: 1,
      timestamp: "2026-07-08T00:00:00.000Z",
      source: "10.0.0.1:1",
      destination: "10.0.0.2:2",
      host: "example.org",
      path: "/sample.bin",
      contentType: "application/octet-stream",
      filename: "sample.bin",
      size: 4,
      sha256: "abc123",
      signature: "Binary",
      preview: "",
      risk: [],
      bytes: new Uint8Array([1, 2, 3, 4])
    }]);
    expect(extracted.split("\n", 1)[0]).toContain("sha256");
  });
});
