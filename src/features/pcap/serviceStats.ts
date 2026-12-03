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

import type { PcapDnsItem, PcapHttpItem, PcapPacket, PcapServiceStat, PcapTlsHandshake } from "../../models";
import { networkEndpoint } from "./endpoint";
import { pcapPacketTransport } from "./packetProtocols";

export type ServiceEvidence = {
  dnsItems?: readonly PcapDnsItem[];
  httpItems?: readonly PcapHttpItem[];
  tlsItems?: readonly PcapTlsHandshake[];
};

type Transport = PcapServiceStat["protocol"];
type Evidence = PcapServiceStat["evidence"][number];
type Socket = { address: string; port: number };
type PacketFlow = { key: string; protocol: Transport; source: Socket; destination: Socket };
type Target = { socket: Socket; evidence: Set<Evidence> };

function packetFlow(packet: PcapPacket): PacketFlow | undefined {
  const protocol = pcapPacketTransport(packet);
  const { sourcePort, destinationPort } = packet;
  if (!protocol || sourcePort == null || destinationPort == null || !packet.source || !packet.destination
    || packet.source === "--" || packet.destination === "--") return undefined;
  const source = { address: networkEndpoint(packet.source, sourcePort), port: sourcePort };
  const destination = { address: networkEndpoint(packet.destination, destinationPort), port: destinationPort };
  const key = protocol === "TCP" && packet.tcpStreamKey ? packet.tcpStreamKey
    : source.address < destination.address ? protocol + "|" + source.address + "|" + destination.address
      : protocol + "|" + destination.address + "|" + source.address;
  return { key, protocol, source, destination };
}

export function summarizePcapServices(packets: readonly PcapPacket[], evidence: ServiceEvidence = {}) {
  const flows = new Map<number, PacketFlow>();
  const targets = new Map<string, Target | null>();
  const witnessedDns = new Set<number>();

  const attribute = (flow: PacketFlow, socket: Socket, kind: Evidence) => {
    const existing = targets.get(flow.key);
    if (existing === null || !socket.port || flow.source.address === flow.destination.address) return;
    if (!existing) targets.set(flow.key, { socket, evidence: new Set([kind]) });
    else if (existing.socket.address !== socket.address) targets.set(flow.key, null);
    else existing.evidence.add(kind);
  };

  for (const packet of packets) {
    const flow = packetFlow(packet);
    if (!flow) continue;
    flows.set(packet.no, flow);
    if (flow.protocol === "TCP" && packet.tcpFlags?.includes("SYN") && !packet.tcpFlags.includes("RST")) {
      attribute(flow, packet.tcpFlags.includes("ACK") ? flow.source : flow.destination, "tcp-opening");
    }
  }

  for (const item of evidence.dnsItems ?? []) {
    const flow = flows.get(item.packetNo);
    if (!flow) continue;
    witnessedDns.add(item.packetNo);
    const target = item.role === "query" ? flow.destination : item.role === "response" ? flow.source
      : flow.source.port === 53 ? flow.source : flow.destination;
    if (target.port === 53 && (flow.source.port !== flow.destination.port || item.role)) attribute(flow, target, "application");
  }
  for (const packet of packets) {
    // Earlier UDP DNS workspaces carry the decoded protocol label without a query/response role.
    if (packet.protocol !== "DNS" || witnessedDns.has(packet.no) || packet.sourcePort === packet.destinationPort) continue;
    const flow = flows.get(packet.no);
    if (flow && (flow.source.port === 53 || flow.destination.port === 53)) {
      attribute(flow, flow.source.port === 53 ? flow.source : flow.destination, "application");
    }
  }
  for (const item of evidence.httpItems ?? []) {
    const flow = flows.get(item.packetNo);
    if (flow?.protocol === "TCP") {
      attribute(flow, item.role === "response" || item.method === "RESPONSE" ? flow.source : flow.destination, "application");
    }
  }
  for (const item of evidence.tlsItems ?? []) {
    if (item.packetNo == null || item.type === "Certificate") continue;
    const flow = flows.get(item.packetNo);
    if (flow?.protocol === "TCP") attribute(flow, item.type === "ServerHello" ? flow.source : flow.destination, "application");
  }

  type Service = { protocol: Transport; port: number; packets: number; bytes: number; endpoints: Set<string>; evidence: Set<Evidence> };
  const services = new Map<string, Service>();
  const unattributedTransport = { packets: 0, bytes: 0 };
  for (const packet of packets) {
    const flow = flows.get(packet.no);
    if (!flow && !pcapPacketTransport(packet)) continue;
    const target = flow && targets.get(flow.key);
    if (!flow || !target) {
      unattributedTransport.packets += 1;
      unattributedTransport.bytes += packet.captured;
      continue;
    }
    const key = flow.protocol + "/" + target.socket.port;
    let service = services.get(key);
    if (!service) {
      service = { protocol: flow.protocol, port: target.socket.port, packets: 0, bytes: 0, endpoints: new Set(), evidence: new Set() };
      services.set(key, service);
    }
    service.packets += 1;
    service.bytes += packet.captured;
    service.endpoints.add(target.socket.address);
    for (const kind of target.evidence) service.evidence.add(kind);
  }

  const serviceStats: PcapServiceStat[] = Array.from(services.values(), (entry) => ({
    ...entry,
    endpoints: [...entry.endpoints].sort().slice(0, 30),
    evidence: [...entry.evidence].sort(),
  })).sort((a, b) => b.bytes - a.bytes || a.port - b.port || a.protocol.localeCompare(b.protocol));
  return { serviceStats, unattributedTransport };
}
