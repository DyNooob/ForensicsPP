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

import type { PcapInfo, PcapPacket } from "../../models";

export type PcapPacketTransport = NonNullable<PcapPacket["transportProtocol"]>;
type Application = NonNullable<PcapPacket["applicationProtocols"]>[number];
type ProtocolEvidence = Partial<Pick<PcapInfo, "httpItems" | "dnsItems" | "tlsItems">>;
const legacyApplications = new Map<string, readonly Application[]>([["DNS", ["DNS"]], ["HTTP", ["HTTP"]], ["TLS", ["TLS"]]]);
const noApplications: readonly Application[] = [];

export function pcapPacketTransport(packet: PcapPacket): PcapPacketTransport | undefined {
  if (packet.transportProtocol) return packet.transportProtocol;
  if (packet.tcpStreamKey || packet.protocol === "TCP" || packet.protocol === "TCPv6" || packet.protocol === "HTTP" || packet.protocol === "TLS") return "TCP";
  if (packet.protocol === "UDP" || packet.protocol === "UDPv6" || packet.protocol === "DNS") return "UDP";
  return undefined;
}

export function pcapPacketApplications(packet: PcapPacket): readonly Application[] {
  return packet.applicationProtocols ?? legacyApplications.get(packet.protocol) ?? noApplications;
}

export function annotatePcapPacketApplications(packets: PcapPacket[], evidence: ProtocolEvidence): PcapPacket[] {
  const observed = new Map<number, Set<Application>>();
  const add = (number: number | undefined, application: Application) => {
    if (number == null) return;
    let protocols = observed.get(number);
    if (!protocols) {
      protocols = new Set();
      observed.set(number, protocols);
    }
    protocols.add(application);
  };
  const record = (application: Application, item: { packetNo?: number; frameNumbers?: number[] }) => {
    add(item.packetNo, application);
    for (const number of item.frameNumbers ?? []) add(number, application);
  };
  for (const item of evidence.dnsItems ?? []) {
    record("DNS", item);
    add(item.endPacketNo, "DNS");
  }
  for (const item of evidence.httpItems ?? []) record("HTTP", item);
  for (const item of evidence.tlsItems ?? []) record("TLS", item);
  if (!observed.size) return packets;
  return packets.map((packet) => {
    const protocols = observed.get(packet.no);
    if (!protocols) return packet;
    for (const application of pcapPacketApplications(packet)) protocols.add(application);
    return { ...packet, applicationProtocols: [...protocols].sort() };
  });
}

export function pcapPacketProtocolOptions(packets: readonly PcapPacket[]) {
  const transports = new Set<PcapPacketTransport>();
  const protocols = new Set<string>();
  for (const packet of packets) {
    const transport = pcapPacketTransport(packet);
    if (transport) transports.add(transport);
    else protocols.add(packet.protocol);
    for (const application of pcapPacketApplications(packet)) protocols.add(application);
  }
  return { transports: [...transports].sort(), protocols: [...protocols].sort() };
}
