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

import { readArpLayout, readFrameIp, readFrameIpAddresses, readFrameLink, readFrameTransport } from "./frameLayout";

export const MAX_PACKET_INSPECT_BYTES = 2048;

export type PacketField = {
  zh: string;
  en: string;
  value: string;
  offset: number;
  length: number;
};

export type PacketLayer = {
  zh: string;
  en: string;
  summary: string;
  offset: number;
  length: number;
  fields: PacketField[];
};

function hex(value: number, width: number) {
  return `0x${value.toString(16).toUpperCase().padStart(width, "0")}`;
}

function address(bytes: Uint8Array, offset: number, length: number) {
  return Array.from(bytes.subarray(offset, offset + length), (value) => value.toString(16).padStart(2, "0").toUpperCase()).join(":");
}

/** Decode bounded, captured frame bytes. Every field range refers to the original frame. */
export function decodePacketFrame(bytes: Uint8Array, linkType: number | null): PacketLayer[] {
  const layers: PacketLayer[] = [];
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const has = (offset: number, length: number) => offset >= 0 && length >= 0 && offset + length <= bytes.length;
  const u16 = (offset: number) => view.getUint16(offset, false);
  const u32 = (offset: number) => view.getUint32(offset, false);
  const field = (zh: string, en: string, value: string | number, offset: number, length: number): PacketField => ({ zh, en, value: String(value), offset, length });
  const layer = (zh: string, en: string, summary: string, offset: number, length: number, fields: PacketField[] = []) => {
    if (has(offset, length) && length > 0) layers.push({ zh, en, summary, offset, length, fields });
  };
  const remainder = (offset: number) => {
    if (offset < bytes.length) layer("载荷", "Payload", `${bytes.length - offset} B`, offset, bytes.length - offset);
  };

  const padding = (offset: number) => {
    if (offset < bytes.length) layer("填充", "Padding", `${bytes.length - offset} B`, offset, bytes.length - offset);
  };

  const link = readFrameLink(view, linkType);
  if (!link) {
    layer("未支持的链路层", "Unsupported link layer", `Link type ${linkType}`, 0, bytes.length);
    return layers;
  }

  const { networkOffset, etherType } = link;
  if (linkType === 1 && networkOffset > 0) {
    layer("以太网", "Ethernet", `${address(bytes, 6, 6)} → ${address(bytes, 0, 6)}`, 0, 14, [
      field("目的 MAC", "Destination MAC", address(bytes, 0, 6), 0, 6),
      field("源 MAC", "Source MAC", address(bytes, 6, 6), 6, 6),
      field("类型", "EtherType", hex(u16(12), 4), 12, 2)
    ]);
    for (let offset = 14; offset < networkOffset; offset += 4) {
      const vlanId = u16(offset) & 0x0fff;
      layer("VLAN 标签", "VLAN tag", `ID ${vlanId}`, offset, 4, [
        field("标签控制信息", "Tag control information", hex(u16(offset), 4), offset, 2),
        field("下一类型", "Next EtherType", hex(u16(offset + 2), 4), offset + 2, 2)
      ]);
    }
  }

  if (etherType === 0x0806) {
    const arp = readArpLayout(view, networkOffset);
    if (!arp) { remainder(networkOffset); return layers; }
    const { hardwareType, protocolType, hardwareLength, protocolLength, opcode, capturedLength, declaredLength } = arp;
    const fields = [
      field("硬件类型", "Hardware type", hardwareType, networkOffset, 2),
      field("协议类型", "Protocol type", hex(protocolType, 4), networkOffset + 2, 2),
      field("硬件地址长度", "Hardware address length", hardwareLength, networkOffset + 4, 1),
      field("协议地址长度", "Protocol address length", protocolLength, networkOffset + 5, 1),
      field("操作码", "Opcode", opcode, networkOffset + 6, 2)
    ];
    const full = capturedLength === declaredLength;
    if (arp.ethernetIpv4 && full) {
      fields.push(
        field("发送方 MAC", "Sender MAC", address(bytes, networkOffset + 8, 6), networkOffset + 8, 6),
        field("发送方 IP", "Sender IP", bytes.subarray(networkOffset + 14, networkOffset + 18).join("."), networkOffset + 14, 4),
        field("目标 MAC", "Target MAC", address(bytes, networkOffset + 18, 6), networkOffset + 18, 6),
        field("目标 IP", "Target IP", bytes.subarray(networkOffset + 24, networkOffset + 28).join("."), networkOffset + 24, 4),
      );
    } else if (capturedLength > 8) {
      const size = full ? `${capturedLength - 8} B` : `${capturedLength - 8} / ${declaredLength - 8} B`;
      fields.push(field("地址数据", "Address data", size, networkOffset + 8, capturedLength - 8));
    }
    const summary = full ? `Opcode ${opcode}` : `Opcode ${opcode} · ${capturedLength}/${declaredLength} B`;
    layer("ARP", "ARP", summary, networkOffset, capturedLength, fields);
    padding(networkOffset + capturedLength);
    return layers;
  }

  const ip = readFrameIp(view, link);
  if (!ip) { remainder(networkOffset); return layers; }
  const { source, destination } = readFrameIpAddresses(view, ip);
  const { headerLength, packetEnd } = ip;
  if (ip.version === 4) {
    layer("IPv4", "IPv4", `${source} → ${destination}`, networkOffset, headerLength, [
      field("版本 / 首部长度", "Version / header length", `4 / ${headerLength} B`, networkOffset, 1),
      field("总长度", "Total length", `${u16(networkOffset + 2)} B`, networkOffset + 2, 2),
      field("标识", "Identification", hex(u16(networkOffset + 4), 4), networkOffset + 4, 2),
      field("标志 / 分片偏移", "Flags / fragment offset", hex(u16(networkOffset + 6), 4), networkOffset + 6, 2),
      field("生存时间", "Time to live", bytes[networkOffset + 8], networkOffset + 8, 1),
      field("协议号", "Protocol number", ip.protocol, networkOffset + 9, 1),
      field("首部校验和", "Header checksum", hex(u16(networkOffset + 10), 4), networkOffset + 10, 2),
      field("源地址", "Source address", source, networkOffset + 12, 4),
      field("目的地址", "Destination address", destination, networkOffset + 16, 4),
      ...(headerLength > 20 ? [field("选项", "Options", `${headerLength - 20} B`, networkOffset + 20, headerLength - 20)] : [])
    ]);
  } else {
    layer("IPv6", "IPv6", `${source} → ${destination}`, networkOffset, headerLength, [
      field("版本 / 流标签", "Version / flow label", hex(u32(networkOffset), 8), networkOffset, 4),
      field("载荷长度", "Payload length", `${u16(networkOffset + 4)} B`, networkOffset + 4, 2),
      field("下一首部", "Next header", bytes[networkOffset + 6], networkOffset + 6, 1),
      field("跳数限制", "Hop limit", bytes[networkOffset + 7], networkOffset + 7, 1),
      field("源地址", "Source address", source, networkOffset + 8, 16),
      field("目的地址", "Destination address", destination, networkOffset + 24, 16)
    ]);
    for (const { type, offset, length } of ip.extensions) {
      const next = bytes[offset];
      const fields = [field("下一首部", "Next header", next, offset, 1)];
      if (type === 44) {
        fields.push(
          field("分片标志 / 偏移", "Fragment flags / offset", hex(u16(offset + 2), 4), offset + 2, 2),
          field("分片标识", "Fragment identification", hex(u32(offset + 4), 8), offset + 4, 4),
        );
      } else {
        fields.push(field("长度", "Length", `${length} B`, offset + 1, 1));
      }
      layer("IPv6 扩展首部", "IPv6 extension header", `${length} B`, offset, length, fields);
    }
  }

  let { transportOffset } = ip;
  const transport = readFrameTransport(view, ip);
  if (transport?.kind === "tcp") {
    const { headerLength, sourcePort, destinationPort } = transport;
    const flags = bytes[transportOffset + 13];
    layer("TCP", "TCP", `${sourcePort} → ${destinationPort}`, transportOffset, headerLength, [
      field("源端口", "Source port", sourcePort, transportOffset, 2),
      field("目的端口", "Destination port", destinationPort, transportOffset + 2, 2),
      field("序列号", "Sequence number", u32(transportOffset + 4), transportOffset + 4, 4),
      field("确认号", "Acknowledgment number", u32(transportOffset + 8), transportOffset + 8, 4),
      field("首部长度", "Header length", `${headerLength} B`, transportOffset + 12, 1),
      field("标志", "Flags", hex(flags, 2), transportOffset + 13, 1),
      field("窗口", "Window size", u16(transportOffset + 14), transportOffset + 14, 2),
      field("校验和", "Checksum", hex(u16(transportOffset + 16), 4), transportOffset + 16, 2),
      field("紧急指针", "Urgent pointer", u16(transportOffset + 18), transportOffset + 18, 2),
      ...(headerLength > 20 ? [field("选项", "Options", `${headerLength - 20} B`, transportOffset + 20, headerLength - 20)] : [])
    ]);
    transportOffset += headerLength;
  } else if (transport?.kind === "udp") {
    const { sourcePort, destinationPort, udpLength } = transport;
    layer("UDP", "UDP", `${sourcePort} → ${destinationPort}`, transportOffset, 8, [
      field("源端口", "Source port", sourcePort, transportOffset, 2),
      field("目的端口", "Destination port", destinationPort, transportOffset + 2, 2),
      field("长度", "Length", `${udpLength} B`, transportOffset + 4, 2),
      field("校验和", "Checksum", hex(u16(transportOffset + 6), 4), transportOffset + 6, 2)
    ]);
    transportOffset += 8;
    if (transport.dns) {
      layer("DNS", "DNS", `ID ${hex(u16(transportOffset), 4)}`, transportOffset, 12, [
        field("事务 ID", "Transaction ID", hex(u16(transportOffset), 4), transportOffset, 2),
        field("标志", "Flags", hex(u16(transportOffset + 2), 4), transportOffset + 2, 2),
        field("问题数", "Questions", u16(transportOffset + 4), transportOffset + 4, 2),
        field("回答数", "Answers", u16(transportOffset + 6), transportOffset + 6, 2),
        field("权威记录数", "Authority records", u16(transportOffset + 8), transportOffset + 8, 2),
        field("附加记录数", "Additional records", u16(transportOffset + 10), transportOffset + 10, 2)
      ]);
      transportOffset += 12;
    }
  } else if (transport?.kind === "icmp") {
    const protocolName = ip.version === 4 ? "ICMP" : "ICMPv6";
    layer(protocolName, protocolName, `Type ${bytes[transportOffset]}`, transportOffset, 4, [
      field("类型", "Type", bytes[transportOffset], transportOffset, 1),
      field("代码", "Code", bytes[transportOffset + 1], transportOffset + 1, 1),
      field("校验和", "Checksum", hex(u16(transportOffset + 2), 4), transportOffset + 2, 2)
    ]);
    transportOffset += 4;
  }
  const payloadEnd = transport?.payloadEnd ?? packetEnd;
  if (transportOffset < payloadEnd) {
    layer(ip.fragmented ? "分片数据" : "载荷", ip.fragmented ? "Fragment data" : "Payload",
      `${payloadEnd - transportOffset} B`, transportOffset, payloadEnd - transportOffset);
  }
  if (payloadEnd < packetEnd) layer("IP 尾随数据", "Trailing IP data", `${packetEnd - payloadEnd} B`, payloadEnd, packetEnd - payloadEnd);
  padding(packetEnd);
  return layers;
}
