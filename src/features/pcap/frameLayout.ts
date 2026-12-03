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

import { readIpv6Address } from "../../utils/forensics";

const ETHERNET_HEADER_LENGTH = 14;
const MAX_VLAN_TAGS = 8;
const MAX_IPV6_EXTENSIONS = 8;

type LinkLayout = { networkOffset: number; etherType: number };
type Ipv6Extension = { type: number; offset: number; length: number };
type IpLayout = {
  version: 4 | 6;
  offset: number;
  headerLength: number;
  transportOffset: number;
  protocol: number;
  packetEnd: number;
  truncated: boolean;
  fragmented: boolean;
  extensions: readonly Ipv6Extension[];
};

type PortLayout = { sourcePort: number; destinationPort: number };
type TransportLayout =
  | (PortLayout & { kind: "tcp"; headerLength: number; payloadEnd: number })
  | (PortLayout & { kind: "udp"; headerLength: 8; payloadEnd: number; udpLength: number; dns: boolean })
  | { kind: "icmp"; headerLength: 4; payloadEnd: number };

export function readFrameLink(view: DataView, linkType: number | null): LinkLayout | null {
  if (linkType === 1) {
    if (view.byteLength < ETHERNET_HEADER_LENGTH) return { networkOffset: 0, etherType: 0 };
    let etherType = view.getUint16(12);
    let networkOffset = ETHERNET_HEADER_LENGTH;
    for (let tags = 0; tags < MAX_VLAN_TAGS && (etherType === 0x8100 || etherType === 0x88a8); tags += 1) {
      if (networkOffset + 4 > view.byteLength) break;
      etherType = view.getUint16(networkOffset + 2);
      networkOffset += 4;
    }
    return { etherType, networkOffset };
  }
  if (linkType !== 101 && linkType !== null) return null;
  const version = view.byteLength ? view.getUint8(0) >> 4 : 0;
  return { networkOffset: 0, etherType: version === 4 ? 0x0800 : version === 6 ? 0x86dd : 0 };
}

export function readArpLayout(view: DataView, offset: number) {
  if (offset + 8 > view.byteLength) return null;
  const hardwareType = view.getUint16(offset);
  const protocolType = view.getUint16(offset + 2);
  const hardwareLength = view.getUint8(offset + 4);
  const protocolLength = view.getUint8(offset + 5);
  const declaredLength = 8 + 2 * (hardwareLength + protocolLength);
  return {
    hardwareType, protocolType, hardwareLength, protocolLength,
    opcode: view.getUint16(offset + 6),
    declaredLength,
    capturedLength: Math.min(declaredLength, view.byteLength - offset),
    ethernetIpv4: hardwareType === 1 && protocolType === 0x0800 && hardwareLength === 6 && protocolLength === 4,
  };
}

const noExtensions: readonly Ipv6Extension[] = [];

export function readFrameIp(view: DataView, { networkOffset: offset, etherType }: LinkLayout): IpLayout | null {
  if (etherType === 0x0800) {
    if (offset + 20 > view.byteLength || view.getUint8(offset) >> 4 !== 4) return null;
    const headerLength = (view.getUint8(offset) & 0x0f) * 4;
    const totalLength = view.getUint16(offset + 2);
    if (headerLength < 20 || headerLength > totalLength || offset + headerLength > view.byteLength) return null;
    return {
      version: 4, offset, headerLength, protocol: view.getUint8(offset + 9),
      transportOffset: offset + headerLength, packetEnd: Math.min(view.byteLength, offset + totalLength), truncated: offset + totalLength > view.byteLength,
      fragmented: (view.getUint16(offset + 6) & 0x3fff) !== 0, extensions: noExtensions,
    };
  }

  if (etherType !== 0x86dd || offset + 40 > view.byteLength || view.getUint8(offset) >> 4 !== 6) return null;
  let transportOffset = offset + 40;
  let protocol = view.getUint8(offset + 6);
  let fragmented = false;
  const declaredEnd = transportOffset + view.getUint16(offset + 4);
  const packetEnd = Math.min(view.byteLength, declaredEnd);
  const extensions: Ipv6Extension[] = [];
  for (let index = 0; index < MAX_IPV6_EXTENSIONS; index += 1) {
    if (protocol !== 0 && protocol !== 43 && protocol !== 44 && protocol !== 60) break;
    if (transportOffset + 2 > packetEnd) break;
    const length = protocol === 44 ? 8 : (view.getUint8(transportOffset + 1) + 1) * 8;
    if (transportOffset + length > packetEnd) break;
    extensions.push({ type: protocol, offset: transportOffset, length });
    fragmented = protocol === 44 && (view.getUint16(transportOffset + 2) & 0xfff9) !== 0;
    protocol = view.getUint8(transportOffset);
    transportOffset += length;
    if (fragmented) break;
  }
  return { version: 6, offset, headerLength: 40, protocol, transportOffset, packetEnd, truncated: declaredEnd > view.byteLength, fragmented, extensions };
}

export function readFrameIpAddresses(view: DataView, { version, offset }: IpLayout) {
  if (version === 4) {
    const ipv4 = (at: number) => [view.getUint8(at), view.getUint8(at + 1), view.getUint8(at + 2), view.getUint8(at + 3)].join(".");
    return { source: ipv4(offset + 12), destination: ipv4(offset + 16) };
  }
  return { source: readIpv6Address(view, offset + 8), destination: readIpv6Address(view, offset + 24) };
}

export function readFrameTransport(view: DataView, ip: IpLayout): TransportLayout | null {
  if (ip.fragmented) return null;
  const { protocol, transportOffset: offset, packetEnd } = ip;
  if (protocol === 6 && offset + 20 <= packetEnd) {
    const headerLength = (view.getUint8(offset + 12) >> 4) * 4;
    if (headerLength < 20 || offset + headerLength > packetEnd) return null;
    return { kind: "tcp", headerLength, sourcePort: view.getUint16(offset), destinationPort: view.getUint16(offset + 2), payloadEnd: packetEnd };
  }
  if (protocol === 17 && offset + 8 <= packetEnd) {
    const sourcePort = view.getUint16(offset);
    const destinationPort = view.getUint16(offset + 2);
    const udpLength = view.getUint16(offset + 4);
    const datagramEnd = offset + Math.max(8, udpLength);
    const dns = udpLength >= 20 && datagramEnd <= packetEnd && (sourcePort === 53 || destinationPort === 53);
    return { kind: "udp", headerLength: 8, sourcePort, destinationPort, udpLength, dns, payloadEnd: Math.min(datagramEnd, packetEnd) };
  }
  if ((ip.version === 4 ? protocol === 1 : protocol === 58) && offset + 4 <= packetEnd) {
    return { kind: "icmp", headerLength: 4, payloadEnd: packetEnd };
  }
  return null;
}
