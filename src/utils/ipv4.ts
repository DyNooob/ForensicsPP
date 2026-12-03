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

export function parseIpv4Address(value: string) {
  const parts = value.split(".");
  if (parts.length !== 4) return null;
  const octets = parts.map(Number);
  if (octets.some((octet, index) => !Number.isInteger(octet) || octet < 0 || octet > 255 || String(octet) !== parts[index])) return null;
  return new Uint8Array(octets);
}

type Ipv4Range = [network: number, mask: number, name: string, globallyReachable?: true];

// IANA special-purpose IPv4 and multicast registries. Specific assignments precede their parent blocks.
const SPECIAL_IPV4_RANGES: readonly Ipv4Range[] = [
  [0xc0000009, 0xffffffff, "Port Control Protocol Anycast", true],
  [0xc000000a, 0xffffffff, "Traversal Using Relays around NAT Anycast", true],
  [0x00000000, 0xff000000, "Current network / software"],
  [0x0a000000, 0xff000000, "Private network (RFC 1918)"],
  [0x64400000, 0xffc00000, "Shared address space (RFC 6598)"],
  [0x7f000000, 0xff000000, "Loopback"],
  [0xa9fe0000, 0xffff0000, "Link-local"],
  [0xac100000, 0xfff00000, "Private network (RFC 1918)"],
  [0xc0000000, 0xffffff00, "IETF protocol assignments"],
  [0xc0000200, 0xffffff00, "Documentation (TEST-NET-1)"],
  [0xc0586302, 0xffffffff, "6a44 relay anycast"],
  [0xc0586300, 0xffffff00, "Deprecated 6to4 relay anycast"],
  [0xc0a80000, 0xffff0000, "Private network (RFC 1918)"],
  [0xc6120000, 0xfffe0000, "Benchmark testing"],
  [0xc6336400, 0xffffff00, "Documentation (TEST-NET-2)"],
  [0xcb007100, 0xffffff00, "Documentation (TEST-NET-3)"],
  [0xe0000000, 0xf0000000, "Multicast"],
  [0xf0000000, 0xf0000000, "Reserved / broadcast"]
];

export function findIpv4SpecialUse(bytes: Uint8Array) {
  const value = ((bytes[0] << 24) | (bytes[1] << 16) | (bytes[2] << 8) | bytes[3]) >>> 0;
  const range = SPECIAL_IPV4_RANGES.find(([network, mask]) => ((value & mask) >>> 0) === network);
  return range && { name: range[2], globallyReachable: range[3] ?? false };
}
