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

import { normalizeIpv6Host } from "./forensics";

export function parseIpv6Address(value: string) {
  const address = normalizeIpv6Host(value);
  if (!address) return null;
  const [before, after] = address.split("::");
  const head = before ? before.split(":") : [];
  const tail = after ? after.split(":") : [];
  const bytes = new Uint8Array(16);
  const view = new DataView(bytes.buffer);
  head.forEach((word, i) => view.setUint16(i * 2, parseInt(word, 16)));
  tail.forEach((word, i) => view.setUint16((8 - tail.length + i) * 2, parseInt(word, 16)));
  return { address, bytes };
}

// IANA IPv6 special-purpose registry (2025-10-09) and RFC 4291 multicast.
// The more specific assignments precede their enclosing blocks.
const specialRanges = [
  ["::1", 128, "Loopback"],
  ["::", 128, "Unspecified address"],
  ["::ffff:0:0", 96, "IPv4-mapped address"],
  ["64:ff9b::", 96, "IPv4–IPv6 translation", true],
  ["64:ff9b:1::", 48, "Local IPv4–IPv6 translation"],
  ["100::", 64, "Discard-only"],
  ["100:0:0:1::", 64, "Dummy IPv6 prefix"],
  ["2001::", 32, "Teredo", null],
  ["2001:1::1", 128, "Port Control Protocol Anycast", true],
  ["2001:1::2", 128, "Traversal Using Relays around NAT Anycast", true],
  ["2001:1::3", 128, "DNS-SD Service Registration Protocol Anycast", true],
  ["2001:2::", 48, "Benchmark testing"],
  ["2001:3::", 32, "Automatic Multicast Tunneling", true],
  ["2001:4:112::", 48, "AS112-v6", true],
  ["2001:10::", 28, "Deprecated ORCHID", null],
  ["2001:20::", 28, "ORCHIDv2", true],
  ["2001:30::", 28, "Drone Remote ID entity tags", true],
  ["2001::", 23, "IETF protocol assignments"],
  ["2001:db8::", 32, "Documentation (RFC 3849)"],
  ["2002::", 16, "6to4", null],
  ["2620:4f:8000::", 48, "Direct Delegation AS112", true],
  ["3fff::", 20, "Documentation (RFC 9637)"],
  ["5f00::", 16, "SRv6 SIDs"],
  ["fc00::", 7, "Unique local"],
  ["fe80::", 10, "Link-local"],
  ["ff00::", 8, "Multicast"],
] as const;

const parsedRanges = specialRanges.map(([address, prefixLength, name, reachable]) => ({
  network: parseIpv6Address(address)!.bytes, prefixLength, name, reachable: reachable === undefined ? false : reachable,
}));

export function findIpv6SpecialUse(bytes: Uint8Array) {
  for (const { network, prefixLength, name, reachable } of parsedRanges) {
    const complete = Math.floor(prefixLength / 8);
    const mask = (0xff << (8 - prefixLength % 8)) & 0xff;
    if (network.subarray(0, complete).some((byte, i) => bytes[i] !== byte)) continue;
    if (mask && (bytes[complete] & mask) !== (network[complete] & mask)) continue;
    return { name, globallyReachable: reachable };
  }
}
