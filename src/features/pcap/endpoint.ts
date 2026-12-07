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

import { normalizeIpv6Host } from "../../utils/forensics";
import { findIpv4SpecialUse, parseIpv4Address } from "../../utils/ipv4";

export const PCAP_PUBLIC_ENDPOINT = "public endpoint";

export function networkEndpoint(host: string, port: number | null) {
  if (port == null) return host;
  return host.includes(":") && !host.startsWith("[") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function parseNetworkEndpoint(value: string): { host: string; port: number | null } {
  const bracketed = /^\[([^\]]+)\](?::(\d{1,5}))?$/.exec(value);
  const match = bracketed ?? /^([^:[\]]+):(\d{1,5})$/.exec(value);
  if (!match) return { host: value, port: null };
  const port = match[2] == null ? null : Number(match[2]);
  return port != null && port > 65535 ? { host: value, port: null } : { host: match[1], port };
}

function normalizeEndpointHost(host: string) {
  return normalizeIpv6Host(host) ?? host.toLowerCase();
}

export function pcapEndpointIdentity(value: string) {
  const { host, port } = parseNetworkEndpoint(value.trim());
  return networkEndpoint(normalizeEndpointHost(host), port);
}

export function createPcapEndpointMatcher(value: string): (address: string) => boolean {
  const target = parseNetworkEndpoint(value.trim());
  const originalHost = target.host.toLowerCase();
  const host = normalizeEndpointHost(target.host);
  const normalized = new Map<string, string>();
  return (address) => {
    const endpoint = parseNetworkEndpoint(address);
    if (target.port != null && target.port !== endpoint.port) return false;
    const rawHost = endpoint.host.toLowerCase();
    if (rawHost === originalHost || rawHost === host) return true;
    if (!endpoint.host.includes(":")) return false;
    let current = normalized.get(endpoint.host);
    if (current == null) {
      current = normalizeEndpointHost(endpoint.host);
      normalized.set(endpoint.host, current);
    }
    return current === host;
  };
}

export function createPcapIpv6Search(value: string) {
  if (!normalizeIpv6Host(parseNetworkEndpoint(value).host)) return undefined;
  return createPcapEndpointMatcher(value);
}

export function filterPcapFlowsByEndpoint<T extends { endpointA: string; endpointB: string }>(flows: T[], address: string | null) {
  if (!address) return flows;
  const matches = createPcapEndpointMatcher(address);
  return flows.filter(flow => matches(flow.endpointA) || matches(flow.endpointB));
}

export function isPublicPcapHost(host: string) {
  if (host.includes(":")) {
    const ipv6 = normalizeIpv6Host(host);
    return ipv6 != null && /^[23][0-9a-f]{3}:/.test(ipv6) && !/^(?:2001:db8:|3fff:[0-9a-f]{0,3}:)/.test(ipv6);
  }
  const ipv4 = parseIpv4Address(host);
  return ipv4 !== null && (findIpv4SpecialUse(ipv4)?.globallyReachable ?? true);
}
