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

import { parseIpv4Address } from "./ipv4";

export const FILETIME_EPOCH_OFFSET_MS = 11644473600000n;

export function isUsableDate(date: Date) {
  return !Number.isNaN(date.getTime()) && date.getUTCFullYear() >= 1601 && date.getUTCFullYear() <= 9999;
}

export function readIpv6Address(view: DataView, offset: number) {
  const words: string[] = [];
  let bestStart = 0;
  let bestLength = 1;
  let runLength = 0;
  for (let index = 0; index < 8; index++) {
    const word = view.getUint16(offset + index * 2);
    words.push(word.toString(16));
    runLength = word === 0 ? runLength + 1 : 0;
    if (runLength > bestLength) {
      bestStart = index + 1 - runLength;
      bestLength = runLength;
    }
  }
  if (bestLength === 1) return words.join(":");
  return `${words.slice(0, bestStart).join(":")}::${words.slice(bestStart + bestLength).join(":")}`;
}

export function normalizeIpv6Host(value: string): string | null {
  const host = value.startsWith("[") && value.endsWith("]") ? value.slice(1, -1) : value;
  if (host.length > 45 || !host.includes(":") || !/^[0-9a-f:.]+$/i.test(host)) return null;
  try {
    return new URL(`http://[${host}]/`).hostname.slice(1, -1);
  } catch {
    return null;
  }
}

export function isPrivateHost(host: string) {
  const lower = host.toLowerCase();
  if (lower === "localhost" || lower.endsWith(".local")) return true;
  if (lower.includes(":")) {
    const ipv6 = normalizeIpv6Host(lower);
    if (!ipv6) return false;
    if (ipv6 === "::1" || /^(?:f[cd][0-9a-f]{2}|fe[89ab][0-9a-f]):/.test(ipv6)) return true;
    const mapped = /^::ffff:([0-9a-f]+):([0-9a-f]+)$/.exec(ipv6);
    if (!mapped) return false;
    const high = Number.parseInt(mapped[1], 16);
    const low = Number.parseInt(mapped[2], 16);
    return isPrivateHost([high >>> 8, high & 255, low >>> 8, low & 255].join("."));
  }
  const parts = parseIpv4Address(lower);
  if (!parts) return false;
  const [first, second] = parts;
  return first === 10 || first === 127 || (first === 172 && second >= 16 && second <= 31) || (first === 192 && second === 168) || (first === 169 && second === 254);
}
