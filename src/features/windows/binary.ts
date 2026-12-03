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

import type { TimelineEvent } from "../../models";

export function readUint32Le(bytes: Uint8Array, offset: number) {
  if (offset < 0 || offset + 4 > bytes.length) return null;
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint32(offset, true);
}

export function readUint16Le(bytes: Uint8Array, offset: number) {
  if (offset < 0 || offset + 2 > bytes.length) return null;
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength).getUint16(offset, true);
}

export function decodeUtf16Le(bytes: Uint8Array) {
  return new TextDecoder("utf-16le").decode(bytes).replace(/\u0000+$/g, "").trim();
}

export function windowsFiletimeToIso(bytes: Uint8Array, offset: number) {
  if (offset < 0 || offset + 8 > bytes.length) return "--";
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  const value = (BigInt(view.getUint32(offset + 4, true)) << 32n) | BigInt(view.getUint32(offset, true));
  if (value === 0n) return "--";
  const unixMs = Number(value / 10000n - 11644473600000n);
  if (!Number.isFinite(unixMs)) return "--";
  const date = new Date(unixMs);
  return Number.isNaN(date.getTime()) ? "--" : date.toISOString();
}

export function makeArtifactEvent(id: string, iso: string, raw: string, format: string, source: string, context: string): TimelineEvent | null {
  if (!iso || iso === "--") return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return { id, iso, local: date.toLocaleString(), epochMs: date.getTime(), raw, format, line: 0, source, context };
}
