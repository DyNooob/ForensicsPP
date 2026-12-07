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

import type { EvidenceReader } from "../../core/evidence/reader";
import { formatBytes } from "../../utils/files";
import { readMinidumpMetadata, type MemoryModule, type MemoryRange } from "./minidump";

export type { MemoryModule, MemoryRange } from "./minidump";
export type MemoryPeHit={offset:number;peOffset:number;machine:string;sections:number};
export type MemoryTriage={name:string;size:number;format:string;rows:Array<[string,string]>;modules:MemoryModule[];ranges:MemoryRange[];peHits:MemoryPeHit[];warnings:string[]};

export const PE_SIGNATURE_AND_COFF_BYTES = 24;

function view(bytes: Uint8Array) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function machine(value: number) {
  const names: Record<number, string> = { 0x14c: "x86", 0x8664: "x64", 0x1c0: "ARM", 0xaa64: "ARM64" };
  return names[value] ?? `0x${value.toString(16).toUpperCase()}`;
}

export function memoryWarningLevel(warning: string): "info" | "warn" {
  return /^(?:The Minidump |Minidump )/.test(warning) ? "warn" : "info";
}

export async function analyzeMemoryTriage(
  reader: EvidenceReader, name: string, signal?: AbortSignal, onProgress?: (scanned: number, scope: number) => void
): Promise<MemoryTriage> {
  const chunkSize = 8 * 1024 * 1024;
  const maxPeOffset = 1024 * 1024;
  const maxScan = Math.min(reader.size, 512 * 1024 * 1024);
  const header = await reader.read(0, 32, { signal });
  const minidump = header[0] === 0x4d && header[1] === 0x44 && header[2] === 0x4d && header[3] === 0x50;
  let result: MemoryTriage;
  if (minidump) {
    if (header.length < 32) return {
      name, size: reader.size, format: "Windows Minidump",
      rows: [["Size", formatBytes(reader.size)]], modules: [], ranges: [], peHits: [],
      warnings: ["Minidump header is incomplete. Expected at least 32 bytes."],
    };
    const metadata = await readMinidumpMetadata(reader, header, signal);
    metadata.warnings.push("Memory triage parses Minidump metadata and performs bounded PE-header discovery; it is not a Volatility-compatible kernel object parser.");
    result = { name, size: reader.size, format: "Windows Minidump", ...metadata, peHits: [] };
  } else {
    result = {
      name, size: reader.size, format: "Raw memory / unknown dump",
      rows: [["Size", formatBytes(reader.size)], ["Header", Array.from(header.subarray(0, 16), (byte) =>
        byte.toString(16).padStart(2, "0")).join(" ").toUpperCase()]],
      modules: [], ranges: [], peHits: [],
      warnings: ["Raw-memory mode performs bounded signature triage only; OS symbol-based process/VAD/network reconstruction is outside this browser-native parser."],
    };
  }
  const resultLimit = 2048;
  let scanned = 0;
  onProgress?.(scanned, maxScan);
  for (let base = 0; base < maxScan && result.peHits.length < resultLimit; base += chunkSize) {
    const bytes = await reader.read(base, Math.min(maxScan - base, chunkSize + maxPeOffset + PE_SIGNATURE_AND_COFF_BYTES), { signal });
    const chunk = view(bytes);
    const candidates = Math.min(chunkSize, Math.max(0, bytes.length - 64 + 1));
    for (let i = bytes.indexOf(0x4d); i !== -1 && i < candidates; i = bytes.indexOf(0x4d, i + 1)) {
      if (bytes[i + 1] !== 0x5a) continue;
      const pe = chunk.getUint32(i + 0x3c, true);
      if (pe < 64 || pe > maxPeOffset || i + pe + PE_SIGNATURE_AND_COFF_BYTES > bytes.length || chunk.getUint32(i + pe, true) !== 0x4550) continue;
      result.peHits.push({ offset: base + i, peOffset: pe, machine: machine(chunk.getUint16(i + pe + 4, true)), sections: chunk.getUint16(i + pe + 6, true) });
      if (result.peHits.length >= resultLimit) break;
    }
    scanned = result.peHits.length >= resultLimit ? result.peHits.at(-1)!.offset + 1 : Math.min(maxScan, base + chunkSize);
    onProgress?.(scanned, maxScan);
  }
  if (scanned < reader.size) result.warnings.push(`PE candidate scan stopped after ${formatBytes(scanned)} of ${formatBytes(reader.size)}.`);
  result.rows.push(["PE headers found", String(result.peHits.length)], ["PE scan scope", formatBytes(scanned)]);
  return result;
}
