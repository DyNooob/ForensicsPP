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

export type MemoryModule = { base: string; size: number; timestamp: string; name: string };
export type MemoryRange = {
  stream: "MemoryList" | "Memory64List";
  descriptorOffset: number;
  startAddress: string;
  byteLength: string;
  fileOffset: number | null;
  availableBytes: number;
};

type MinidumpStream = { type: number; size: number; rva: number };
type MinidumpMetadata = {
  rows: Array<[string, string]>;
  modules: MemoryModule[];
  ranges: MemoryRange[];
  warnings: string[];
};

const HEADER_SIZE = 32;
const DIRECTORY_ENTRY_SIZE = 12;
const MODULE_ENTRY_SIZE = 108;
const MAX_STREAMS = 4096;
const MAX_MODULES = 8192;
const MAX_MEMORY_RANGES = 65_536;
const MEMORY_RANGE_ENTRY_SIZE = 16;
const ADDRESS_LIMIT = 1n << 64n;
const MAX_NAME_BYTES = 64 * 1024;
const NAME_READ_BUDGET = 16 * 1024 * 1024;
const decoder = new TextDecoder("utf-16le", { ignoreBOM: true });
const ARCHITECTURES: Record<number, string> = { 0: "x86", 5: "ARM", 9: "x64", 12: "ARM64" };

function view(bytes: Uint8Array) {
  return new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
}

function isoUnix(seconds: number) {
  return seconds ? new Date(seconds * 1000).toISOString() : "--";
}

async function readExact(reader: EvidenceReader, rva: number, length: number, signal?: AbortSignal) {
  if (rva < HEADER_SIZE || rva + length > reader.size) return undefined;
  const bytes = await reader.read(rva, length, { signal });
  return bytes.length === length ? bytes : undefined;
}

async function readModules(
  reader: EvidenceReader, stream: MinidumpStream, metadata: MinidumpMetadata, signal?: AbortSignal,
) {
  const { rows, modules, warnings } = metadata;
  const countBytes = stream.size >= 4 ? await readExact(reader, stream.rva, 4, signal) : undefined;
  if (!countBytes) {
    warnings.push("The Minidump module list header is outside its stream or file bounds.");
    return;
  }
  const declared = view(countBytes).getUint32(0, true);
  const available = Math.floor((Math.min(stream.size, reader.size - stream.rva) - 4) / MODULE_ENTRY_SIZE);
  const count = Math.min(declared, available, MAX_MODULES);
  if (declared > available || stream.rva + stream.size > reader.size) {
    warnings.push("The Minidump module list is truncated within its declared range.");
  }
  if (Math.min(declared, available) > MAX_MODULES) warnings.push(`The Minidump module list reached the ${MAX_MODULES}-record preview limit.`);
  rows.push(["Declared modules", String(declared)]);
  if (count > 0) {
    const bytes = await readExact(reader, stream.rva + 4, count * MODULE_ENTRY_SIZE, signal);
    if (bytes) await readModuleRecords(reader, view(bytes), metadata, signal);
    else warnings.push("The Minidump module list is truncated within its declared range.");
  }
  rows.push(["Modules", String(modules.length)]);
}

async function readModuleRecords(reader: EvidenceReader, records: DataView, metadata: MinidumpMetadata, signal?: AbortSignal) {
  const names = new Map<number, string>();
  let remainingBudget = NAME_READ_BUDGET;
  let namesMissing = 0;
  for (let offset = 0; offset < records.byteLength; offset += MODULE_ENTRY_SIZE) {
    signal?.throwIfAborted();
    const nameRva = records.getUint32(offset + 20, true);
    let name = names.get(nameRva);
    if (name === undefined) {
      name = "";
      const prefix = remainingBudget >= 4 ? await readExact(reader, nameRva, 4, signal) : undefined;
      if (prefix) {
        remainingBudget -= 4;
        const length = view(prefix).getUint32(0, true);
        if (length && length % 2 === 0 && length <= MAX_NAME_BYTES && length <= remainingBudget) {
          const bytes = await readExact(reader, nameRva + 4, length, signal);
          if (bytes) {
            name = decoder.decode(bytes).replace(/\u0000+$/g, "");
            remainingBudget -= length;
          }
        }
      }
      names.set(nameRva, name);
    }
    if (!name) namesMissing++;
    metadata.modules.push({
      base: `0x${records.getBigUint64(offset, true).toString(16).toUpperCase()}`,
      size: records.getUint32(offset + 8, true),
      timestamp: isoUnix(records.getUint32(offset + 16, true)),
      name: name || "--",
    });
  }
  if (namesMissing) {
    const unit = namesMissing === 1 ? "record" : "records";
    metadata.warnings.push(`Minidump module names unavailable for ${namesMissing} ${unit} within the file or preview limits.`);
  }
}

export function parseMemoryAddress(input: string) {
  const text = input.trim().normalize("NFKC");
  const unprefixedHex = /^(?=[\da-f]*[a-f])[\da-f]{1,16}$/i.test(text);
  const groupedHex = /^[\da-f]{1,8}`[\da-f]{8}$/i.test(text);
  if (!unprefixedHex && !groupedHex && !/^(?:0x[\da-f]{1,16}|\d{1,20})$/i.test(text)) return null;
  const address = BigInt(unprefixedHex || groupedHex ? `0x${text.replace("`", "")}` : text);
  return address < ADDRESS_LIMIT ? address : null;
}

export function locateMemoryAddress(range: MemoryRange, address: bigint) {
  const delta = address - BigInt(range.startAddress);
  if (delta < 0n || delta >= BigInt(range.byteLength)) return null;
  return { fileOffset: range.fileOffset !== null && delta < BigInt(range.availableBytes)
    ? range.fileOffset + Number(delta) : null };
}

async function readMemoryRanges(reader: EvidenceReader, streams: MinidumpStream[], metadata: MinidumpMetadata, signal?: AbortSignal) {
  let budget = MAX_MEMORY_RANGES;
  let limited = false;
  let invalid = 0;
  let incomplete = 0;
  const fileSize = BigInt(reader.size);
  for (const stream of streams) {
    if (stream.type !== 5 && stream.type !== 9) continue;
    const wide = stream.type === 9;
    const label = wide ? "Memory64List" : "MemoryList";
    const headerLength = wide ? 16 : 4;
    const header = stream.size >= headerLength ? await readExact(reader, stream.rva, headerLength, signal) : undefined;
    if (!header) {
      metadata.warnings.push(`Minidump ${label} stream header is outside its declared bounds.`);
      continue;
    }
    const headerView = view(header);
    const declared = wide ? headerView.getBigUint64(0, true) : BigInt(headerView.getUint32(0, true));
    const entriesOffset = stream.rva + headerLength;
    const available = Math.floor((Math.min(stream.size, reader.size - stream.rva) - headerLength) / MEMORY_RANGE_ENTRY_SIZE);
    const count = Math.min(available, budget, declared > BigInt(budget) ? budget : Number(declared));
    budget -= count;
    if (declared > BigInt(available) || stream.rva + stream.size > reader.size) {
      metadata.warnings.push(`Minidump ${label} descriptors are truncated within their declared range.`);
    }
    if (count < available && BigInt(count) < declared) limited = true;
    if (!count) continue;
    const bytes = await readExact(reader, entriesOffset, count * MEMORY_RANGE_ENTRY_SIZE, signal);
    if (!bytes) {
      metadata.warnings.push(`Minidump ${label} descriptors could not be read.`);
      continue;
    }
    const entries = view(bytes);
    let nextRva = wide ? headerView.getBigUint64(8, true) : 0n;
    for (let index = 0; index < count; index++) {
      const offset = index * MEMORY_RANGE_ENTRY_SIZE;
      const start = entries.getBigUint64(offset, true);
      const size = wide ? entries.getBigUint64(offset + 8, true) : BigInt(entries.getUint32(offset + 8, true));
      const rva = wide ? nextRva : BigInt(entries.getUint32(offset + 12, true));
      if (wide) nextRva += size;
      if (size === 0n) continue;
      if (start + size > ADDRESS_LIMIT) {
        invalid++;
        continue;
      }
      const remaining = rva >= BigInt(HEADER_SIZE) && rva < fileSize ? fileSize - rva : 0n;
      const backed = size < remaining ? size : remaining;
      if (backed < size) incomplete++;
      metadata.ranges.push({
        stream: label, descriptorOffset: entriesOffset + offset, startAddress: `0x${start.toString(16).toUpperCase()}`,
        byteLength: size.toString(), fileOffset: backed ? Number(rva) : null, availableBytes: Number(backed),
      });
    }
  }
  if (limited) metadata.warnings.push(`Minidump memory range preview reached the ${MAX_MEMORY_RANGES}-descriptor limit.`);
  if (invalid) metadata.warnings.push(`Minidump memory range directory contains ${invalid} invalid virtual span(s).`);
  if (incomplete) metadata.warnings.push(`Minidump backing data is missing or incomplete for ${incomplete} memory range(s).`);
}

export async function readMinidumpMetadata(reader: EvidenceReader, header: Uint8Array, signal?: AbortSignal): Promise<MinidumpMetadata> {
  const headerView = view(header);
  const declared = headerView.getUint32(8, true);
  const directoryRva = headerView.getUint32(12, true);
  const metadata: MinidumpMetadata = {
    rows: [
      ["Streams", String(declared)],
      ["Timestamp", isoUnix(headerView.getUint32(20, true))],
      ["Flags", `0x${headerView.getBigUint64(24, true).toString(16).toUpperCase()}`],
    ],
    modules: [],
    ranges: [],
    warnings: [],
  };
  const { rows, warnings } = metadata;
  const available = directoryRva >= HEADER_SIZE && directoryRva <= reader.size
    ? Math.floor((reader.size - directoryRva) / DIRECTORY_ENTRY_SIZE) : 0;
  const count = Math.min(declared, available, MAX_STREAMS);
  const directory = count ? await readExact(reader, directoryRva, count * DIRECTORY_ENTRY_SIZE, signal) : undefined;
  if (Math.min(declared, available) > MAX_STREAMS) warnings.push(`The Minidump stream directory reached the ${MAX_STREAMS}-stream preview limit.`);
  if (declared > available || (count && !directory)) warnings.push("The Minidump stream directory is truncated or outside the file.");
  rows.push(["Streams read", String(directory ? count : 0)]);
  if (!directory) return metadata;

  const entries = view(directory);
  const streams: MinidumpStream[] = [];
  for (let offset = 0; offset < directory.length; offset += DIRECTORY_ENTRY_SIZE) {
    streams.push({
      type: entries.getUint32(offset, true),
      size: entries.getUint32(offset + 4, true),
      rva: entries.getUint32(offset + 8, true),
    });
  }
  rows.push(["Stream types", [...new Set(streams.map((stream) => stream.type))].join(", ")]);
  const prefix = async (type: number, length: number, label: string) => {
    const stream = streams.find((entry) => entry.type === type);
    if (!stream) return undefined;
    const bytes = stream.size >= length ? await readExact(reader, stream.rva, length, signal) : undefined;
    if (!bytes || stream.rva + stream.size > reader.size) warnings.push(`Minidump ${label} stream is truncated or outside its declared bounds.`);
    return bytes ? view(bytes) : undefined;
  };
  const system = await prefix(7, 20, "system information");
  if (system) {
    const arch = system.getUint16(0, true);
    rows.push(
      ["Architecture", ARCHITECTURES[arch] ?? String(arch)],
      ["Processors", String(system.getUint8(6))],
      ["OS", `${system.getUint32(8, true)}.${system.getUint32(12, true)}.${system.getUint32(16, true)}`],
    );
  }
  const exception = await prefix(6, 12, "exception");
  if (exception) rows.push(
    ["Exception thread", String(exception.getUint32(0, true))],
    ["Exception code", `0x${exception.getUint32(8, true).toString(16).toUpperCase()}`],
  );
  const moduleList = streams.find((stream) => stream.type === 4);
  if (moduleList) await readModules(reader, moduleList, metadata, signal);
  const memory64 = await prefix(9, 16, "Memory64");
  if (memory64) rows.push(
    ["Memory64 ranges", memory64.getBigUint64(0, true).toString()],
    ["Memory64 data RVA", `0x${memory64.getBigUint64(8, true).toString(16).toUpperCase()}`],
  );
  await readMemoryRanges(reader, streams, metadata, signal);
  return metadata;
}
