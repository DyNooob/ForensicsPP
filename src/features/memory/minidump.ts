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

type MinidumpStream = { type: number; size: number; rva: number };
type MinidumpMetadata = {
  rows: Array<[string, string]>;
  modules: MemoryModule[];
  warnings: string[];
};

const HEADER_SIZE = 32;
const DIRECTORY_ENTRY_SIZE = 12;
const MODULE_ENTRY_SIZE = 108;
const MAX_STREAMS = 4096;
const MAX_MODULES = 8192;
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
  return metadata;
}
