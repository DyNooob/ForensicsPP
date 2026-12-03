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

export function readClassicLinkType(view: DataView, little: boolean) {
  return view.getUint16(little ? 20 : 22, little);
}

export function pcapngTicksPerMs(resolution = 6) {
  const ticksPerSecond = resolution & 0x80 ? 2 ** (resolution & 0x7f) : 10 ** resolution;
  return ticksPerSecond / 1000;
}

export const PCAPNG_SECTION_HEADER = 0x0a0d0d0a;

export type PcapngInterface = { linkType: number; snaplen: number; ticksPerMs: number; offsetMs: number };

export function readPcapngInterfaceHeader(view: DataView, offset: number, little: boolean): PcapngInterface {
  return {
    linkType: view.getUint16(offset + 8, little),
    snaplen: view.getUint32(offset + 12, little),
    ticksPerMs: pcapngTicksPerMs(),
    offsetMs: 0,
  };
}

export function isPcapngFrameBlock(type: number): type is 2 | 3 | 6 {
  return type === 2 || type === 3 || type === 6;
}

export function pcapngMinimumBlockLength(type: number) {
  switch (type) {
    case PCAPNG_SECTION_HEADER: return 28;
    case 1: return 20;
    case 2:
    case 6: return 32;
    case 3: return 16;
    default: return 12;
  }
}

function readPcapngTimeMs(view: DataView, offset: number, little: boolean, ticksPerMs: number, offsetMs: number) {
  // The two words are individually endian-aware, with the high word stored first.
  const ticks = view.getUint32(offset, little) * 0x100000000 + view.getUint32(offset + 4, little);
  const timestampMs = ticks / ticksPerMs + offsetMs;
  return Math.abs(timestampMs) <= 8.64e15 ? timestampMs : null;
}

/** Reads frame metadata from a block whose length and trailer have been checked. */
export function readPcapngFrameHeader(
  view: DataView, offset: number, length: number, type: 2 | 3 | 6, little: boolean, interfaces: readonly PcapngInterface[],
) {
  const simple = type === 3;
  const interfaceId = simple ? 0 : type === 2 ? view.getUint16(offset + 8, little) : view.getUint32(offset + 8, little);
  const iface = interfaces[interfaceId];
  if (!iface) return null;

  const original = view.getUint32(offset + (simple ? 8 : 24), little);
  const captured = simple ? Math.min(original, iface.snaplen || original) : view.getUint32(offset + 20, little);
  const dataOffset = simple ? 12 : 28;
  const packetEnd = dataOffset + Math.ceil(captured / 4) * 4;
  const trailerOffset = length - 4;
  // Timed blocks may have options after padding. Simple blocks only hold the frame.
  if (packetEnd > trailerOffset || (simple && packetEnd !== trailerOffset)) return null;

  return {
    interfaceId, captured, original, dataOffset, linkType: iface.linkType,
    timestampMs: simple ? null : readPcapngTimeMs(view, offset + 12, little, iface.ticksPerMs, iface.offsetMs),
  };
}
