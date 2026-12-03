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

const headerSize = 256;
const vectorSize = 65536 * 8;

/** ip2region XDB v3 stores IPv4 endpoints in little-endian order and IPv6 in network order. */
export function createXdbSearch(data: Uint8Array, family: 4 | 6) {
  const addressSize = family === 4 ? 4 : 16;
  const segmentSize = addressSize * 2 + 6;
  const blockStart = headerSize + vectorSize;
  if (data.byteLength < blockStart + segmentSize) throw new Error("lookup data pack: invalid");

  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const firstSegment = view.getUint32(8, true);
  const lastSegment = view.getUint32(12, true);
  if (view.getUint16(0, true) !== 3 || view.getUint16(16, true) !== family
    || firstSegment < blockStart || lastSegment < firstSegment
    || lastSegment + segmentSize > data.byteLength || (lastSegment - firstSegment) % segmentSize !== 0) {
    throw new Error("lookup data pack: invalid");
  }

  const decoder = new TextDecoder();
  const compare = (address: Uint8Array, offset: number) => {
    for (let i = 0; i < addressSize; i++) {
      const byte = data[offset + (family === 4 ? addressSize - 1 - i : i)];
      if (address[i] !== byte) return address[i] - byte;
    }
    return 0;
  };

  return (address: Uint8Array) => {
    if (address.byteLength !== addressSize) return "";
    const vector = headerSize + ((address[0] << 8) | address[1]) * 8;
    const start = view.getUint32(vector, true);
    const rawEnd = view.getUint32(vector + 4, true);
    // The upstream final vector uses a one-past-end sentinel.
    const end = rawEnd === lastSegment + segmentSize && vector === blockStart - 8 ? lastSegment : rawEnd;
    if (!start && !end) return "";
    if (start < firstSegment || end > lastSegment || end < start
      || (start - firstSegment) % segmentSize !== 0 || (end - firstSegment) % segmentSize !== 0) {
      throw new Error("lookup data pack: invalid");
    }
    let low = 0;
    let high = (end - start) / segmentSize;
    while (low <= high) {
      const middle = (low + high) >>> 1;
      const offset = start + middle * segmentSize;
      if (compare(address, offset) < 0) high = middle - 1;
      else if (compare(address, offset + addressSize) > 0) low = middle + 1;
      else {
        const length = view.getUint16(offset + addressSize * 2, true);
        const pointer = view.getUint32(offset + addressSize * 2 + 2, true);
        if (!length || pointer < blockStart || pointer + length > firstSegment) throw new Error("lookup data pack: invalid");
        return decoder.decode(data.subarray(pointer, pointer + length));
      }
    }
    return "";
  };
}
