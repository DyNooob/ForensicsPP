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

import { md5 } from "@noble/hashes/legacy.js";
import { bytesToHex, utf8ToBytes } from "@noble/hashes/utils.js";
import type { PcapTcpStream, PcapTcpStreamSegment, PcapTlsCertificate, PcapTlsHandshake } from "../../models";
import { sha256Bytes } from "../../utils/sha256";
import { parseX509Certificate } from "../../utils/x509";
import { contiguousTcpRuns, frameNumbersForRange, joinCapturedBytes, segmentAtOffset } from "./tcpSegments";

const MAX_HANDSHAKES_PER_DIRECTION = 128;
const MAX_CERTIFICATES = 32;

type HandshakeRecord = { bytes: Uint8Array; offset: number; version: number };

function uint16(bytes: Uint8Array, offset: number) {
  return offset + 2 <= bytes.length ? (bytes[offset] << 8) | bytes[offset + 1] : -1;
}

function uint24(bytes: Uint8Array, offset: number) {
  return offset + 3 <= bytes.length ? (bytes[offset] << 16) | (bytes[offset + 1] << 8) | bytes[offset + 2] : -1;
}

function versionName(value: number) {
  return ({
    0x0300: "SSL 3.0",
    0x0301: "TLS 1.0",
    0x0302: "TLS 1.1",
    0x0303: "TLS 1.2",
    0x0304: "TLS 1.3"
  } as Record<number, string>)[value] ?? `0x${value.toString(16).padStart(4, "0")}`;
}

function isGrease(value: number) {
  return (value & 0x0f0f) === 0x0a0a && (value & 0xff) === (value >>> 8);
}

function md5Text(value: string) {
  return bytesToHex(md5(utf8ToBytes(value)));
}

function extensionList(bytes: Uint8Array, offset: number, length: number) {
  const result: Array<{ type: number; bytes: Uint8Array }> = [];
  const end = Math.min(bytes.length, offset + length);
  let cursor = offset;
  while (cursor + 4 <= end) {
    const type = uint16(bytes, cursor);
    const size = uint16(bytes, cursor + 2);
    if (type < 0 || size < 0 || cursor + 4 + size > end) break;
    result.push({ type, bytes: bytes.slice(cursor + 4, cursor + 4 + size) });
    cursor += 4 + size;
  }
  return result;
}

function parseSni(bytes: Uint8Array) {
  if (bytes.length < 5) return "";
  let cursor = 2;
  while (cursor + 3 <= bytes.length) {
    const type = bytes[cursor];
    const size = uint16(bytes, cursor + 1);
    if (size < 0 || cursor + 3 + size > bytes.length) break;
    if (type === 0) return new TextDecoder("utf-8", { fatal: false }).decode(bytes.slice(cursor + 3, cursor + 3 + size));
    cursor += 3 + size;
  }
  return "";
}

function parseAlpn(bytes: Uint8Array) {
  if (bytes.length < 3) return [];
  const values: string[] = [];
  let cursor = 2;
  while (cursor < bytes.length) {
    const size = bytes[cursor];
    if (!size || cursor + 1 + size > bytes.length) break;
    values.push(new TextDecoder("latin1").decode(bytes.slice(cursor + 1, cursor + 1 + size)));
    cursor += 1 + size;
  }
  return values;
}

function parseSupportedGroups(bytes: Uint8Array) {
  if (bytes.length < 2) return [] as number[];
  const size = uint16(bytes, 0);
  const values: number[] = [];
  for (let cursor = 2; cursor + 1 < Math.min(bytes.length, 2 + size); cursor += 2) values.push(uint16(bytes, cursor));
  return values;
}

function parsePointFormats(bytes: Uint8Array) {
  if (!bytes.length) return [] as number[];
  return Array.from(bytes.slice(1, 1 + bytes[0]));
}

function parseClientSupportedVersions(bytes: Uint8Array) {
  if (!bytes.length) return [] as number[];
  const values: number[] = [];
  for (let cursor = 1; cursor + 1 < Math.min(bytes.length, 1 + bytes[0]); cursor += 2) values.push(uint16(bytes, cursor));
  return values;
}

function clientHello(body: Uint8Array) {
  if (body.length < 34) return null;
  const legacyVersion = uint16(body, 0);
  let cursor = 34;
  const sessionLength = body[cursor] ?? 0;
  cursor += 1 + sessionLength;
  if (cursor + 2 > body.length) return null;
  const cipherLength = uint16(body, cursor);
  cursor += 2;
  if (cipherLength < 0 || cursor + cipherLength > body.length || cipherLength % 2) return null;
  const ciphers: number[] = [];
  for (let index = 0; index < cipherLength; index += 2) ciphers.push(uint16(body, cursor + index));
  cursor += cipherLength;
  if (cursor >= body.length) return { legacyVersion, ciphers, extensions: [] as Array<{ type: number; bytes: Uint8Array }> };
  const compressionLength = body[cursor] ?? 0;
  cursor += 1 + compressionLength;
  if (cursor + 2 > body.length) return { legacyVersion, ciphers, extensions: [] as Array<{ type: number; bytes: Uint8Array }> };
  const extensionsLength = uint16(body, cursor);
  cursor += 2;
  const extensions = extensionsLength >= 0 ? extensionList(body, cursor, extensionsLength) : [];
  return { legacyVersion, ciphers, extensions };
}

function serverHello(body: Uint8Array) {
  if (body.length < 38) return null;
  const legacyVersion = uint16(body, 0);
  let cursor = 34;
  const sessionLength = body[cursor] ?? 0;
  cursor += 1 + sessionLength;
  if (cursor + 3 > body.length) return null;
  const cipher = uint16(body, cursor);
  cursor += 3;
  if (cursor + 2 > body.length) return { legacyVersion, cipher, extensions: [] as Array<{ type: number; bytes: Uint8Array }> };
  const extensionsLength = uint16(body, cursor);
  cursor += 2;
  const extensions = extensionsLength >= 0 ? extensionList(body, cursor, extensionsLength) : [];
  return { legacyVersion, cipher, extensions };
}

function parseCertificates(body: Uint8Array) {
  const certificates: PcapTlsCertificate[] = [];
  const hasListAt = (offset: number) => offset + 3 <= body.length && uint24(body, offset) === body.length - offset - 3;
  // TLS 1.3 adds a request context before the certificate vector and extensions after each entry.
  const tls13 = !hasListAt(0);
  const listOffset = tls13 ? 1 + (body[0] ?? 0) : 0;
  if (!hasListAt(listOffset)) return { certificates, certificatesPartial: true };

  let cursor = listOffset + 3;
  while (cursor < body.length && certificates.length < MAX_CERTIFICATES) {
    const size = uint24(body, cursor);
    const start = cursor + 3;
    const end = start + size;
    if (size <= 0 || end > body.length) break;
    const extensionSize = tls13 ? uint16(body, end) : 0;
    const next = tls13 ? end + 2 + extensionSize : end;
    if (extensionSize < 0 || next > body.length) break;

    const der = body.subarray(start, end);
    certificates.push({ size, sha256: sha256Bytes(der), ...parseX509Certificate(der) });
    cursor = next;
  }
  return { certificates, certificatesPartial: cursor < body.length || undefined };
}

function parseHandshakeRecords(
  stream: PcapTcpStream, direction: PcapTlsHandshake["direction"], segments: PcapTcpStreamSegment[],
  records: HandshakeRecord[], result: PcapTlsHandshake[],
) {
  const handshakeBytes = joinCapturedBytes(records);
  let recordIndex = 0;
  let recordStart = 0;
  let cursor = 0;
  const source = direction === "a-to-b" ? stream.endpointA : stream.endpointB;
  const destination = direction === "a-to-b" ? stream.endpointB : stream.endpointA;
  while (cursor + 4 <= handshakeBytes.length && result.length < MAX_HANDSHAKES_PER_DIRECTION) {
    const type = handshakeBytes[cursor];
    const size = uint24(handshakeBytes, cursor + 1);
    if (size < 0 || cursor + 4 + size > handshakeBytes.length) break;
    const body = handshakeBytes.subarray(cursor + 4, cursor + 4 + size);
    while (cursor >= recordStart + records[recordIndex].bytes.length) {
      recordStart += records[recordIndex].bytes.length;
      recordIndex += 1;
    }
    const record = records[recordIndex];
    const start = record.offset + cursor - recordStart;
    const segment = segmentAtOffset(segments, start);
    let lastRecordIndex = recordIndex;
    let lastRecordStart = recordStart;
    const end = cursor + 4 + size;
    while (end > lastRecordStart + records[lastRecordIndex].bytes.length) {
      lastRecordStart += records[lastRecordIndex].bytes.length;
      lastRecordIndex += 1;
    }
    const rawEnd = records[lastRecordIndex].offset + end - lastRecordStart;
    const base = {
      streamKey: stream.key,
      direction,
      timestamp: segment.timestamp,
      packetNo: segment.packetNo,
      frameNumbers: frameNumbersForRange(segments, cursor === recordStart ? start - 5 : start, rawEnd),
      source,
      destination,
      recordVersion: versionName(record.version)
    };
    if (type === 1) {
      const parsed = clientHello(body);
      if (parsed) {
        const extensionTypes = parsed.extensions.map((item) => item.type);
        const sni = parseSni(parsed.extensions.find((item) => item.type === 0)?.bytes ?? new Uint8Array());
        const alpn = parseAlpn(parsed.extensions.find((item) => item.type === 16)?.bytes ?? new Uint8Array());
        const versions = parseClientSupportedVersions(parsed.extensions.find((item) => item.type === 43)?.bytes ?? new Uint8Array());
        const groups = parseSupportedGroups(parsed.extensions.find((item) => item.type === 10)?.bytes ?? new Uint8Array());
        const pointFormats = parsePointFormats(parsed.extensions.find((item) => item.type === 11)?.bytes ?? new Uint8Array());
        const ja3 = [
          parsed.legacyVersion,
          parsed.ciphers.filter((value) => !isGrease(value)).join("-"),
          extensionTypes.filter((value) => !isGrease(value)).join("-"),
          groups.filter((value) => !isGrease(value)).join("-"),
          pointFormats.join("-")
        ].join(",");
        result.push({
          ...base,
          type: "ClientHello",
          negotiatedVersion: versions.length ? versions.map(versionName).join(", ") : versionName(parsed.legacyVersion),
          sni,
          alpn,
          cipherSuites: parsed.ciphers.map((value) => `0x${value.toString(16).padStart(4, "0")}`),
          extensions: extensionTypes.map((value) => String(value)),
          ja3,
          ja3Hash: md5Text(ja3),
          certificates: []
        });
      }
    } else if (type === 2) {
      const parsed = serverHello(body);
      if (parsed) {
        const extensionTypes = parsed.extensions.map((item) => item.type);
        const selectedVersionBytes = parsed.extensions.find((item) => item.type === 43)?.bytes;
        const selectedVersion = selectedVersionBytes && selectedVersionBytes.length >= 2 ? uint16(selectedVersionBytes, 0) : parsed.legacyVersion;
        const alpn = parseAlpn(parsed.extensions.find((item) => item.type === 16)?.bytes ?? new Uint8Array());
        const ja3s = [parsed.legacyVersion, parsed.cipher, extensionTypes.filter((value) => !isGrease(value)).join("-")].join(",");
        result.push({
          ...base,
          type: "ServerHello",
          negotiatedVersion: versionName(selectedVersion),
          sni: "",
          alpn,
          cipherSuites: [`0x${parsed.cipher.toString(16).padStart(4, "0")}`],
          extensions: extensionTypes.map((value) => String(value)),
          ja3s,
          ja3sHash: md5Text(ja3s),
          certificates: []
        });
      }
    } else if (type === 11) {
      result.push({
        ...base,
        type: "Certificate",
        negotiatedVersion: "",
        sni: "",
        alpn: [],
        cipherSuites: [],
        extensions: [],
        ...parseCertificates(body)
      });
    }
    cursor += 4 + size;
  }
}

function parseContiguousSegments(
  stream: PcapTcpStream, direction: PcapTlsHandshake["direction"], segments: PcapTcpStreamSegment[], result: PcapTlsHandshake[],
) {
  const bytes = joinCapturedBytes(segments);
  const startOffset = segments[0].streamOffset;
  const records: HandshakeRecord[] = [];
  const finishRecords = () => {
    if (!records.length) return;
    parseHandshakeRecords(stream, direction, segments, records, result);
    records.length = 0;
  };

  for (let cursor = 0; cursor + 5 <= bytes.length && result.length < MAX_HANDSHAKES_PER_DIRECTION;) {
    const type = bytes[cursor];
    const version = uint16(bytes, cursor + 1);
    const length = uint16(bytes, cursor + 3);
    if (type < 20 || type > 24 || version < 0x0300 || version > 0x0304 || length > 18_432) {
      finishRecords();
      cursor += 1;
      continue;
    }

    const payloadStart = cursor + 5;
    const end = payloadStart + length;
    if (end > bytes.length) break;
    if (type === 22 && length > 0) {
      records.push({ bytes: bytes.subarray(payloadStart, end), offset: startOffset + payloadStart, version });
    } else {
      finishRecords();
    }
    cursor = end;
  }
  finishRecords();
}

function parseHandshakeDirection(stream: PcapTcpStream, direction: PcapTlsHandshake["direction"]) {
  const result: PcapTlsHandshake[] = [];
  for (const segments of contiguousTcpRuns(stream.segments, direction)) {
    parseContiguousSegments(stream, direction, segments, result);
    if (result.length >= MAX_HANDSHAKES_PER_DIRECTION) break;
  }
  return result;
}

export function parseTlsFromTcpStreams(streams: PcapTcpStream[]) {
  return streams.flatMap((stream) => [
    ...parseHandshakeDirection(stream, "a-to-b"),
    ...parseHandshakeDirection(stream, "b-to-a")
  ]).sort((left, right) => left.timestamp.localeCompare(right.timestamp) || left.streamKey.localeCompare(right.streamKey));
}

