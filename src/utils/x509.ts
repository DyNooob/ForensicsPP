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

import type { X509CertificateFields } from "../models";

type DerNode = { tag: number; start: number; contentStart: number; end: number };

function hex(bytes: Uint8Array, offset: number, length: number, maximum: number) {
  const visible = bytes.subarray(offset, Math.min(bytes.length, offset + Math.min(length, maximum)));
  return Array.from(visible, (byte) => byte.toString(16).padStart(2, "0").toUpperCase()).join("") + (length > visible.length ? "…" : "");
}

function readDerNode(bytes: Uint8Array, offset: number, limit: number): DerNode | null {
  if (offset < 0 || offset + 2 > limit || limit > bytes.length) return null;
  const tag = bytes[offset];
  let cursor = offset + 1;
  const firstLength = bytes[cursor++];
  let length = 0;
  if ((firstLength & 0x80) === 0) length = firstLength;
  else {
    const count = firstLength & 0x7f;
    if (!count || count > 4 || cursor + count > limit) return null;
    for (let index = 0; index < count; index += 1) length = length * 256 + bytes[cursor + index];
    cursor += count;
  }
  const end = cursor + length;
  if (end > limit || end < cursor) return null;
  return { tag, start: offset, contentStart: cursor, end };
}

function derChildren(bytes: Uint8Array, node: DerNode) {
  const output: DerNode[] = [];
  let cursor = node.contentStart;
  while (cursor < node.end && output.length < 256) {
    const child = readDerNode(bytes, cursor, node.end);
    if (!child || child.end <= cursor) return [];
    output.push(child);
    cursor = child.end;
  }
  return cursor === node.end ? output : [];
}

function decodeOid(bytes: Uint8Array, node: DerNode) {
  const length = node.end - node.contentStart;
  if (node.tag !== 0x06 || length === 0 || length > 128 || (bytes[node.end - 1] & 0x80)) return "";
  const parts: bigint[] = [];
  let value = 0n;
  for (let cursor = node.contentStart; cursor < node.end; cursor += 1) {
    const byte = bytes[cursor];
    if (value === 0n && byte === 0x80) return ""; // Redundant leading base-128 group.
    value = (value << 7n) | BigInt(byte & 0x7f);
    if (byte & 0x80) continue;
    if (parts.length === 0) {
      const firstArc = value >= 80n ? 2n : value / 40n;
      parts.push(firstArc, value - firstArc * 40n);
    } else {
      parts.push(value);
    }
    value = 0n;
  }
  return parts.join(".");
}

const oidLabels: Record<string, string> = {
  "2.5.4.3": "CN",
  "2.5.4.6": "C",
  "2.5.4.7": "L",
  "2.5.4.8": "ST",
  "2.5.4.10": "O",
  "2.5.4.11": "OU",
  "1.2.840.113549.1.9.1": "emailAddress"
};

const utf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
const utf16be = new TextDecoder("utf-16be", { fatal: true, ignoreBOM: true });
const utf8Encoder = new TextEncoder();

function decodeUniversalString(raw: Uint8Array): string | null {
  if (raw.length % 4 !== 0) return null;
  const view = new DataView(raw.buffer, raw.byteOffset, raw.byteLength);
  let text = "";
  for (let offset = 0; offset < view.byteLength; offset += 4) {
    const codePoint = view.getUint32(offset);
    if (codePoint > 0x10ffff || (codePoint >= 0xd800 && codePoint <= 0xdfff)) return null;
    text += String.fromCodePoint(codePoint);
  }
  return text;
}

function decodeDerString(raw: Uint8Array, tag: number): string | null {
  try {
    if (tag === 0x0c) return utf8.decode(raw);
    if (tag === 0x1c) return decodeUniversalString(raw);
    if (tag === 0x1e) {
      const text = utf16be.decode(raw);
      return /[\u{10000}-\u{10ffff}]/u.test(text) ? null : text;
    }
  } catch {
    return null;
  }
  // NumericString, PrintableString, TeletexString (ASCII subset), IA5String, VisibleString.
  if ([0x12, 0x13, 0x14, 0x16, 0x1a].includes(tag) && raw.every((byte) => byte < 0x80)) return utf8.decode(raw);
  return null;
}

function escapeNameValue(text: string) {
  return text.replace(/[\\",+=<>;]|^#|^ | $/g, "\\$&")
    .replace(/[\p{Cc}\p{Bidi_Control}\u2028\u2029]/gu, (character) =>
      Array.from(utf8Encoder.encode(character), (byte) => `\\${byte.toString(16).padStart(2, "0").toUpperCase()}`).join(""));
}

function decodeName(bytes: Uint8Array, node: DerNode) {
  if (node.tag !== 0x30) return "--";
  const parts: string[] = [];
  for (const set of derChildren(bytes, node)) {
    if (set.tag !== 0x31) continue;
    const relativeName: string[] = [];
    for (const sequence of derChildren(bytes, set)) {
      if (sequence.tag !== 0x30) continue;
      const fields = derChildren(bytes, sequence);
      if (fields.length !== 2) continue;
      const [type, value] = fields;
      const oid = decodeOid(bytes, type);
      if (!oid) continue;
      const text = decodeDerString(bytes.subarray(value.contentStart, value.end), value.tag);
      const formatted = text === null ? `#${hex(bytes, value.start, value.end - value.start, 128)}` : escapeNameValue(text);
      relativeName.push(`${oidLabels[oid] ?? oid}=${formatted}`);
    }
    if (relativeName.length) parts.push(relativeName.join("+"));
  }
  return parts.join(", ") || "--";
}

function decodeTime(bytes: Uint8Array, node: DerNode) {
  const content = bytes.subarray(node.contentStart, node.end);
  if (content.length > 32) return "--";
  const raw = String.fromCharCode(...content);
  const utc = node.tag === 0x17;
  const match = utc ? /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(raw)
    : node.tag === 0x18 ? /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(raw) : null;
  if (!match) return raw || "--";
  const [, encodedYear, month, day, hour, minute, second = "00"] = match;
  const year = utc ? `${Number(encodedYear) >= 50 ? "19" : "20"}${encodedYear}` : encodedYear;
  const iso = `${year}-${month}-${day}T${hour}:${minute}:${second}.000Z`;
  const parsed = new Date(iso);
  // JavaScript can roll invalid days into the following month. Keep the captured value in that case.
  return Number.isFinite(parsed.getTime()) && parsed.toISOString() === iso ? iso : raw;
}

export function parseX509Certificate(certificate: Uint8Array): X509CertificateFields {
  const root = readDerNode(certificate, 0, certificate.length);
  if (!root || root.tag !== 0x30 || root.end !== certificate.length) return { subject: "--", issuer: "--", serial: "--", validFrom: "--", validTo: "--" };
  const rootChildren = derChildren(certificate, root);
  const tbs = rootChildren[0];
  if (!tbs || tbs.tag !== 0x30) return { subject: "--", issuer: "--", serial: "--", validFrom: "--", validTo: "--" };
  const fields = derChildren(certificate, tbs);
  let cursor = fields[0]?.tag === 0xa0 ? 1 : 0;
  const serialNode = fields[cursor++];
  cursor += 1; // signature AlgorithmIdentifier
  const issuerNode = fields[cursor++];
  const validityNode = fields[cursor++];
  const subjectNode = fields[cursor++];
  const validity = validityNode ? derChildren(certificate, validityNode) : [];
  return {
    serial: serialNode?.tag === 0x02 ? hex(certificate, serialNode.contentStart, serialNode.end - serialNode.contentStart, 128) : "--",
    issuer: issuerNode ? decodeName(certificate, issuerNode) : "--",
    subject: subjectNode ? decodeName(certificate, subjectNode) : "--",
    validFrom: validity[0] ? decodeTime(certificate, validity[0]) : "--",
    validTo: validity[1] ? decodeTime(certificate, validity[1]) : "--"
  };
}
