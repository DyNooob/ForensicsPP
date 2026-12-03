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
  if (node.tag !== 0x06 || node.contentStart >= node.end) return "";
  const first = bytes[node.contentStart];
  const parts = [Math.floor(first / 40), first % 40];
  let value = 0;
  for (let cursor = node.contentStart + 1; cursor < node.end; cursor += 1) {
    value = value * 128 + (bytes[cursor] & 0x7f);
    if ((bytes[cursor] & 0x80) === 0) {
      parts.push(value);
      value = 0;
    }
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

function decodeDerString(bytes: Uint8Array, node: DerNode) {
  const raw = bytes.subarray(node.contentStart, node.end);
  try {
    if (node.tag === 0x1e) return new TextDecoder("utf-16be").decode(raw);
    if (node.tag === 0x0c) return new TextDecoder("utf-8").decode(raw);
  } catch {
    // Fall back to byte-preserving ASCII-ish decoding below.
  }
  return Array.from(raw, (byte) => byte >= 0x20 && byte <= 0x7e ? String.fromCharCode(byte) : "").join("");
}

function decodeName(bytes: Uint8Array, node: DerNode) {
  if (node.tag !== 0x30) return "--";
  const parts: string[] = [];
  for (const set of derChildren(bytes, node)) {
    for (const sequence of derChildren(bytes, set)) {
      const fields = derChildren(bytes, sequence);
      if (fields.length < 2) continue;
      const oid = decodeOid(bytes, fields[0]);
      const value = decodeDerString(bytes, fields[1]);
      if (value) parts.push(`${oidLabels[oid] ?? oid}=${value}`);
    }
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
