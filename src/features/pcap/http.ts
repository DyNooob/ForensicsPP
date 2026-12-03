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

import type { PcapExtractedFile, PcapHttpItem, PcapTcpStream, PcapTcpStreamSegment } from "../../models";
import { findHeaderEnd, findLine, MAX_START_LINE_BYTES, readChunkedBody } from "../http/framing";
import { fileSignatureForBytes, previewText } from "../../utils/binary";
import { contiguousTcpRuns, frameNumbersForRange, joinCapturedBytes, segmentAtOffset } from "./tcpSegments";

const MAX_MESSAGES_PER_DIRECTION = 5000;
const PREVIEW_BYTES = 4096;
const latin = new TextDecoder("latin1");
const utf8 = new TextDecoder();
const empty = new Uint8Array();

type Direction = PcapTcpStreamSegment["direction"];
type Fields = Map<string, string[]>;
type Framing = NonNullable<PcapExtractedFile["framing"]>;
type Body = {
  bytes: Uint8Array;
  size: number;
  end: number;
  state: NonNullable<PcapHttpItem["bodyState"]>;
  expectedSize?: number;
  framing?: Framing;
};

function readStartLine(line: string) {
  const request = /^([A-Z][A-Z0-9!#$%&'*+.^_`|~-]*)[ \t]+([^ \t]+)[ \t]+HTTP\/1\.[01]$/.exec(line);
  if (request) return { method: request[1], path: request[2], status: null };
  const response = /^HTTP\/1\.[01][ \t]+([1-5][0-9]{2})(?:[ \t]|$)/.exec(line);
  return response ? { method: "RESPONSE", path: "--", status: Number(response[1]) } : null;
}

function headerFields(lines: string[]): Fields | null {
  const fields: Fields = new Map();
  for (const line of lines) {
    if (!line) break;
    const separator = line.indexOf(":");
    const name = line.slice(0, separator);
    if (separator < 1 || !/^[!#$%&'*+.^_`|~a-z\d-]+$/i.test(name) || line.includes("\r")) return null;
    const key = name.toLowerCase();
    const values = fields.get(key) ?? [];
    values.push(line.slice(separator + 1).trim());
    fields.set(key, values);
  }
  return fields;
}

function headerDetails(firstLine: string, fields: Fields | null) {
  const start = readStartLine(firstLine);
  const field = (name: string) => fields?.get(name)?.[0] || "--";
  const method = start?.method ?? "--";
  const path = start?.path ?? "--";
  const host = field("host");
  const userAgent = field("user-agent");
  const contentType = field("content-type");
  const risk = [
    host !== "--" ? "cleartext HTTP" : "",
    /^Basic\s+/i.test(field("authorization")) ? "Basic auth in cleartext" : "",
    /(?:session|token|auth|sid|jwt)/i.test(field("cookie")) ? "session cookie in cleartext" : "",
    /password|passwd|pwd|token|secret|api[_-]?key/i.test(path) ? "sensitive parameter path" : "",
    /(?:\.\.\/|%2e%2e%2f|%252e%252e)/i.test(path) ? "path traversal marker" : "",
    /%25[0-9a-f]{2}/i.test(path) ? "double-encoded URL" : "",
    /^(?:\d{1,3}\.){3}\d{1,3}$/.test(host) ? "IP host" : "",
    /xn--/i.test(host) ? "punycode host" : "",
    /application\/(?:octet-stream|x-msdownload|zip|pdf)|image\/|audio\/|video\//i.test(contentType) ? "download-like content" : "",
    start?.status && start.status >= 400 ? `HTTP ${start.status}` : "",
  ].filter(Boolean);
  return { method, path, host, userAgent, contentType, risk };
}

/** Fast packet-list classification. The stream pass validates framing and owns extraction. */
export function inspectHttpPrefix(bytes: Uint8Array) {
  if (bytes[0] < 0x41 || bytes[0] > 0x5a || !bytes.length) return null;
  const end = Math.min(bytes.length, MAX_START_LINE_BYTES);
  const startLine = findLine(bytes, 0, end);
  if (!startLine && bytes.length > end) return null;
  const firstLine = latin.decode(bytes.subarray(0, startLine?.end ?? end));
  if (!readStartLine(firstLine)) return null;
  const block = latin.decode(bytes.subarray(0, PREVIEW_BYTES)).split(/\r?\n\r?\n/, 1)[0];
  return { firstLine, ...headerDetails(firstLine, headerFields(block.split(/\r?\n/).slice(1))) };
}

function findMessage(bytes: Uint8Array, start: number) {
  let cursor = start;
  while (cursor < bytes.length) {
    const line = findLine(bytes, cursor);
    if (!line) return null;
    if (line.end - cursor <= MAX_START_LINE_BYTES) {
      const text = latin.decode(bytes.subarray(cursor, line.end));
      const token = readStartLine(text);
      if (token) return { offset: cursor, next: line.next, text, ...token };
    }
    cursor = line.next;
  }
  return null;
}

function contentLength(fields: Fields) {
  const values = fields.get("content-length")?.flatMap((value) => value.split(",").map((entry) => entry.trim()));
  if (!values) return undefined;
  if (!values.every((value) => /^\d+$/.test(value))) return null;
  const size = Number(values[0]);
  return Number.isSafeInteger(size) && values.every((value) => Number(value) === size) ? size : null;
}

function readBody(bytes: Uint8Array, start: number, fields: Fields | null, status: number | null, noBody: boolean, closed: boolean): Body {
  if (noBody) return { bytes: empty, size: 0, end: start, state: "complete", expectedSize: 0 };

  const transfer = fields?.get("transfer-encoding")?.flatMap((value) => value.split(",").map((item) => item.trim().toLowerCase()));
  const length = fields ? contentLength(fields) : null;
  if (transfer?.length === 1 && transfer[0] === "chunked" && length === undefined) {
    return { ...readChunkedBody(bytes, start, PREVIEW_BYTES), framing: "chunked" };
  }
  if (!fields || transfer || length === null) {
    return { bytes: bytes.subarray(start), size: bytes.length - start, end: bytes.length, state: "unverified" };
  }
  if (length !== undefined) {
    const size = Math.min(length, bytes.length - start);
    return { bytes: bytes.subarray(start, start + size), size, end: start + size, expectedSize: length,
      state: size === length ? "complete" : "partial", framing: "content-length" };
  }
  if (status === null) return { bytes: empty, size: 0, end: start, state: "complete", expectedSize: 0 };
  return { bytes: bytes.subarray(start), size: bytes.length - start, end: bytes.length,
    state: closed ? "complete" : "unverified", framing: "connection-close" };
}

function filenameFromDisposition(value: string | undefined) {
  if (!value) return undefined;
  const parameters = new Map<string, string>();
  for (const match of value.matchAll(/;\s*([^=;\s]+)\s*=\s*(?:"((?:\\.|[^"\\])*)"|([^;]*))/g)) {
    const name = match[1].toLowerCase();
    if (!parameters.has(name)) parameters.set(name, match[2]?.replace(/\\(.)/g, "$1") ?? match[3].trim());
  }
  const extended = parameters.get("filename*")?.match(/^utf-8'[^']*'(.*)$/i);
  if (extended) {
    try { return decodeURIComponent(extended[1]); } catch { /* Retain the ordinary filename when extended encoding is unreadable. */ }
  }
  return parameters.get("filename");
}

function extractFile(item: PcapHttpItem, body: Body, fields: Fields | null): PcapExtractedFile | null {
  if (body.state !== "complete" || !body.framing || body.size === 0) return null;
  const disposition = fields?.get("content-disposition")?.[0];
  const signature = fileSignatureForBytes(body.bytes)?.label ?? "Binary";
  const pathName = item.path.split("?")[0].split("/").pop();
  const pathHasExtension = Boolean(pathName && /\.(?:zip|rar|7z|pdf|png|jpe?g|gif|exe|dll|apk|jar|docx|xlsx|sqlite|db)$/i.test(pathName));
  const knownType = /application\/(?:octet-stream|x-msdownload|zip|pdf|json)|image\/|audio\/|video\//i.test(item.contentType);
  if (signature === "Binary" && !/^attachment\b/i.test(disposition ?? "") && !knownType && !pathHasExtension) return null;
  const candidate = filenameFromDisposition(disposition) || (pathHasExtension ? pathName : undefined);
  const leaf = candidate?.split(/[\\/]/).pop()?.replace(/[\u0000-\u001f\u007f:*?"<>|]/g, "_").trim().replace(/[. ]+$/, "");
  return {
    packetNo: item.packetNo, timestamp: item.timestamp, source: item.source, destination: item.destination,
    host: item.host, path: item.path, contentType: item.contentType, framing: body.framing,
    filename: leaf || `http-packet-${item.packetNo}.bin`, size: body.size, sha256: "", signature,
    preview: previewText(body.bytes, 2048),
    risk: [
      /executable|PE|EXE|DLL/i.test(signature) ? "executable payload" : "",
      /application\/octet-stream|application\/x-msdownload/i.test(item.contentType) ? "binary download" : "",
      /\.(?:exe|dll|scr|ps1|vbs|js|hta|bat|cmd)$/i.test(item.path) ? "risky extension path" : "",
    ].filter(Boolean),
    bytes: body.framing === "chunked" ? body.bytes : body.bytes.slice(),
  };
}

function beginning(run: PcapTcpStreamSegment[] | undefined) {
  if (!run) return null;
  const parts: { bytes: Uint8Array }[] = [];
  let remaining = MAX_START_LINE_BYTES;
  for (const { bytes } of run) {
    parts.push({ bytes: bytes.subarray(0, remaining) });
    remaining -= bytes.length;
    if (remaining <= 0) break;
  }
  return findMessage(joinCapturedBytes(parts), 0);
}

function parseDirection(stream: PcapTcpStream, direction: Direction, runs: PcapTcpStreamSegment[][], requests?: PcapHttpItem[]) {
  const source = direction === "a-to-b" ? stream.endpointA : stream.endpointB;
  const destination = direction === "a-to-b" ? stream.endpointB : stream.endpointA;
  const finSequence = direction === "a-to-b" ? stream.finSequenceAtoB : stream.finSequenceBtoA;
  const items: PcapHttpItem[] = [];
  const files: PcapExtractedFile[] = [];
  let paired = 0;
  let tunnel = false;

  for (const run of runs) {
    const bytes = joinCapturedBytes(run);
    const last = run[run.length - 1];
    const closed = run === runs.at(-1) && finSequence === ((last.sequence + last.bytes.length) >>> 0);
    let cursor = 0;
    while (cursor < bytes.length && items.length < MAX_MESSAGES_PER_DIRECTION) {
      const message = findMessage(bytes, cursor);
      if (!message) break;
      const headerEnd = findHeaderEnd(bytes, message.next);
      const fields = headerEnd === null ? null : headerFields(latin.decode(bytes.subarray(message.next, headerEnd)).split(/\r?\n/));
      const details = headerDetails(message.text, fields);
      const segment = segmentAtOffset(run, run[0].streamOffset + message.offset);
      const { status } = message;
      const isResponse = status !== null;
      const informational = status !== null && status < 200;
      const pending = isResponse ? requests?.[paired] : undefined;
      const request = pending && pending.packetNo <= segment.packetNo ? pending : undefined;
      if (request && (!informational || status === 101)) paired += 1;
      tunnel = status === 101 || (request?.method === "CONNECT" && status !== null && status >= 200 && status < 300);
      const noBody = tunnel || informational || status === 204 || status === 304 || request?.method === "HEAD";
      const body: Body = headerEnd === null
        ? { bytes: empty, size: 0, end: bytes.length, state: "partial" }
        : readBody(bytes, headerEnd, fields, status, noBody, closed);
      const identifiedEnd = headerEnd === null ? message.next : body.state === "unverified" ? headerEnd : body.end;
      const item: PcapHttpItem = {
        packetNo: segment.packetNo, timestamp: segment.timestamp, source, destination,
        frameNumbers: frameNumbersForRange(run, run[0].streamOffset + message.offset, run[0].streamOffset + identifiedEnd),
        ...details, host: details.host === "--" && request ? request.host : details.host, path: request?.path ?? details.path,
        line: message.text, bodySize: body.size, bodyState: body.state, expectedBodySize: body.expectedSize,
        bodyPreview: utf8.decode(body.bytes.subarray(0, PREVIEW_BYTES)),
        bodySha256: "--", streamKey: stream.key,
        headers: latin.decode(bytes.subarray(message.offset, Math.min(headerEnd ?? bytes.length, message.offset + PREVIEW_BYTES))).trimEnd(),
        role: isResponse ? "response" : "request",
      };
      items.push(item);
      const file = extractFile(item, body, fields);
      if (file) files.push(file);
      cursor = body.end;
      if (tunnel) break;
    }
    if (tunnel || items.length >= MAX_MESSAGES_PER_DIRECTION) break;
  }
  return { items, files };
}

export function parseHttpFromTcpStreams(streams: PcapTcpStream[]) {
  const items: PcapHttpItem[] = [];
  const files: PcapExtractedFile[] = [];
  for (const stream of streams) {
    if (!stream.segments.length) continue;
    const runs = { "a-to-b": [...contiguousTcpRuns(stream.segments, "a-to-b")], "b-to-a": [...contiguousTcpRuns(stream.segments, "b-to-a")] };
    const left = beginning(runs["a-to-b"][0]);
    const right = beginning(runs["b-to-a"][0]);
    const reverse = right?.status === null && left?.status != null;
    const first = reverse ? "b-to-a" : "a-to-b";
    const second = reverse ? "a-to-b" : "b-to-a";
    const requestFirst = (reverse ? right : left)?.status === null;
    const responseSecond = (reverse ? left : right)?.status != null;
    const a = parseDirection(stream, first, runs[first]);
    const queue = requestFirst && responseSecond && !stream.segments.some((segment) => segment.gapBefore)
      ? a.items.filter((item) => item.role === "request") : undefined;
    const b = parseDirection(stream, second, runs[second], queue);
    items.push(...a.items, ...b.items);
    files.push(...a.files, ...b.files);
  }
  return { items, files };
}
