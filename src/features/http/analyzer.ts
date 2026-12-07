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

import { readChunkedBody } from "./framing";

/** Half-open UTF-16 offsets for pasted text, or byte offsets for an imported file. */
export type HttpSourceRange = { start: number; end: number };
type HeaderRow = HttpSourceRange & { name: string; value: string };
type ParamRow = { source: "Query" | "Form"; name: string; value: string };
type CookieRow = { source: "Cookie" | "Set-Cookie"; name: string; value: string; attributes: string };
export type ResponseTo = "unknown" | "HEAD" | "CONNECT";

export type HttpPayload = {
  bytes: Uint8Array;
  text: string | null;
  charset?: string;
};

type HttpMessage = {
  kind: "request" | "response" | "unknown";
  startLine: string;
  methodOrStatus: string;
  target: string;
  version: string;
  headers: HeaderRow[];
  params: ParamRow[];
  cookies: CookieRow[];
  body: string;
  trailingData: string;
  trailingBytes: number;
  payload: HttpPayload;
  trailingPayload: HttpPayload;
  wireBody: Uint8Array | null;
  wireBodyBytes: number | null;
  contentCodings: string[];
  trailers: HeaderRow[];
  host: string;
  contentType: string;
  contentCharset?: string;
  contentLength: string;
  expectedBodyLength: string | null;
  bodyBytes: number;
  lengthStatus: "match" | "mismatch" | "invalid" | "transfer-encoded" | "unspecified"
    | "chunked-complete" | "chunked-partial" | "chunked-invalid"
    | "incomplete-headers" | "bodyless" | "forbidden-framing" | "unexpected-data" | "tunnel" | "upgrade";
};

function parseParams(value: string, source: ParamRow["source"]): ParamRow[] {
  return Array.from(new URLSearchParams(`?${value}`), ([name, decoded]) => ({ source, name, value: decoded }));
}

function parseCookies(headers: HeaderRow[]): CookieRow[] {
  const rows: CookieRow[] = [];
  headers.forEach((header) => {
    const lower = header.name.toLowerCase();
    if (lower === "cookie") {
      header.value.split(";").map((part) => part.trim()).filter(Boolean).forEach((part) => {
        const index = part.indexOf("=");
        rows.push({
          source: "Cookie",
          name: index >= 0 ? part.slice(0, index).trim() : part,
          value: index >= 0 ? part.slice(index + 1).trim() : "",
          attributes: ""
        });
      });
    }
    if (lower === "set-cookie") {
      const parts = header.value.split(";").map((part) => part.trim()).filter(Boolean);
      const first = parts.shift() ?? "";
      const index = first.indexOf("=");
      rows.push({
        source: "Set-Cookie",
        name: index >= 0 ? first.slice(0, index).trim() : first,
        value: index >= 0 ? first.slice(index + 1).trim() : "",
        attributes: parts.join("; ")
      });
    }
  });
  return rows;
}

const utf8 = new TextDecoder("utf-8", { ignoreBOM: true });
const strictUtf8 = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true });
// Each byte maps to one code unit. Use this only to index line separators.
const byteLineIndex = new TextDecoder("windows-1252");
const encoder = new TextEncoder();
const empty = new Uint8Array();
const latin1Label = /^(?:iso[-_]?8859-1(?::1987)?|latin-?1|l1|iso-ir-100|(?:ibm|cp)819|csisolatin1)$/i;
const asciiLabel = /^(?:us-ascii|ascii|iso-ir-6|ansi_x3\.4-1968|csascii)$/i;

function declaredCharset(contentType: string) {
  const parameters = /;[\t ]*([!#$%&'*+.^_`|~0-9A-Za-z-]+)[\t ]*=[\t ]*(?:"((?:[^"\\]|\\.)*)"|([!#$%&'*+.^_`|~0-9A-Za-z-]+))/g;
  for (const parameter of contentType.matchAll(parameters)) {
    if (parameter[1].toLowerCase() === "charset") {
      return (parameter[2]?.replace(/\\(.)/g, "$1") ?? parameter[3]).trim() || undefined;
    }
  }
  return undefined;
}

function decodeHttpText(bytes: Uint8Array, charset?: string) {
  if (!charset) return strictUtf8.decode(bytes);
  if (asciiLabel.test(charset)) return bytes.some(byte => byte >= 0x80) ? null : strictUtf8.decode(bytes);
  if (latin1Label.test(charset)) {
    // TextDecoder maps ISO-8859-1 labels to Windows-1252. Preserve the HTTP declaration.
    const lines: string[] = [];
    for (let offset = 0; offset < bytes.length; offset += 8192) {
      lines.push(String.fromCharCode(...bytes.subarray(offset, offset + 8192)));
    }
    return lines.join("");
  }
  const label = charset.toLowerCase() === "utf-16"
    ? (bytes[0] === 0xff && bytes[1] === 0xfe ? "utf-16le" : "utf-16be")
    : charset;
  return new TextDecoder(label, { fatal: true, ignoreBOM: true }).decode(bytes);
}

/** Preserve line endings outside the edited range of a native textarea. */
export function reconcileHttpEditorText(original: string, edited: string) {
  if (!original.includes("\r")) return edited;
  const display = original.replace(/\r\n?/g, "\n");
  let start = 0;
  while (start < display.length && start < edited.length && display[start] === edited[start]) start += 1;
  let priorEnd = display.length;
  let editedEnd = edited.length;
  while (priorEnd > start && editedEnd > start && display[priorEnd - 1] === edited[editedEnd - 1]) {
    priorEnd -= 1;
    editedEnd -= 1;
  }
  let rawStart = start;
  let rawEnd = priorEnd;
  for (const match of original.matchAll(/\r\n/g)) {
    const index = match.index ?? 0;
    if (index >= rawEnd) break;
    rawEnd += 1;
    if (index < rawStart) rawStart += 1;
  }
  const lineEnding = original.match(/\r\n|[\r\n]/)?.[0] ?? "\n";
  let before = original.slice(0, rawStart);
  let change = edited.slice(start, editedEnd).replace(/\n/g, lineEnding);
  const after = original.slice(rawEnd);
  // Keep two line breaks if the edit joins a lone CR with a separate LF.
  if (before.endsWith("\r") && (change || after).startsWith("\n")) before += "\n";
  if (change.endsWith("\r") && after.startsWith("\n")) change += "\n";
  return before + change + after;
}

export function readHttpPayload(bytes: Uint8Array, sourceText?: string, charset?: string): HttpPayload {
  const textCharset = sourceText === undefined ? charset : undefined;
  try {
    const text = sourceText ?? decodeHttpText(bytes, textCharset);
    return { bytes, charset: textCharset, text: text === null || /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f-\u009f]/.test(text) ? null : text };
  } catch {
    return { bytes, charset: textCharset, text: null };
  }
}

function findFileBoundary(input: Uint8Array) {
  for (let index = 0; index + 1 < input.length; index += 1) {
    const next = input[index + 1];
    if (input[index] === 0x0d && next === 0x0d) return { headerEnd: index, bodyStart: index + 2 };
    if (input[index] !== 0x0a) continue;
    // Use the same CRLF, LF and mixed blank lines as in the text editor.
    const headerEnd = input[index - 1] === 0x0d ? index - 1 : index;
    if (next === 0x0a) return { headerEnd, bodyStart: index + 2 };
    if (next === 0x0d && input[index + 2] === 0x0a) return { headerEnd, bodyStart: index + 3 };
  }
  return null;
}

function splitHttpMessage(input: string | Uint8Array) {
  if (typeof input !== "string") {
    const boundary = findFileBoundary(input);
    return { head: input.subarray(0, boundary?.headerEnd ?? input.length), bodyStart: boundary?.bodyStart ?? input.length,
      remainder: boundary ? input.subarray(boundary.bodyStart) : empty, sourceText: undefined, hasSeparator: boundary !== null };
  }
  const separator = /\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r/.exec(input);
  const head = separator ? input.slice(0, separator.index) : input;
  const bodyStart = separator ? separator.index + separator[0].length : input.length;
  const sourceText = input.slice(bodyStart);
  return { head, bodyStart, remainder: encoder.encode(sourceText), sourceText, hasSeparator: separator !== null };
}

function readHeaderBlock(source: string | Uint8Array, offset = 0, hasStartLine = false) {
  const lineIndex = typeof source === "string" ? source : byteLineIndex.decode(source);
  const rows: HeaderRow[] = [];
  let startLine = "";
  let lineStart = 0;
  let previous: (HttpSourceRange & { text: string }) | undefined;
  const consume = ({ start, end, text }: NonNullable<typeof previous>) => {
    if (hasStartLine && start === 0) {
      startLine = text.trim();
      return;
    }
    const colon = text.indexOf(":");
    if (colon > 0) rows.push({ name: text.slice(0, colon).trim(), value: text.slice(colon + 1).trim(),
      start: offset + start, end: offset + end });
  };
  // Keep the original separator rules for the message head and trailer block.
  for (const ending of lineIndex.matchAll(hasStartLine ? /\r\n|[\r\n]|$/g : /\r?\n|$/g)) {
    const end = ending.index;
    const text = typeof source === "string" ? source.slice(lineStart, end) : utf8.decode(source.subarray(lineStart, end));
    if (hasStartLine && previous && /^[\t ]/.test(text)) {
      previous.text += ` ${text.trim()}`;
      previous.end = end;
    } else {
      if (previous) consume(previous);
      previous = { start: lineStart, end, text };
    }
    lineStart = end + ending[0].length;
  }
  if (previous) consume(previous);
  return { startLine, rows };
}

function readTrailerRows(remainder: Uint8Array, start: number, end: number, bodyStart: number, textInput: boolean) {
  const bytes = remainder.subarray(start, end);
  if (bytes.length <= 2) return [];
  if (!textInput) return readHeaderBlock(bytes, bodyStart + start).rows;
  const textStart = utf8.decode(remainder.subarray(0, start)).length;
  return readHeaderBlock(utf8.decode(bytes), bodyStart + textStart).rows;
}

export function parseHttpMessage(input: string | Uint8Array, responseTo: ResponseTo = "unknown"): HttpMessage {
  const { head, bodyStart, remainder, sourceText, hasSeparator } = splitHttpMessage(input);
  const { startLine, rows: headers } = readHeaderBlock(head, 0, true);
  const headerValues = (name: string) => headers.filter((header) => header.name.toLowerCase() === name).map((header) => header.value);
  const headerValue = (name: string) => headers.find((header) => header.name.toLowerCase() === name)?.value ?? "";
  const request = startLine.match(/^([!#$%&'*+.^_`|~0-9A-Za-z-]+)\s+(\S+)\s+(HTTP\/\d+(?:\.\d+)?)$/);
  const response = startLine.match(/^(HTTP\/\d+(?:\.\d+)?)\s+(\d{3})\s*(.*)$/);
  const status = Number(response?.[2]);
  const version = request?.[3] ?? response?.[1] ?? "";
  // RFC 9112 §6.3. Protocol data after HEAD, a bodyless status, or a CONNECT response is outside the HTTP body.
  const forbidsFramingHeaders = (status >= 100 && status < 200) || status === 204;
  const bodyless = Boolean(response) && (forbidsFramingHeaders || status === 304 || responseTo === "HEAD");
  const tunnel = responseTo === "CONNECT" && status >= 200 && status < 300 && !bodyless;
  const target = request?.[2] ?? "";
  const query = target.includes("?") ? target.slice(target.indexOf("?") + 1) : "";
  const contentType = headerValue("content-type");
  const contentCharset = declaredCharset(contentType);
  const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
  const contentLengths = headerValues("content-length").flatMap((value) => value.split(",").map((part) => part.trim()));
  const contentLength = contentLengths.join(", ");
  const transfers = headerValues("transfer-encoding");
  const contentCodings = headerValues("content-encoding")
    .flatMap(value => value.toLowerCase().split(",").map(coding => coding.trim()))
    .filter(coding => coding && coding !== "identity");
  let payloadBytes = bodyless || tunnel ? empty : remainder;
  let trailing = bodyless || tunnel ? remainder : empty;
  let wireBody: Uint8Array | null = null;
  let trailers: HeaderRow[] = [];
  let expectedBodyLength: string | null = null;
  let lengthStatus: HttpMessage["lengthStatus"] = "unspecified";

  if ((request || response) && !hasSeparator) lengthStatus = "incomplete-headers";
  else if (tunnel) lengthStatus = "tunnel";
  else if (status === 101 && headerValue("upgrade") && !contentLengths.length && !transfers.length) lengthStatus = "upgrade";
  else if (bodyless && remainder.length) lengthStatus = "unexpected-data";
  else if (forbidsFramingHeaders && (contentLengths.length || transfers.length)) lengthStatus = "forbidden-framing";
  else if (bodyless) lengthStatus = "bodyless";
  else if (transfers.length) {
    lengthStatus = "transfer-encoded";
    if (version === "HTTP/1.1" && !contentLengths.length && transfers.join(",").trim().toLowerCase() === "chunked") {
      const chunks = readChunkedBody(remainder, 0);
      if (chunks.state === "complete") {
        payloadBytes = chunks.bytes;
        trailing = remainder.subarray(chunks.end);
        trailers = readTrailerRows(remainder, chunks.trailerStart, chunks.end, bodyStart, typeof input === "string");
        wireBody = remainder.subarray(0, chunks.end);
        lengthStatus = "chunked-complete";
      } else {
        lengthStatus = chunks.state === "partial" ? "chunked-partial" : "chunked-invalid";
      }
    }
  } else if (contentLengths.length) {
    const normalized = contentLengths.map((value) => value.replace(/^0+(?=\d)/, ""));
    if (normalized.some((value) => !/^\d+$/.test(value) || value !== normalized[0])) lengthStatus = "invalid";
    else {
      expectedBodyLength = normalized[0];
      lengthStatus = expectedBodyLength === String(payloadBytes.length) ? "match" : "mismatch";
    }
  }

  const contentAsCaptured = (!transfers.length || lengthStatus === "chunked-complete") && !contentCodings.length;
  const payload = readHttpPayload(payloadBytes, payloadBytes === remainder ? sourceText : undefined,
    typeof input !== "string" && contentAsCaptured ? contentCharset : undefined);
  const trailingPayload = readHttpPayload(trailing, trailing === remainder ? sourceText : undefined);
  const canReadForm = contentAsCaptured && payload.text !== null;
  const params = [
    ...parseParams(query, "Query"),
    ...(mediaType === "application/x-www-form-urlencoded" && canReadForm ? parseParams(payload.text ?? "", "Form") : [])
  ];

  return {
    kind: request ? "request" : response ? "response" : "unknown",
    startLine,
    methodOrStatus: request?.[1] ?? (response ? `${response[2]} ${response[3]}`.trim() : ""),
    target,
    version,
    headers,
    params,
    cookies: parseCookies(headers),
    body: payload.text ?? "",
    trailingData: trailingPayload.text ?? "",
    payload,
    trailingPayload,
    trailers,
    wireBody,
    wireBodyBytes: wireBody?.length ?? null,
    contentCodings,
    trailingBytes: trailing.length,
    host: headerValue("host"),
    contentType,
    contentCharset,
    contentLength,
    expectedBodyLength,
    bodyBytes: payloadBytes.length,
    lengthStatus
  };
}
