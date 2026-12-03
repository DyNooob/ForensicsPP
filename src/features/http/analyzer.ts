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

type HeaderRow = { name: string; value: string };
type ParamRow = { source: "Query" | "Form"; name: string; value: string };
type CookieRow = { source: "Cookie" | "Set-Cookie"; name: string; value: string; attributes: string };
export type ResponseTo = "unknown" | "HEAD" | "CONNECT";

export type HttpPayload = {
  bytes: Uint8Array;
  text: string | null;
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
  wireBodyBytes: number | null;
  trailers: HeaderRow[];
  host: string;
  contentType: string;
  contentLength: string;
  expectedBodyLength: string | null;
  bodyBytes: number;
  lengthStatus: "match" | "mismatch" | "invalid" | "transfer-encoded" | "unspecified"
    | "chunked-complete" | "chunked-partial" | "chunked-invalid"
    | "incomplete-headers" | "bodyless" | "forbidden-framing" | "unexpected-data" | "tunnel" | "upgrade";
};

function unfoldHeaders(lines: string[]) {
  const result: string[] = [];
  lines.forEach((line) => {
    if (/^[\t ]/.test(line) && result.length) result[result.length - 1] += ` ${line.trim()}`;
    else result.push(line);
  });
  return result;
}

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
const encoder = new TextEncoder();
const empty = new Uint8Array();

function readPayload(bytes: Uint8Array, sourceText?: string): HttpPayload {
  try {
    const text = sourceText ?? strictUtf8.decode(bytes);
    return { bytes, text: /[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(text) ? null : text };
  } catch {
    return { bytes, text: null };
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
    const head = utf8.decode(input.subarray(0, boundary?.headerEnd ?? input.length));
    return { head, remainder: boundary ? input.subarray(boundary.bodyStart) : empty,
      sourceText: undefined, hasSeparator: boundary !== null };
  }
  const separator = /\r\n\r\n|\r\n\n|\n\r\n|\n\n|\r\r/.exec(input);
  const head = separator ? input.slice(0, separator.index) : input;
  const sourceText = separator ? input.slice(separator.index + separator[0].length) : "";
  return { head, remainder: encoder.encode(sourceText), sourceText, hasSeparator: separator !== null };
}

function readHeaderRows(lines: string[]): HeaderRow[] {
  return lines.flatMap((line) => {
    const index = line.indexOf(":");
    return index > 0 ? [{ name: line.slice(0, index).trim(), value: line.slice(index + 1).trim() }] : [];
  });
}

export function parseHttpMessage(input: string | Uint8Array, responseTo: ResponseTo = "unknown"): HttpMessage {
  const { head, remainder, sourceText, hasSeparator } = splitHttpMessage(input);
  const lines = unfoldHeaders(head.split(/\r\n|[\r\n]/));
  const startLine = lines.shift()?.trim() ?? "";
  const headers = readHeaderRows(lines);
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
  const mediaType = contentType.split(";", 1)[0].trim().toLowerCase();
  const contentLengths = headerValues("content-length").flatMap((value) => value.split(",").map((part) => part.trim()));
  const contentLength = contentLengths.join(", ");
  const transfers = headerValues("transfer-encoding");
  let payloadBytes = bodyless || tunnel ? empty : remainder;
  let trailing = bodyless || tunnel ? remainder : empty;
  let wireBodyBytes: number | null = null;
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
        trailers = readHeaderRows(utf8.decode(remainder.subarray(chunks.trailerStart, chunks.end)).split(/\r?\n/));
        wireBodyBytes = chunks.end;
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

  const payload = readPayload(payloadBytes, payloadBytes === remainder ? sourceText : undefined);
  const trailingPayload = readPayload(trailing, trailing === remainder ? sourceText : undefined);
  const canReadForm = (!transfers.length || lengthStatus === "chunked-complete") && payload.text !== null;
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
    wireBodyBytes,
    trailingBytes: trailing.length,
    host: headerValue("host"),
    contentType,
    contentLength,
    expectedBodyLength,
    bodyBytes: payloadBytes.length,
    lengthStatus
  };
}
