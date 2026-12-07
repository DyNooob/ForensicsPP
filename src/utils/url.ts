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

export function safeDecodeURIComponent(value: string) {
  try {
    return decodeURIComponent(value);
  } catch {
    return value;
  }
}

export type UrlQueryEncoding = "encoded" | "percent" | "form";
export type UrlQueryProblem = "malformed-percent" | "invalid-utf8";
export type UrlQueryParameter = {
  position: number;
  segment: string;
  kind: "pair" | "flag" | "separator";
  encoded: { name: string; value: string | null };
  percent: { name: string; value: string | null };
  form: { name: string; value: string | null };
  problems: UrlQueryProblem[];
};

const queryDecoder = new TextDecoder("utf-8", { ignoreBOM: true });

function decodeQueryPiece(value: string, problems: Set<UrlQueryProblem>) {
  try {
    return decodeURIComponent(value);
  } catch {
    if (/%(?![a-f\d]{2})/i.test(value)) problems.add("malformed-percent");
    return value.replace(/(?:%[a-f\d]{2})+/gi, (run) => {
      try {
        return decodeURIComponent(run);
      } catch {
        problems.add("invalid-utf8");
        const bytes = Uint8Array.from(run.match(/%[a-f\d]{2}/gi) ?? [], (byte) => Number.parseInt(byte.slice(1), 16));
        return queryDecoder.decode(bytes);
      }
    });
  }
}

export function decodeUrlPreview(value: string) {
  return decodeQueryPiece(value, new Set());
}

export function readUrlQuery(url: URL | string, segmentLimit?: number) {
  const href = typeof url === "string" ? url : url.href;
  const queryStart = href.indexOf("?");
  const fragmentStart = href.indexOf("#");
  const present = queryStart >= 0 && (fragmentStart < 0 || queryStart < fragmentStart);
  const raw = present ? href.slice(queryStart + 1, fragmentStart < 0 ? undefined : fragmentStart) : "";
  const segments = raw ? raw.split("&", segmentLimit == null ? undefined : segmentLimit + 1) : [];
  const exceedsLimit = segmentLimit != null && segments.length > segmentLimit;
  const fields: UrlQueryParameter[] = exceedsLimit ? [] : segments.map((segment, index) => {
    const equals = segment.indexOf("=");
    const name = equals < 0 ? segment : segment.slice(0, equals);
    const value = equals < 0 ? null : segment.slice(equals + 1);
    const problems = new Set<UrlQueryProblem>();
    const percentName = decodeQueryPiece(name, problems);
    const percentValue = value == null ? null : decodeQueryPiece(value, problems);
    return {
      position: index + 1, segment, kind: segment === "" ? "separator" : equals < 0 ? "flag" : "pair",
      encoded: { name, value },
      percent: { name: percentName, value: percentValue },
      form: { name: name.includes("+") ? decodeQueryPiece(name.replace(/\+/g, " "), problems) : percentName,
        value: value?.includes("+") ? decodeQueryPiece(value.replace(/\+/g, " "), problems) : percentValue },
      problems: [...problems],
    };
  });
  return { present, raw, fields, exceedsLimit };
}

export function sortUrlQuery(url: URL, query = readUrlQuery(url)) {
  if (!query.raw || query.exceedsLimit) return url.href;
  const fields = query.fields.filter(({ kind }) => kind !== "separator").sort((left, right) =>
    left.form.name < right.form.name ? -1 : left.form.name > right.form.name ? 1 : 0);
  let position = 0;
  const sorted = new URL(url.href);
  sorted.search = "?" + query.fields.map(({ kind }) => kind === "separator" ? "" : fields[position++].segment).join("&");
  return sorted.href;
}

const authorityPattern = /^((?:[a-z][a-z0-9+.-]*:)?\/\/)([^/?#]*)/i;
const schemePattern = /^([a-z][a-z0-9+.-]*):/i;
const explicitProtocols = /^(?:https?|ftp|wss?|file|mailto|tel|sms|urn|data|blob|about|geo|magnet|news|javascript)$/i;

export class UrlInputError extends TypeError {
  constructor(readonly code: "control-characters" | "base-required", message: string) { super(message); }
}

function mapAuthorityHost(value: string, map: (host: string) => string) {
  return value.replace(authorityPattern, (_match, prefix: string, authority: string) => {
    const hostStart = authority.lastIndexOf("@") + 1;
    return prefix + authority.slice(0, hostStart) + map(authority.slice(hostStart));
  });
}

function trimUrlText(value: string) {
  const trimmed = value.trim();
  if (/[\r\n\t]/.test(trimmed)) throw new UrlInputError("control-characters", "Enter one URL per input. Remove line breaks and tabs.");
  return trimmed;
}

const refangHost = (host: string) => host.replace(/\[\.\]|\(\.\)|\{\.\}/g, ".");

export function defangUrl(url: URL) {
  return mapAuthorityHost(url.href, (host) => host.replace(/\./g, "[.]"))
    .replace(schemePattern, (_match, scheme: string) => (
      /^https?$/i.test(scheme) ? `${scheme.replace(/^htt/i, "hxx")}:` : `${scheme}[:]`
    ));
}

function refangUrlText(value: string) {
  return trimUrlText(value)
    .replace(/^([a-z][a-z0-9+.-]*)\[:\]/i, (match, scheme: string, offset: number, text: string) =>
      explicitProtocols.test(scheme) || text.startsWith("//", offset + match.length) ? `${scheme}:` : match)
    .replace(/^hxxps:/i, "https:")
    .replace(/^hxxp:/i, "http:");
}

export function parseUrlInput(value: string, base?: string) {
  const normalized = refangUrlText(value);
  const withRefangedHost = mapAuthorityHost(normalized, refangHost);
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(normalized)) return new URL(withRefangedHost);
  const scheme = schemePattern.exec(normalized)?.[1];
  // A bare host and port such as localhost:8080 remains a host shorthand.
  if (scheme && explicitProtocols.test(scheme)) return new URL(withRefangedHost);
  if (base) return new URL(withRefangedHost, new URL(mapAuthorityHost(refangUrlText(base), refangHost)));
  if (normalized.startsWith("//")) return new URL(`https:${withRefangedHost}`);
  if (/^(?:[/?#]|\.{1,2}\/)/.test(normalized)) throw new UrlInputError("base-required", "A base URL is required for this relative reference.");
  return new URL(mapAuthorityHost(`https://${normalized}`, refangHost));
}
