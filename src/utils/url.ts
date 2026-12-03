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

export function sortUrlQuery(url: URL) {
  if (!url.search) return url.href;
  const fields = url.search.slice(1).split("&").map((raw) => ({
    raw,
    name: new URLSearchParams(`?${raw}`).keys().next().value ?? ""
  }));
  fields.sort((left, right) => left.name < right.name ? -1 : left.name > right.name ? 1 : 0);
  const sorted = new URL(url.href);
  sorted.search = fields.map(({ raw }) => raw).join("&");
  return sorted.href;
}

export function parseUrlInput(value: string, base?: string) {
  const normalized = value.trim()
    .replace(/^([a-z][a-z0-9+.-]*)\[:\](?=\/\/)/i, "$1:")
    .replace(/^hxxps:/i, "https:")
    .replace(/^hxxp:/i, "http:")
    .replace(/^((?:[a-z][a-z0-9+.-]*:\/\/)?[^/?#]+)/i, (authority) =>
      authority.replace(/\[\.\]|\(\.\)|\{\.\}/g, "."));
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(normalized)) return new URL(normalized);
  if (base) return new URL(normalized, new URL(base.trim()));
  if (normalized.startsWith("//")) return new URL(`https:${normalized}`);
  if (/^(?:[/?#]|\.{1,2}\/)/.test(normalized)) throw new TypeError("A base URL is required for this relative reference.");
  return new URL(`https://${normalized}`);
}
