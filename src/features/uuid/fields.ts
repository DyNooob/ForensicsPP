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

export const UUID_GREGORIAN_OFFSET_MS = 12219292800000n;

export function canonicalUuid(hex: string) {
  return [hex.slice(0, 8), hex.slice(8, 12), hex.slice(12, 16), hex.slice(16, 20), hex.slice(20)].join("-");
}

export function parseUuidFields(input: string) {
  const trimmed = input.trim();
  if (trimmed.length < 32 || trimmed.length > 47) return null;
  const text = trimmed.toLowerCase().replace(/^urn:uuid:/, "").replace(/^\{([^{}]+)\}$/, "$1");
  const hex = text.replace(/-/g, "");
  if (!/^[a-f0-9]{32}$/.test(hex)) return null;
  const normalized = canonicalUuid(hex);
  if (text !== hex && text !== normalized) return null;
  const byte = Number.parseInt(hex.slice(16, 18), 16);
  const variant = (byte & 0x80) === 0 ? "NCS" : (byte & 0xc0) === 0x80 ? "RFC 9562"
    : (byte & 0xe0) === 0xc0 ? "Microsoft" : "Future";
  return { hex, normalized, variant, versionCode: Number.parseInt(hex[12], 16) };
}

export type UuidFields = NonNullable<ReturnType<typeof parseUuidFields>>;

export function readUuidTime({ hex, variant, versionCode }: UuidFields) {
  if (variant !== "RFC 9562") return null;
  if (versionCode === 7) {
    const epochMs = Number.parseInt(hex.slice(0, 12), 16);
    return { version: versionCode, epochMs, remainder100ns: 0, raw: String(epochMs) };
  }
  if (versionCode !== 1 && versionCode !== 6) return null;
  const lowOrHigh = hex.slice(0, 8);
  const middle = hex.slice(8, 12);
  const highOrLow = hex.slice(13, 16);
  const raw = BigInt("0x" + (versionCode === 1
    ? highOrLow + middle + lowOrHigh : lowOrHigh + middle + highOrLow));
  return {
    version: versionCode,
    epochMs: Number(raw / 10_000n - UUID_GREGORIAN_OFFSET_MS),
    remainder100ns: Number(raw % 10_000n),
    raw: raw.toString()
  };
}

export function uuidTimeIso(epochMs: number, remainder100ns: number) {
  const iso = new Date(epochMs).toISOString();
  return remainder100ns === 0 ? iso : iso.slice(0, -1) + String(remainder100ns).padStart(4, "0") + "Z";
}

export const UUID_TEXT_PATTERN = /(?<![a-z0-9_-])(?:urn:uuid:)?\{?(?:[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}|[a-f0-9]{32})\}?(?![a-z0-9_-])/gi;
export const TIMED_UUID_TOKEN = /(?<![a-z0-9_-])(?:urn:uuid:)?\{?[a-f0-9]{8}-[a-f0-9]{4}-[167][a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}\}?(?![a-z0-9_-])|(?<![a-z0-9_-])(?:urn:uuid:[a-f0-9]{12}[167][a-f0-9]{3}[89ab][a-f0-9]{15}|(?:urn:uuid:)?\{[a-f0-9]{12}[167][a-f0-9]{3}[89ab][a-f0-9]{15}\})(?![a-z0-9_-])/gi;
