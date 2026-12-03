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

import { parseIpv4Address } from "../../utils/ipv4";
import { normalizeIpv6Host } from "../../utils/forensics";

export type LookupKind = "auto" | "ip" | "phone" | "id" | "bank";
export type ResolvedLookupKind = Exclude<LookupKind, "auto">;

export type LookupResult = {
  input: string;
  normalized: string;
  kind: ResolvedLookupKind;
  valid: boolean | null;
  matched: boolean | null;
  summary: string;
  fields: Record<string, string>;
  notes: string[];
  source: string;
  dataVersion: string;
  lookupError?: string;
};

export type LookupResultStatus = "matched" | "unmatched" | "invalid" | "unconfirmed" | "unavailable";

export function lookupResultStatus(result: LookupResult): LookupResultStatus {
  if (result.lookupError !== undefined) return "unavailable";
  if (result.valid === null) return "unconfirmed";
  if (!result.valid) return "invalid";
  return result.matched ? "matched" : "unmatched";
}

const ID_WEIGHTS = [7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2] as const;
const ID_CHECK_CODES = ["1", "0", "X", "9", "8", "7", "6", "5", "4", "3", "2"] as const;

export function normalizeLookupValue(value: string) {
  return value.replace(/[\u200B-\u200D\uFEFF]/g, "").trim();
}

export function splitLookupInput(input: string, limit = 5000) {
  const lines = input
    .split(/[\r\n,;，；\t]+/)
    .map(normalizeLookupValue)
    .filter(Boolean);
  return Array.from(new Set(lines)).slice(0, limit);
}

function isValidDate(year: number, month: number, day: number) {
  if (year < 1800 || year > new Date().getFullYear() || month < 1 || month > 12 || day < 1 || day > 31) return false;
  const date = new Date(Date.UTC(year, month - 1, day));
  return date.getUTCFullYear() === year && date.getUTCMonth() === month - 1 && date.getUTCDate() === day;
}

export function calculateChineseIdCheckCode(first17: string) {
  if (!/^\d{17}$/.test(first17)) return "";
  const sum = Array.from(first17).reduce((total, digit, index) => total + Number(digit) * ID_WEIGHTS[index], 0);
  return ID_CHECK_CODES[sum % 11];
}

export type ChineseIdValidation = {
  valid: boolean;
  normalized: string;
  legacy: boolean;
  regionCode: string;
  birthDate: string;
  gender: "male" | "female" | "unknown";
  checkCode: string;
  expectedCheckCode: string;
  reason: string;
};

export function validateChineseId(value: string): ChineseIdValidation {
  const normalized = normalizeLookupValue(value).toUpperCase();
  const invalid = (reason: string): ChineseIdValidation => ({
    valid: false,
    normalized,
    legacy: normalized.length === 15,
    regionCode: normalized.slice(0, 6),
    birthDate: "",
    gender: "unknown",
    checkCode: normalized.slice(-1),
    expectedCheckCode: "",
    reason
  });

  if (/^\d{15}$/.test(normalized)) {
    const year = Number(`19${normalized.slice(6, 8)}`);
    const month = Number(normalized.slice(8, 10));
    const day = Number(normalized.slice(10, 12));
    if (!isValidDate(year, month, day)) return invalid("invalid-birth-date");
    if (normalized.slice(12) === "000") return invalid("invalid-sequence");
    const first17 = `${normalized.slice(0, 6)}19${normalized.slice(6)}`;
    const expectedCheckCode = calculateChineseIdCheckCode(first17);
    return {
      valid: true,
      normalized: `${first17}${expectedCheckCode}`,
      legacy: true,
      regionCode: normalized.slice(0, 6),
      birthDate: `${year.toString().padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`,
      gender: Number(normalized[14]) % 2 ? "male" : "female",
      checkCode: "--",
      expectedCheckCode,
      reason: "legacy-15-digit"
    };
  }

  if (!/^\d{17}[\dX]$/.test(normalized)) return invalid("invalid-format");
  const year = Number(normalized.slice(6, 10));
  const month = Number(normalized.slice(10, 12));
  const day = Number(normalized.slice(12, 14));
  if (!isValidDate(year, month, day)) return invalid("invalid-birth-date");
  if (normalized.slice(14, 17) === "000") return invalid("invalid-sequence");
  const expected = calculateChineseIdCheckCode(normalized.slice(0, 17));
  if (normalized[17] !== expected) {
    const result = invalid("invalid-checksum");
    result.expectedCheckCode = expected;
    return result;
  }
  return {
    valid: true,
    normalized,
    legacy: false,
    regionCode: normalized.slice(0, 6),
    birthDate: `${year.toString().padStart(4, "0")}-${String(month).padStart(2, "0")}-${String(day).padStart(2, "0")}`,
    gender: Number(normalized[16]) % 2 ? "male" : "female",
    checkCode: normalized[17],
    expectedCheckCode: expected,
    reason: "valid"
  };
}

export function validatePhone(value: string) {
  const normalized = normalizeLookupValue(value).replace(/^\+?86/, "").replace(/[\s-]/g, "");
  return { normalized, valid: /^1[3-9]\d{9}$/.test(normalized) };
}

export function luhnCheck(value: string) {
  const normalized = normalizeLookupValue(value).replace(/[\s-]/g, "");
  if (!/^\d{12,19}$/.test(normalized)) return { normalized, valid: false };
  let sum = 0;
  let doubleDigit = false;
  for (let index = normalized.length - 1; index >= 0; index -= 1) {
    let digit = Number(normalized[index]);
    if (doubleDigit) {
      digit *= 2;
      if (digit > 9) digit -= 9;
    }
    sum += digit;
    doubleDigit = !doubleDigit;
  }
  return { normalized, valid: sum % 10 === 0 };
}

export function cardNetwork(value: string) {
  const digits = value.replace(/\D/g, "");
  if (/^(62|81)/.test(digits)) return "UnionPay";
  if (/^4/.test(digits)) return "Visa";
  const first4 = Number(digits.slice(0, 4));
  if (/^5[1-5]/.test(digits) || (first4 >= 2221 && first4 <= 2720)) return "Mastercard";
  if (/^3[47]/.test(digits)) return "American Express";
  if (first4 >= 3528 && first4 <= 3589) return "JCB";
  if (/^(6011|65|64[4-9])/.test(digits)) return "Discover";
  if (/^35/.test(digits)) return "JCB";
  return "Unknown";
}

export function parseIpv4(value: string) {
  return parseIpv4Address(normalizeLookupValue(value));
}

export function normalizeIpv6(value: string) {
  return normalizeIpv6Host(normalizeLookupValue(value));
}

type LookupDetection = {
  kind: ResolvedLookupKind;
  reason?: "card-checksum" | "both-rules" | "check-card-bin";
};

export function detectLookupKind(value: string): LookupDetection {
  const normalized = normalizeLookupValue(value);
  if (parseIpv4(normalized) || normalized.includes(":")) return { kind: "ip" };
  if (/^\d{17}x$/i.test(normalized)) return { kind: "id" };
  if (/^(?:\d{15}|\d{18})$/.test(normalized)) {
    const network = cardNetwork(normalized);
    // A supported card prefix can trigger a local BIN check if ID rules fail.
    const cardCandidate = normalized.length === 15 ? network === "American Express" : network === "UnionPay";
    if (cardCandidate) {
      const idValid = validateChineseId(normalized).valid;
      if (luhnCheck(normalized).valid) return idValid
        ? { kind: "id", reason: "both-rules" }
        : { kind: "bank", reason: "card-checksum" };
      if (!idValid) return { kind: "id", reason: "check-card-bin" };
    }
    return { kind: "id" };
  }
  if (validatePhone(normalized).valid) return { kind: "phone" };
  if (/^[\d\s-]{12,24}$/.test(normalized)) return { kind: "bank" };
  return { kind: "ip" };
}
