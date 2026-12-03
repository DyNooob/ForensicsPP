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

const ISO_DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})(?:(?:T|[ \t]+)(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:?\d{2})?)?$/i;
const EXIF_DATE_TIME = /^(\d{4}):(\d{2}):(\d{2})[ \t]+(\d{2}):(\d{2}):(\d{2})$/;
const SLASH_DATE_TIME = /^(\d{4})\/(\d{1,2})\/(\d{1,2})(?:[ T\t]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/;
const GENERALIZED_TIME = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/i;
const MAIL_DATE_TIME = /^(?:[a-z]{3},\s+)?(\d{1,2})\s+([a-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+(GMT|UTC|[+-]\d{4})$/i;
const MAIL_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];

export function isCalendarDay(year: number, month: number, day: number) {
  if (month < 1 || month > 12 || day < 1) return false;
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = month === 2 ? (leapYear ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;
  return day <= days;
}

function wallClockMilliseconds(parts: readonly (string | undefined)[], zone?: string): number | null {
  const [year, month, day, hour, minute, second] = parts.slice(0, 6).map((part) => Number(part ?? "0"));
  const milliseconds = Number((parts[6] ?? "").slice(0, 3).padEnd(3, "0"));
  if (!isCalendarDay(year, month, day) || hour > 23 || minute > 59 || second > 59) return null;

  const date = new Date(0);
  if (!zone) {
    date.setHours(0, 0, 0, 0);
    date.setFullYear(year, month - 1, day);
    date.setHours(hour, minute, second, milliseconds);
    // A local clock reading in a daylight-saving gap has no corresponding instant.
    if (date.getFullYear() !== year || date.getMonth() !== month - 1 || date.getDate() !== day
      || date.getHours() !== hour || date.getMinutes() !== minute) return null;
    return date.getTime();
  }
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, milliseconds);
  if (zone.toUpperCase() === "Z") return date.getTime();
  const offset = zone.slice(1).replace(":", "");
  const offsetHour = Number(offset.slice(0, 2));
  const offsetMinute = Number(offset.slice(2));
  if (offsetHour > 23 || offsetMinute > 59) return null;
  const offsetMs = (offsetHour * 60 + offsetMinute) * 60_000;
  return date.getTime() + (zone.startsWith("-") ? offsetMs : -offsetMs);
}

export function parseCivilTimestamp(text: string): { format: string; ms: number } | null {
  const formats = [
    [GENERALIZED_TIME, "LDAP / AD GeneralizedTime"],
    [ISO_DATE_TIME, "ISO / RFC3339"],
    [EXIF_DATE_TIME, "EXIF local"],
    [SLASH_DATE_TIME, "Slash date string"]
  ] as const;
  for (const [pattern, label] of formats) {
    const match = pattern.exec(text);
    if (!match) continue;
    const dateOnly = pattern === ISO_DATE_TIME && match[4] === undefined;
    const zone = dateOnly ? "Z" : match[8];
    const format = pattern === ISO_DATE_TIME && !match[8]
      ? (dateOnly ? "ISO date (UTC)" : "ISO local (system time zone)") : label;
    const ms = wallClockMilliseconds(match.slice(1, 8), zone);
    return ms == null ? null : { format, ms };
  }

  const mail = MAIL_DATE_TIME.exec(text);
  if (mail) {
    const [, day, month, year, hour, minute, second, zone] = mail;
    const ms = wallClockMilliseconds([year, String(MAIL_MONTHS.indexOf(month.toLowerCase()) + 1), day, hour, minute, second],
      /^[+-]/.test(zone) ? zone : "Z");
    return ms == null ? null : { format: "Date string", ms };
  }

  // Keep browser parsing for other human-readable strings, but never retry malformed machine formats.
  if (/^\d{4}[-/:]|^\d{14}(?:[.,Z+-]|$)/i.test(text)) return null;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? { format: "Date string", ms } : null;
}
