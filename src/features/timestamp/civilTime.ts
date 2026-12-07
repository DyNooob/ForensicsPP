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

import type { TimelineTimeBasis } from "../../models";

export type AssumedTimeZone = "system" | "Z" | `${"+" | "-"}${string}`;
export type CivilClock = { assumedZone: AssumedTimeZone; systemZone: string; fold?: "earlier" | "later" };
type CivilTimeValue = { format: string; ms: number; timeBasis?: TimelineTimeBasis; alternateMs?: number };
type WallTimeValue = { ms: number; alternateMs?: number } | "local-gap" | null;

const UTC_OFFSET = /^([+-])(\d{2}):?(\d{2})$/;
const ISO_DATE_TIME = /^(\d{4})-(\d{2})-(\d{2})(?:(?:T|[ \t]+)(\d{2}):(\d{2})(?::(\d{2})(?:\.(\d+))?)?(Z|[+-]\d{2}:?\d{2})?)?$/i;
const EXIF_DATE_TIME = /^(\d{4}):(\d{2}):(\d{2})[ \t]+(\d{2}):(\d{2}):(\d{2})$/;
const SLASH_DATE_TIME = /^(\d{4})\/(\d{1,2})\/(\d{1,2})(?:[ T\t]+(\d{1,2}):(\d{2})(?::(\d{2}))?)?$/;
const GENERALIZED_TIME = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(?:[.,](\d+))?(Z|[+-]\d{4})$/i;
const MAIL_DATE_TIME = /^(?:[a-z]{3},\s+)?(\d{1,2})\s+([a-z]{3})\s+(\d{4})\s+(\d{2}):(\d{2}):(\d{2})\s+(GMT|UTC|[+-]\d{4})$/i;
const ENGLISH_MONTHS = ["jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"];
export const COMMON_LOG_TIME = /(\d{1,2})\/([a-z]{3})\/(\d{4}):(\d{2}):(\d{2}):(\d{2})[ \t]+([+-]\d{4})/i;
export const LEGACY_SYSLOG_TIME = /(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec) {1,2}(\d{1,2}) (\d{2}):(\d{2}):(\d{2})/i;
const COMMON_LOG_VALUE = new RegExp(`^${COMMON_LOG_TIME.source}$`, "i");
const LEGACY_SYSLOG_VALUE = new RegExp(`^${LEGACY_SYSLOG_TIME.source}$`, "i");
const englishMonth = (text: string) => String(ENGLISH_MONTHS.indexOf(text.toLowerCase()) + 1);

export function isCalendarDay(year: number, month: number, day: number) {
  if (month < 1 || month > 12 || day < 1) return false;
  const leapYear = year % 4 === 0 && (year % 100 !== 0 || year % 400 === 0);
  const days = month === 2 ? (leapYear ? 29 : 28) : [4, 6, 9, 11].includes(month) ? 30 : 31;
  return day <= days;
}

export function normalizeTimeOffset(value: string): `${"+" | "-"}${string}` | null {
  const match = UTC_OFFSET.exec(value.trim());
  if (!match || Number(match[2]) > 23 || Number(match[3]) > 59) return null;
  return match[1] === "-" ? `-${match[2]}:${match[3]}` : `+${match[2]}:${match[3]}`;
}

function offsetMinutes(zone: string) {
  if (zone.toUpperCase() === "Z") return 0;
  const offset = normalizeTimeOffset(zone);
  if (!offset) return null;
  return (Number(offset.slice(1, 3)) * 60 + Number(offset.slice(4))) * (offset.startsWith("-") ? -1 : 1);
}

function describeTimeBasis(ms: number, kind: "explicit" | "assumed" | "date-only", zone: string | undefined, clock: CivilClock) {
  return {
    kind,
    zone: zone ? (normalizeTimeOffset(zone) ?? "UTC") : clock.systemZone,
    offsetMinutes: zone ? (offsetMinutes(zone) || 0) : -new Date(ms).getTimezoneOffset() || 0,
  };
}

function resolveWallClock(parts: readonly (string | undefined)[], zone?: string, fold?: CivilClock["fold"]): WallTimeValue {
  const [year, month, day, hour, minute, second] = parts.slice(0, 6).map((part) => Number(part ?? "0"));
  const milliseconds = Number((parts[6] ?? "").slice(0, 3).padEnd(3, "0"));
  if (!isCalendarDay(year, month, day) || hour > 23 || minute > 59 || second > 59) return null;

  const date = new Date(0);
  if (!zone) {
    date.setHours(0, 0, 0, 0);
    date.setFullYear(year, month - 1, day);
    date.setHours(hour, minute, second, milliseconds);
    const matchesLocalTime = (candidate: Date) => candidate.getFullYear() === year && candidate.getMonth() === month - 1
      && candidate.getDate() === day && candidate.getHours() === hour && candidate.getMinutes() === minute
      && candidate.getSeconds() === second && candidate.getMilliseconds() === milliseconds;
    if (!matchesLocalTime(date)) return "local-gap";
    const ms = date.getTime();
    if (!fold) return { ms };
    // Date picks the earlier occurrence during a backward shift. Check that
    // the later offset also maps to these exact local clock fields.
    const laterOffset = new Date(ms + 36 * 60 * 60_000).getTimezoneOffset();
    const difference = laterOffset - date.getTimezoneOffset();
    const later = ms + difference * 60_000;
    if (difference <= 0 || !matchesLocalTime(new Date(later))) return { ms };
    return fold === "later" ? { ms: later, alternateMs: ms } : { ms, alternateMs: later };
  }
  date.setUTCFullYear(year, month - 1, day);
  date.setUTCHours(hour, minute, second, milliseconds);
  const offset = offsetMinutes(zone);
  return offset == null ? null : { ms: date.getTime() - offset * 60_000 };
}

function withTimeBasis(value: Exclude<WallTimeValue, "local-gap" | null>, format: string,
  kind: "explicit" | "assumed" | "date-only", zone: string | undefined, clock?: CivilClock): CivilTimeValue {
  const { ms, alternateMs } = value;
  if (!clock) return { format, ms };
  const timeBasis = describeTimeBasis(ms, kind, zone, clock);
  return alternateMs === undefined ? { format, ms, timeBasis }
    : { format, ms, alternateMs, timeBasis: { ...timeBasis, kind: "assumed", alternateIso: new Date(alternateMs).toISOString() } };
}

export function analyzeCivilTimestamp(text: string, clock?: CivilClock): CivilTimeValue | "local-gap" | null {
  const common = COMMON_LOG_VALUE.exec(text.startsWith("[") && text.endsWith("]") ? text.slice(1, -1) : text);
  if (common) {
    const [, day, month, year, hour, minute, second, zone] = common;
    const value = resolveWallClock([year, englishMonth(month), day, hour, minute, second], zone);
    return value && value !== "local-gap" ? withTimeBasis(value, "Web access log (CLF)", "explicit", zone, clock) : null;
  }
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
    const zone = dateOnly ? "Z" : match[8] ?? (clock?.assumedZone === "system" ? undefined : clock?.assumedZone);
    const format = pattern === ISO_DATE_TIME && !match[8]
      ? (dateOnly ? "ISO date (UTC)" : zone ? "ISO local (assumed time zone)" : "ISO local (system time zone)") : label;
    const value = resolveWallClock(match.slice(1, 8), zone, clock?.fold);
    if (!value || value === "local-gap") return value;
    return withTimeBasis(value, format, dateOnly ? "date-only" : match[8] ? "explicit" : "assumed", zone, clock);
  }

  const mail = MAIL_DATE_TIME.exec(text);
  if (mail) {
    const [, day, month, year, hour, minute, second, zone] = mail;
    const explicitZone = /^[+-]/.test(zone) ? zone : "Z";
    const value = resolveWallClock([year, englishMonth(month), day, hour, minute, second], explicitZone);
    return value && value !== "local-gap" ? withTimeBasis(value, "Date string", "explicit", explicitZone, clock) : null;
  }

  // Keep browser parsing for other human-readable strings, but never retry malformed machine formats.
  if (/^\d{4}[-/:]|^\d{14}(?:[.,Z+-]|$)/i.test(text) || LEGACY_SYSLOG_VALUE.test(text)) return null;
  const ms = Date.parse(text);
  return Number.isFinite(ms) ? { format: "Date string", ms } : null;
}

export function parseCivilTimestamp(text: string, clock?: CivilClock): CivilTimeValue | null {
  const result = analyzeCivilTimestamp(text, clock);
  return result === "local-gap" ? null : result;
}

export function parseLegacySyslogTimestamp(text: string, year: number | undefined, clock: CivilClock) {
  if (year !== undefined && (!Number.isInteger(year) || year < 1 || year > 9999)) return "invalid-time";
  const match = LEGACY_SYSLOG_VALUE.exec(text);
  if (!match) return null;
  const [, month, day, hour, minute, second] = match;
  const parts = [String(year ?? 2000), englishMonth(month), day, hour, minute, second];
  if (year === undefined) {
    return resolveWallClock(parts, "Z") == null ? "invalid-time" : "missing-year";
  }
  const zone = clock.assumedZone === "system" ? undefined : clock.assumedZone;
  const value = resolveWallClock(parts, zone, clock.fold);
  return !value || value === "local-gap" ? "invalid-time" : {
    format: "Syslog (RFC 3164)",
    date: new Date(value.ms),
    timeBasis: { ...describeTimeBasis(value.ms, "assumed", zone, clock), kind: "assumed" as const, assumedYear: year,
      ...(value.alternateMs === undefined ? {} : { alternateIso: new Date(value.alternateMs).toISOString() }) },
  };
}
