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

import type { TimelineEvent, TimelineTimeBasis } from "../../models";
import { FILETIME_EPOCH_OFFSET_MS, isUsableDate } from "../../utils/forensics";
import { limitReportText } from "../../utils/files";
import { spreadsheetCsvCell } from "../../utils/csv";
import { COMMON_LOG_TIME, LEGACY_SYSLOG_TIME, isCalendarDay, parseCivilTimestamp, parseLegacySyslogTimestamp, type AssumedTimeZone, type CivilClock } from "./civilTime";
import { parseUuidFields, readUuidTime, TIMED_UUID_TOKEN, UUID_GREGORIAN_OFFSET_MS, type UuidFields } from "../uuid/fields";
import { findTimelineKeyword } from "../timeline/sourceContext";

export const DOTNET_EPOCH_OFFSET_MS = 62135596800000n;
export const COCOA_EPOCH_MS = 978307200000;
export const HFS_EPOCH_OFFSET_MS = 2082844800000;
export const GPS_EPOCH_MS = 315964800000;
const KSUID_EPOCH_MS = 1400000000000;
const DISCORD_SNOWFLAKE_EPOCH_MS = 1420070400000n;
const TWITTER_SNOWFLAKE_EPOCH_MS = 1288834974657n;
export const DAY_MS = 86400000;
const ULID_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ";
const KSUID_ALPHABET = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz";
export const MAX_TIMESTAMP_BATCH_CHARS = 32 * 1024 * 1024;
export const MAX_SINGLE_VALUE_CHARS = 256;

export function formatTimelineDuration(seconds: number) {
  const safe = Math.max(0, Math.floor(seconds));
  const days = Math.floor(safe / 86400);
  const hours = Math.floor((safe % 86400) / 3600);
  const minutes = Math.floor((safe % 3600) / 60);
  const rest = safe % 60;
  return [days ? `${days}d` : "", hours ? `${hours}h` : "", minutes ? `${minutes}m` : "", `${rest}s`].filter(Boolean).join(" ");
}

export function generalizedTime(date: Date) {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getUTCFullYear()}${pad(date.getUTCMonth() + 1)}${pad(date.getUTCDate())}${pad(date.getUTCHours())}${pad(date.getUTCMinutes())}${pad(date.getUTCSeconds())}Z`;
}

export function exifDateTime(date: Date) {
  const pad = (value: number) => String(value).padStart(2, "0");
  return `${date.getFullYear()}:${pad(date.getMonth() + 1)}:${pad(date.getDate())} ${pad(date.getHours())}:${pad(date.getMinutes())}:${pad(date.getSeconds())}`;
}

export function decodeBaseNBigInt(value: string, alphabet: string) {
  const lookup = new Map(Array.from(alphabet, (char, index) => [char, BigInt(index)]));
  let output = 0n;
  const base = BigInt(alphabet.length);
  for (const char of value) {
    const digit = lookup.get(char);
    if (digit == null) return null;
    output = output * base + digit;
  }
  return output;
}

function uuidTimestampCandidate(fields: UuidFields) {
  const time = readUuidTime(fields);
  return time ? { format: `UUID v${time.version} timestamp`, date: new Date(time.epochMs) } : null;
}

export function parseUlidTimestamp(value: string) {
  const normalized = value.trim().toUpperCase();
  if (!/^[0-9A-HJKMNP-TV-Z]{26}$/.test(normalized)) return null;
  const decoded = decodeBaseNBigInt(normalized.slice(0, 10), ULID_ALPHABET);
  if (decoded == null) return null;
  return Number(decoded);
}

export function parseKsuidTimestamp(value: string) {
  const normalized = value.trim();
  if (!/^[0-9A-Za-z]{27}$/.test(normalized)) return null;
  const decoded = decodeBaseNBigInt(normalized, KSUID_ALPHABET);
  if (decoded == null) return null;
  const seconds = Number(decoded >> 128n);
  return seconds * 1000 + KSUID_EPOCH_MS;
}

export function parseMongoObjectIdTimestamp(value: string) {
  const normalized = value.trim().replace(/^0x/i, "");
  if (!/^[0-9a-f]{24}$/i.test(normalized)) return null;
  return parseInt(normalized.slice(0, 8), 16) * 1000;
}

export function parseFatPackedDateTime(value: number) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) return null;
  const time = value & 0xffff;
  const date = Math.floor(value / 0x10000) & 0xffff;
  const year = 1980 + ((date >> 9) & 0x7f);
  const month = (date >> 5) & 0x0f;
  const day = date & 0x1f;
  const hour = (time >> 11) & 0x1f;
  const minute = (time >> 5) & 0x3f;
  const second = (time & 0x1f) * 2;
  if (!isCalendarDay(year, month, day) || hour > 23 || minute > 59 || second > 59) return null;
  return Date.UTC(year, month - 1, day, hour, minute, second);
}

export function dateRows(date: Date): Array<[string, string]> {
  if (Number.isNaN(date.getTime())) return [["Invalid", "--"]];
  const ms = BigInt(date.getTime());
  return [
    ["Unix seconds", Math.floor(date.getTime() / 1000).toString()],
    ["Unix milliseconds", date.getTime().toString()],
    ["Unix microseconds", (ms * 1000n).toString()],
    ["Unix / APFS nanoseconds", (ms * 1000000n).toString()],
    ["ISO", date.toISOString()],
    ["Local", date.toLocaleString()],
    ["UTC", date.toUTCString()],
    ["EXIF local", exifDateTime(date)],
    ["LDAP / AD GeneralizedTime", generalizedTime(date)],
    ["Windows FILETIME", ((ms + FILETIME_EPOCH_OFFSET_MS) * 10000n).toString()],
    ["Chrome/WebKit", ((ms + FILETIME_EPOCH_OFFSET_MS) * 1000n).toString()],
    [".NET ticks", ((ms + DOTNET_EPOCH_OFFSET_MS) * 10000n).toString()],
    ["UUID v1 timestamp field", ((ms + UUID_GREGORIAN_OFFSET_MS) * 10000n).toString()],
    ["Cocoa / CoreData seconds", ((date.getTime() - COCOA_EPOCH_MS) / 1000).toFixed(3).replace(/\.000$/, "")],
    ["Mac HFS+ seconds", Math.floor((date.getTime() + HFS_EPOCH_OFFSET_MS) / 1000).toString()],
    ["OLE Automation days", (date.getTime() / DAY_MS + 25569).toFixed(8).replace(/0+$/, "").replace(/\.$/, "")],
    ["GPS seconds", Math.floor((date.getTime() - GPS_EPOCH_MS) / 1000).toString()]
  ];
}

function floorDivide(value: bigint, divisor: bigint) {
  return (value < 0n ? value - divisor + 1n : value) / divisor;
}

function fractionalUnixMilliseconds(value: string) {
  const [whole, fraction] = value.split(".");
  const milliseconds = BigInt(whole) * 1000n;
  const fractionalMs = BigInt(fraction.slice(0, 3).padEnd(3, "0"));
  if (!value.startsWith("-")) return milliseconds + fractionalMs;
  return milliseconds - fractionalMs - (/[1-9]/.test(fraction.slice(3)) ? 1n : 0n);
}

export function parseTimestampRows(raw: string, clock?: CivilClock): Array<[string, string]> {
  const text = raw.trim();
  const now = new Date();
  if (!text) return dateRows(now);
  if (text.length > MAX_SINGLE_VALUE_CHARS) return [["Input", text], ["Current", "--"], ["Invalid", "--"]];
  const uuidFields = parseUuidFields(text);
  if (uuidFields) {
    const candidate = uuidTimestampCandidate(uuidFields);
    if (!candidate) return [["Input", text], ["Current", "--"], ["Invalid", "--"]];
    const iso = candidate.date.toISOString();
    return [["Input", text], [candidate.format, iso], ["Current", iso], ...dateRows(candidate.date)];
  }
  const candidates: Array<{ label: string; date: Date }> = [];
  let cocoaFractionMs: bigint | undefined;
  const numeric = /^-?\d+$/.test(text) ? BigInt(text) : /^0x[0-9a-f]+$/i.test(text) ? BigInt(text) : null;
  const numericFloat = /^-?\d+(?:\.\d+)?$/.test(text) ? Number(text) : null;

  const add = (label: string, ms: number) => {
    const date = new Date(ms);
    if (!isUsableDate(date)) return;
    const iso = date.toISOString();
    if (candidates.some((candidate) => candidate.label === label && candidate.date.toISOString() === iso)) return;
    candidates.push({ label, date });
  };
  const addBigInt = (label: string, ms: bigint) => {
    const value = Number(ms);
    if (Number.isFinite(value)) add(label, value);
  };
  const mongoObjectIdMs = parseMongoObjectIdTimestamp(text);
  if (mongoObjectIdMs != null) add("MongoDB ObjectId", mongoObjectIdMs);
  const ulidMs = parseUlidTimestamp(text);
  if (ulidMs != null) add("ULID timestamp", ulidMs);
  const ksuidMs = parseKsuidTimestamp(text);
  if (ksuidMs != null) add("KSUID timestamp", ksuidMs);

  if (numeric != null || numericFloat != null) {
    if (numeric != null) {
      const digits = /^0x/i.test(text) ? numeric.toString().length : text.replace(/^-/, "").length;
      if (digits <= 11) {
        addBigInt("Unix seconds", numeric * 1000n);
        addBigInt("Cocoa / CoreData seconds", numeric * 1000n + BigInt(COCOA_EPOCH_MS));
        addBigInt("Mac HFS+ seconds", numeric * 1000n - BigInt(HFS_EPOCH_OFFSET_MS));
        addBigInt("GPS seconds", numeric * 1000n + BigInt(GPS_EPOCH_MS));
      }
      if (digits >= 11 && digits <= 13) addBigInt("Unix milliseconds", numeric);
      if (digits >= 14 && digits <= 16) addBigInt("Unix microseconds", floorDivide(numeric, 1000n));
      if (digits >= 17 && digits <= 19) addBigInt("Unix / APFS nanoseconds", floorDivide(numeric, 1_000_000n));
      const fatMs = parseFatPackedDateTime(Number(numeric));
      if (fatMs != null) add("FAT packed date/time", fatMs);

      if (digits >= 16) {
        addBigInt("Windows FILETIME", floorDivide(numeric, 10000n) - FILETIME_EPOCH_OFFSET_MS);
        addBigInt("Chrome/WebKit", floorDivide(numeric, 1000n) - FILETIME_EPOCH_OFFSET_MS);
        addBigInt(".NET ticks", floorDivide(numeric, 10000n) - DOTNET_EPOCH_OFFSET_MS);
        addBigInt("UUID v1 100ns timestamp", floorDivide(numeric, 10000n) - UUID_GREGORIAN_OFFSET_MS);
        if (numeric >= 0n) {
          addBigInt("Discord snowflake", (numeric >> 22n) + DISCORD_SNOWFLAKE_EPOCH_MS);
          addBigInt("Twitter snowflake", (numeric >> 22n) + TWITTER_SNOWFLAKE_EPOCH_MS);
        }
      }
    }
    if (numericFloat != null && Number.isFinite(numericFloat)) {
      if (text.includes(".")) {
        const milliseconds = fractionalUnixMilliseconds(text);
        addBigInt("Unix seconds with fraction", milliseconds);
        cocoaFractionMs = milliseconds + BigInt(COCOA_EPOCH_MS);
      }
      if (numericFloat > 20000 && numericFloat < 1000000) add("OLE Automation days", Math.round((numericFloat - 25569) * DAY_MS));
    }
  } else {
    const civil = parseCivilTimestamp(text, clock);
    if (civil) {
      add(civil.format, civil.ms);
      if (civil.alternateMs !== undefined) add(civil.format, civil.alternateMs);
    }
  }

  if (candidates.length !== 2 || candidates[0].label !== candidates[1].label) {
    candidates.sort((a, b) => Math.abs(now.getTime() - a.date.getTime()) - Math.abs(now.getTime() - b.date.getTime()));
  }
  // A decimal value can also come from Cocoa. Keep the original default for unlabelled decimals.
  if (cocoaFractionMs !== undefined) addBigInt("Cocoa / CoreData seconds", cocoaFractionMs);
  const best = candidates[0]?.date;
  return [
    ["Input", text],
    ...candidates.map((candidate) => [candidate.label, candidate.date.toISOString()] as [string, string]),
    ["Current", best ? best.toISOString() : "--"],
    ...dateRows(best ?? new Date(Number.NaN))
  ];
}

export function timestampCandidateRows(rows: Array<[string, string]>) {
  const currentIndex = rows.findIndex(([label]) => label === "Current");
  const candidateSlice = currentIndex >= 0 ? rows.slice(0, currentIndex) : rows;
  return candidateSlice.filter(([label, value]) => label !== "Input" && value !== "--");
}

export function timestampRowsToCsv(input: string, selected: [string, string], rows: Array<[string, string]>, candidates: Array<[string, string]>) {
  const escape = (value: string) => /[",\n\r]/.test(value) ? `"${value.replace(/"/g, "\"\"")}"` : value;
  const entries = [
    ["input", "raw", input.trim()],
    ["selected", ...selected],
    ...candidates.map(([name, value]) => ["candidate", name, value]),
    ...rows.map(([name, value]) => ["output", name, value])
  ];
  return ["section,name,value", ...entries.map((entry) =>
    entry.map((cell, index) => entry[0] === "input" && index === 2 ? spreadsheetCsvCell(cell) : escape(cell)).join(","))].join("\n");
}

export function timestampReportText(input: string, rows: Array<[string, string]>, candidates: Array<[string, string]>) {
  return [
    "# Timestamp Evidence Conversion",
    "",
    `Input: ${input.trim() || "current time"}`,
    "",
    "## Candidate Interpretations",
    ...(candidates.length ? candidates.map(([label, iso]) => `- ${label}: ${iso}`) : ["- none"]),
    "",
    "## Current Conversion",
    ...rows.map(([label, value]) => `- ${label}: ${value}`)
  ].join("\n");
}

export function timestampCandidateKey(candidate: [string, string], index: number) {
  return `${index}::${candidate[0]}::${candidate[1]}`;
}

export function timestampSourceExcerpt(source: string, event: Pick<TimelineEvent, "line" | "column" | "raw">) {
  if (!event.column || !Number.isSafeInteger(event.column) || event.column < 1 || !Number.isSafeInteger(event.line) || event.line < 1
    || !event.raw) return null;
  const breaks = /\r\n|[\n\r]/g;
  let lineStart = 0;
  for (let line = 1; line < event.line; line++) {
    const next = breaks.exec(source);
    if (!next) return null;
    lineStart = next.index + next[0].length;
  }
  const lineEnd = breaks.exec(source)?.index ?? source.length;
  const matchStart = lineStart + event.column - 1;
  const matchEnd = matchStart + event.raw.length;
  if (matchEnd > lineEnd || source.slice(matchStart, matchEnd) !== event.raw) return null;
  const excerptStart = Math.max(lineStart, matchStart - 240);
  const excerptEnd = Math.min(lineEnd, matchEnd + 240);
  return {
    before: source.slice(excerptStart, matchStart), match: event.raw, after: source.slice(matchEnd, excerptEnd),
    truncatedBefore: excerptStart > lineStart, truncatedAfter: excerptEnd < lineEnd,
  };
}

export function timestampSelectedIso(rows: Array<[string, string]>) {
  return rows.find(([label]) => label === "Current")?.[1] ?? "--";
}

export function timestampTriageCards(input: string, rows: Array<[string, string]>, candidates: Array<[string, string]>) {
  const selected = timestampSelectedIso(rows);
  const invalid = selected === "--" || rows.some(([label]) => label === "Invalid");
  const uniqueIso = new Set(candidates.map(([, iso]) => iso));
  return [
    {
      label: "识别结果",
      value: invalid ? "未识别" : selected,
      level: invalid ? "danger" : "info",
      detail: input.trim() ? "已识别当前输入。" : "当前时间。"
    },
    {
      label: "候选数量",
      value: `${candidates.length}`,
      level: candidates.length > 1 ? "warn" : candidates.length ? "info" : "danger",
      detail: candidates.length > 1 ? `${uniqueIso.size} 个不同时间值，需结合上下文判定。` : "单一候选或未命中。"
    },
    {
      label: "格式家族",
      value: candidates.slice(0, 3).map(([label]) => label.replace(/ timestamp| seconds| milliseconds| microseconds| nanoseconds/gi, "")).join(" / ") || "--",
      level: candidates.some(([label]) => /FILETIME|Chrome|UUID|Snowflake|ObjectId|ULID|KSUID/i.test(label)) ? "info" : "warn",
      detail: candidates.slice(0, 3).map(([label, iso]) => `${label}: ${iso}`).join(" | ") || "没有可用候选。"
    },
    {
      label: "报告时间",
      value: rows.find(([label]) => label === "UTC")?.[1] ?? "--",
      level: invalid ? "danger" : "info",
      detail: rows.find(([label]) => label === "Local")?.[1] ?? "--"
    }
  ];
}

export function timestampBriefing(input: string, rows: Array<[string, string]>, candidates: Array<[string, string]>, selectedCandidate?: [string, string] | null) {
  return [
    "Timestamp evidence conversion",
    `Generated: ${new Date().toISOString()}`,
    `Input: ${input.trim() || "current time"}`,
    "",
    "Candidate interpretations:",
    ...(candidates.length ? candidates.map(([label, iso], index) => `${index + 1}. ${label}: ${iso}`) : ["1. none"]),
    "",
    "Current candidate:",
    selectedCandidate ? `${selectedCandidate[0]}: ${selectedCandidate[1]}` : "--",
    "",
    "Conversion rows:",
    ...rows.map(([label, value]) => `- ${label}: ${value}`)
  ].join("\n");
}

export function timestampBatchBriefing(events: TimelineEvent[], filteredEvents: TimelineEvent[], selectedEvent?: TimelineEvent | null) {
  const analysis = analyzeTimelineEvents(events, filteredEvents, "timestamp batch");
  return [
    "Timestamp batch extraction",
    `Generated: ${new Date().toISOString()}`,
    `Total events: ${events.length}`,
    `Filtered events: ${filteredEvents.length}`,
    "",
    "Summary:",
    ...analysis.rows.map(([key, value]) => `- ${key}: ${value}`),
    "",
    "Findings:",
    ...(analysis.findings.length ? analysis.findings.map((finding) => `- [${finding.level}] ${finding.title}: ${finding.detail}`) : ["- none"]),
    "",
    "Current event:",
    selectedEvent
      ? [
          `- ISO: ${selectedEvent.iso}`,
          `- Local: ${selectedEvent.local}`,
          `- Format: ${selectedEvent.format}`,
          `- Raw: ${selectedEvent.raw}`,
          `- Line: ${selectedEvent.line}`,
          `- Category: ${selectedEvent.category ?? classifyTimelineContext(selectedEvent.context, selectedEvent.source)}`,
          `- Check: ${selectedEvent.risk?.join(", ") || "--"}`,
          `- Context: ${selectedEvent.context}`
        ].join("\n")
      : "- none",
    "",
    "Preview:",
    ...(filteredEvents.length ? filteredEvents.slice(0, 40).map((event, index) => `${index + 1}. ${event.iso} | ${event.format} | ${event.raw} | line ${event.line} | ${event.context}`) : ["- none"])
  ].join("\n");
}

export function timestampBatchTriageCards(events: TimelineEvent[], filteredEvents: TimelineEvent[]) {
  const analysis = analyzeTimelineEvents(events, filteredEvents, "timestamp batch");
  const first = events[0]?.iso ?? "--";
  const last = events[events.length - 1]?.iso ?? "--";
  const risky = events.filter((event) => event.risk?.length);
  const formats = new Set(events.map((event) => event.format));
  return [
    {
      label: "批量提取",
      value: `${filteredEvents.length}/${events.length}`,
      level: events.length ? "info" : "warn",
      detail: events.length ? `${formats.size} 种格式；范围 ${first} -> ${last}` : "粘贴日志或文本后自动抽取多格式时间。"
    },
    {
      label: "风险上下文",
      value: `${risky.length}`,
      level: risky.length ? "warn" : "info",
      detail: risky.slice(0, 3).map((event) => `${event.raw}: ${event.risk?.join("/")}`).join(" | ") || "未命中失败登录、删除、命令执行等上下文提示。"
    },
    {
      label: "格式分布",
      value: analysis.formatRows.slice(0, 3).map(([format, count]) => `${format}:${count}`).join(" / ") || "--",
      level: formats.size > 1 ? "warn" : events.length ? "info" : "warn",
      detail: formats.size > 1 ? "多格式混合时要结合字段来源确认解释。" : "单一格式或暂无数据。"
    },
    {
      label: "时间密度",
      value: analysis.denseRows[0]?.[1] ? `${analysis.denseRows[0][1]} / min` : "--",
      level: analysis.denseRows.length ? "warn" : "info",
      detail: analysis.denseRows[0] ? `${analysis.denseRows[0][0]} 为最高密度分钟。` : "未发现分钟级高密度聚集。"
    }
  ];
}

type ParsedTimelineTime = { format: string; date: Date; timeBasis?: TimelineTimeBasis };

export function parseTimelineTimestamp(raw: string, clock?: CivilClock): ParsedTimelineTime | null {
  const value = raw.trim();
  if (value.length > MAX_SINGLE_VALUE_CHARS) return null;
  const uuidFields = parseUuidFields(value);
  if (uuidFields) return uuidTimestampCandidate(uuidFields);
  const numeric = /^-?\d+$/.test(value) ? BigInt(value) : /^0x[0-9a-f]+$/i.test(value) ? BigInt(value) : null;
  const numericFloat = /^-?\d+(?:\.\d+)?$/.test(value) ? Number(value) : null;
  const candidates: Array<{ format: string; date: Date }> = [];
  const add = (format: string, ms: number) => {
    const date = new Date(ms);
    if (!Number.isNaN(date.getTime()) && date.getUTCFullYear() >= 1970 && date.getUTCFullYear() <= 3000) candidates.push({ format, date });
  };
  const mongoObjectIdMs = parseMongoObjectIdTimestamp(value);
  if (mongoObjectIdMs != null) add("MongoDB ObjectId", mongoObjectIdMs);
  const ulidMs = parseUlidTimestamp(value);
  if (ulidMs != null) add("ULID timestamp", ulidMs);
  const ksuidMs = parseKsuidTimestamp(value);
  if (ksuidMs != null) add("KSUID timestamp", ksuidMs);
  if (numeric != null) {
    const numberValue = Number(numeric);
    const digits = value.replace(/^-/, "").length;
    if (digits === 10) add("Unix seconds", numberValue * 1000);
    if (digits <= 11) {
      add("Cocoa / CoreData seconds", numberValue * 1000 + COCOA_EPOCH_MS);
      add("Mac HFS+ seconds", numberValue * 1000 - HFS_EPOCH_OFFSET_MS);
      add("GPS seconds", numberValue * 1000 + GPS_EPOCH_MS);
    }
    if (digits === 13) add("Unix milliseconds", numberValue);
    if (digits === 16) add("Unix microseconds", Number(floorDivide(numeric, 1000n)));
    if (digits >= 17 && digits <= 19) {
      add("Unix / APFS nanoseconds", Number(floorDivide(numeric, 1_000_000n)));
      add("Windows FILETIME", Number(floorDivide(numeric, 10000n) - FILETIME_EPOCH_OFFSET_MS));
      add("Chrome/WebKit", Number(floorDivide(numeric, 1000n) - FILETIME_EPOCH_OFFSET_MS));
      add(".NET ticks", Number(floorDivide(numeric, 10000n) - DOTNET_EPOCH_OFFSET_MS));
      add("UUID v1 100ns timestamp", Number(floorDivide(numeric, 10000n) - UUID_GREGORIAN_OFFSET_MS));
      if (numeric >= 0n) {
        add("Discord snowflake", Number((numeric >> 22n) + DISCORD_SNOWFLAKE_EPOCH_MS));
        add("Twitter snowflake", Number((numeric >> 22n) + TWITTER_SNOWFLAKE_EPOCH_MS));
      }
    }
    const fatMs = parseFatPackedDateTime(numberValue);
    if (fatMs != null) add("FAT packed date/time", fatMs);
    if (/^0x/i.test(value)) {
      add("Hex Unix seconds", numberValue * 1000);
      add("Hex Unix milliseconds", numberValue);
    }
  } else if (numericFloat != null && Number.isFinite(numericFloat)) {
    if (numericFloat > 20000 && numericFloat < 1000000) add("OLE Automation days", Math.round((numericFloat - 25569) * DAY_MS));
    if (numericFloat > 0 && numericFloat < 4102444800) add("Unix seconds with fraction", Number(fractionalUnixMilliseconds(value)));
  } else {
    const civil = parseCivilTimestamp(value, clock);
    // Explicit dates carry their own calendar information. Only inferred values need a plausible year range.
    if (civil) return { format: civil.format, date: new Date(civil.ms), ...(civil.timeBasis && { timeBasis: civil.timeBasis }) };
  }
  const now = Date.now();
  const selected = candidates.sort((a, b) => Math.abs(now - a.date.getTime()) - Math.abs(now - b.date.getTime()))[0];
  if (!selected) return null;
  if (clock && candidates.length > 1) return { ...selected, timeBasis: { kind: "inferred", alternatives: candidates.length } };
  return selected;
}

export function classifyTimelineContext(context: string, source: string) {
  const text = `${source} ${context}`.toLowerCase();
  if (/(logon|login|logout|signin|sign-in|authentication|auth|password|mfa|2fa|account)/i.test(text)) return "Authentication";
  if (/(process|proc|pid=|cmd\.exe|powershell|pwsh|bash|sh\s+-c|exec|spawn|service|task scheduler|prefetch)/i.test(text)) return "Process";
  if (/(file|path|created|modified|deleted|rename|download|upload|write|read|hash|sha256|md5|document|attachment)/i.test(text)) return "File";
  if (/(http|https|dns|tcp|udp|ip=|src=|dst=|url|domain|host|connection|socket|beacon|network)/i.test(text)) return "Network";
  if (/(email|mail|smtp|imap|pop3|from:|to:|subject:|message-id|received:)/i.test(text)) return "Email";
  if (/(chrome|edge|firefox|safari|browser|history|cookie|cache|webcache|download)/i.test(text)) return "Browser";
  if (/(registry|reg_|hkey_|hkcu|hklm|runonce|winlogon|services\\|autorun)/i.test(text)) return "Registry";
  if (/(security|alert|blocked|malware|trojan|ransom|payload|exploit|cve|yara|ioc|edr|av|defender)/i.test(text)) return "Security";
  if (/(boot|shutdown|restart|kernel|system|event id|eventid|windows event)/i.test(text)) return "System";
  return "Other";
}

export function timelineContextRisks(context: string) {
  const risks = [
    /(failed|failure|denied|invalid password|bad password|authentication failed|logon failure)/i.test(context) ? "failed auth" : "",
    /(admin|administrator|root|sudo|privilege|elevat|uac|sebackupprivilege|debug privilege)/i.test(context) ? "privilege marker" : "",
    /(delete|deleted|remove|removed|wipe|cleared|truncate|shred)/i.test(context) ? "destructive action" : "",
    /(powershell|cmd\.exe|wscript|cscript|rundll32|regsvr32|mshta|bitsadmin|certutil|wmic)/i.test(context) ? "living-off-the-land command" : "",
    /(malware|trojan|ransom|payload|exploit|c2|beacon|ioc|yara|defender|quarantine)/i.test(context) ? "security marker" : "",
    /(external|public ip|tor|proxy|vpn|pastebin|telegram|discord webhook|ngrok|cloudflare tunnel)/i.test(context) ? "external service marker" : ""
  ].filter(Boolean);
  return risks;
}

export const TIMELINE_EVENT_LIMIT = 5000;
const MAX_TIMELINE_CONTEXT_CHARS = 4000;
const TIMESTAMP_VALUE_CACHE_LIMIT = 1024;

export type TimestampBatchRange = { from?: number; until?: number };
export type TimelineEventOrder = "time" | "line";
export type TimestampBatchOptions = {
  assumedZone?: AssumedTimeZone;
  fold?: CivilClock["fold"];
  syslogYear?: number;
  range?: TimestampBatchRange;
  query?: string;
  format?: string;
  includeMatches?: boolean;
  order?: TimelineEventOrder;
};

const timestampToken = new RegExp([
  `(?<=^|^<\\d{1,3}>)(?<syslog>${LEGACY_SYSLOG_TIME.source})(?=\\s|$)`,
  `\\b${COMMON_LOG_TIME.source}\\b`,
  TIMED_UUID_TOKEN,
  /\b[0-9a-f]{24}\b/,
  /\b[0-9A-HJKMNP-TV-Z]{26}\b/,
  /\b[0-9A-Za-z]{27}\b/,
  /\b\d{4}-\d{2}-\d{2}(?:T|[ \t]+)\d{2}:\d{2}(?::\d{2}(?:\.\d+)?)?(?:Z|[+-]\d{2}:?\d{2})?(?![\w:+-]|\.\d)/,
  /\b\d{4}:\d{2}:\d{2}[ \t]+\d{2}:\d{2}:\d{2}\b/,
  /\b\d{4}\/\d{1,2}\/\d{1,2}[ T]\d{1,2}:\d{2}(?::\d{2})?\b/,
  /\b\d{14}(?:[.,]\d+)?(?:Z|[+-]\d{4})(?![\w:+-]|\.\d)/,
  /\b[a-z]{3},\s+\d{1,2}\s+[a-z]{3}\s+\d{4}\s+\d{2}:\d{2}:\d{2}\s+(?:GMT|UTC|[+-]\d{4})\b/,
  /\b0x[0-9a-f]{8,16}\b/,
  /(?<![\w.+-])-?\d{9,10}\.\d+(?!\w|\.\d)/,
  /(?<![\w.+-])-?(?:\d{10}|\d{13}|\d{16,19})(?!\w|\.\d)/,
  /(?<![\w.])\d{5,6}\.\d{1,8}(?!\w|\.\d)/
].map((pattern) => typeof pattern === "string" ? pattern : pattern.source).join("|"), "gi");

function timelineContextStart(text: string, offset: number, width: number) {
  return Math.min(Math.max(0, offset - Math.max(0, Math.floor((MAX_TIMELINE_CONTEXT_CHARS - width) / 2))),
    Math.max(0, text.length - MAX_TIMELINE_CONTEXT_CHARS));
}

export function parseTimestampBatch(raw: string, source = "pasted text", limit = TIMELINE_EVENT_LIMIT, sourceId?: string, options?: TimestampBatchOptions) {
  if (raw.length > MAX_TIMESTAMP_BATCH_CHARS) {
    throw new RangeError(`TIMESTAMP_BATCH_TOO_LARGE:${MAX_TIMESTAMP_BATCH_CHARS}`);
  }
  type Match = ParsedTimelineTime & { raw: string; line: number; column: number; context: string; lineHit: number };
  const byTime = (a: Match, b: Match) => a.date.getTime() - b.date.getTime();
  const matches: Match[] = [];
  const localFormat = new Intl.DateTimeFormat(undefined, {
    year: "numeric", month: "numeric", day: "numeric", hour: "numeric", minute: "numeric", second: "numeric"
  });
  const clock = options?.assumedZone
    ? { assumedZone: options.assumedZone, systemZone: localFormat.resolvedOptions().timeZone, fold: options.fold } : undefined;
  const syslogClock = clock ?? { assumedZone: "system", systemZone: localFormat.resolvedOptions().timeZone } as const;
  const { from = -Infinity, until = Infinity } = options?.range ?? {};
  const needle = options?.query?.trim().toLowerCase() ?? "";
  const sourceMatches = !needle || source.toLowerCase().includes(needle);
  const formatFilter = options?.format;
  const includeMatches = options?.includeMatches !== false;
  const byLine = options?.order === "line";
  const formats = new Set<string>();
  const parsedValues = new Map<string, ParsedTimelineTime | "missing-year" | "invalid-time" | null>();
  const unresolvedSyslog = { missingYear: 0, invalidTime: 0 };
  let previousEpoch = NaN;
  let previousLocal = "";
  const formatLocal = (epoch: number) => {
    if (epoch !== previousEpoch) {
      previousLocal = localFormat.format(epoch);
      previousEpoch = epoch;
    }
    return previousLocal;
  };
  let total = 0;
  let inRangeTotal = 0;
  let matchingTotal = 0;
  let firstMatch = Infinity;
  let lastMatch = -Infinity;
  let line = 0;
  let lineStart = 0;
  let latestRetainedTime = Infinity;
  for (const end of raw.matchAll(/\r\n|[\n\r]|$/g)) {
    const text = raw.slice(lineStart, end.index);
    lineStart = end.index + end[0].length;
    line += 1;
    let lineHit: number | undefined;
    for (const match of text.matchAll(timestampToken)) {
      const value = match[0];
      let parsed = parsedValues.get(value);
      if (parsed === undefined) {
        parsed = match.groups?.syslog
          ? parseLegacySyslogTimestamp(value, options?.syslogYear, syslogClock)
          : parseTimelineTimestamp(value, clock);
        if (value.length <= MAX_SINGLE_VALUE_CHARS) {
          if (parsedValues.size >= TIMESTAMP_VALUE_CACHE_LIMIT) parsedValues.clear();
          parsedValues.set(value, parsed);
        }
      }
      if (parsed === "missing-year") {
        unresolvedSyslog.missingYear += 1;
        continue;
      }
      if (parsed === "invalid-time") {
        unresolvedSyslog.invalidTime += 1;
        continue;
      }
      if (!parsed) continue;
      total += 1;
      const epochMs = parsed.date.getTime();
      if (epochMs < from || epochMs >= until) continue;
      inRangeTotal += 1;
      if (!includeMatches) continue;
      formats.add(parsed.format);
      if (formatFilter && parsed.format !== formatFilter) continue;
      if (!sourceMatches) {
        lineHit ??= findTimelineKeyword(text, needle)?.start ?? -1;
        if (lineHit < 0 && !parsed.format.toLowerCase().includes(needle)
          && !parsed.date.toISOString().toLowerCase().includes(needle) && !formatLocal(epochMs).toLowerCase().includes(needle)) continue;
      }
      matchingTotal += 1;
      firstMatch = Math.min(firstMatch, epochMs);
      lastMatch = Math.max(lastMatch, epochMs);
      // Earlier input wins a tie at the retention boundary.
      if (limit <= 0 || (byLine ? matches.length >= limit : epochMs >= latestRetainedTime)) continue;
      matches.push({ ...parsed, raw: value, line, column: match.index ?? 0, context: text, lineHit: lineHit ?? -1 });
      if (!byLine && matches.length >= limit * 2) {
        matches.sort(byTime);
        matches.length = limit;
        latestRetainedTime = matches[limit - 1].date.getTime();
      }
    }
  }
  const recentThreshold = Date.now() + DAY_MS;
  const oldThreshold = Date.UTC(1980, 0, 1);
  if (!byLine) matches.sort(byTime);
  const events: TimelineEvent[] = matches.slice(0, limit).map((match) => {
    const { date, raw, line, column, context: sourceLine, format, timeBasis, lineHit } = match;
    const epochMs = date.getTime();
    const contextTruncated = sourceLine.length > MAX_TIMELINE_CONTEXT_CHARS;
    const contextStart = timelineContextStart(sourceLine, column, raw.length);
    const context = sourceLine.slice(contextStart, contextStart + MAX_TIMELINE_CONTEXT_CHARS).trim();
    let matchingContext: TimelineEvent["matchingContext"];
    if (contextTruncated && lineHit >= 0 && !context.toLowerCase().includes(needle)) {
      const start = timelineContextStart(sourceLine, lineHit, needle.length);
      if (start !== contextStart) matchingContext = {
        text: sourceLine.slice(start, start + MAX_TIMELINE_CONTEXT_CHARS), column: start + 1,
      };
    }
    return {
      id: `${sourceId ?? source}-${line}-${column}-${raw}`,
      iso: date.toISOString(),
      local: formatLocal(epochMs),
      raw,
      format,
      category: classifyTimelineContext(context, source),
      line,
      column: column + 1,
      source,
      ...(sourceId ? { sourceId } : {}),
      context,
      ...(contextTruncated ? { contextTruncated } : {}),
      ...(matchingContext ? { matchingContext } : {}),
      ...(timeBasis ? { timeBasis } : {}),
      epochMs,
      risk: [
        ...(epochMs > recentThreshold ? ["future timestamp"] : []),
        ...(epochMs < oldThreshold ? ["very old timestamp"] : []),
        ...timelineContextRisks(context)
      ]
    };
  });
  return { events, total, inRangeTotal, matchingTotal, unresolvedSyslog, formats: Array.from(formats),
    bounds: matchingTotal ? { first: firstMatch, last: lastMatch } : null };
}

export function parseTimestampCandidates(raw: string, source = "pasted text", limit = TIMELINE_EVENT_LIMIT) {
  return parseTimestampBatch(raw, source, limit).events;
}

export function analyzeTimelineEvents(events: TimelineEvent[], filteredEvents: TimelineEvent[], source: string) {
  const formats = new Map<string, number>();
  const lines = new Map<number, number>();
  const duplicateIso = new Map<string, number>();
  const sources = new Map<string, number>();
  const days = new Map<string, number>();
  const minuteBuckets = new Map<string, number>();
  const categories = new Map<string, number>();
  events.forEach((event) => {
    formats.set(event.format, (formats.get(event.format) ?? 0) + 1);
    lines.set(event.line, (lines.get(event.line) ?? 0) + 1);
    duplicateIso.set(event.iso, (duplicateIso.get(event.iso) ?? 0) + 1);
    sources.set(event.source, (sources.get(event.source) ?? 0) + 1);
    days.set(event.iso.slice(0, 10), (days.get(event.iso.slice(0, 10)) ?? 0) + 1);
    minuteBuckets.set(event.iso.slice(0, 16), (minuteBuckets.get(event.iso.slice(0, 16)) ?? 0) + 1);
    categories.set(event.category ?? classifyTimelineContext(event.context, event.source), (categories.get(event.category ?? classifyTimelineContext(event.context, event.source)) ?? 0) + 1);
  });
  const first = events[0];
  const last = events[events.length - 1];
  const sortedEvents = [...events].sort((a, b) => (a.epochMs ?? 0) - (b.epochMs ?? 0));
  const gapRows = sortedEvents.slice(1).map((event, index) => {
    const previous = sortedEvents[index];
    const seconds = Math.max(0, Math.floor(((event.epochMs ?? 0) - (previous.epochMs ?? 0)) / 1000));
    return {
      from: previous.iso,
      to: event.iso,
      seconds,
      duration: formatTimelineDuration(seconds),
      fromContext: previous.context,
      toContext: event.context
    };
  }).filter((gap) => gap.seconds > 0).sort((a, b) => b.seconds - a.seconds).slice(0, 40);
  const denseBuckets = Array.from(minuteBuckets.entries()).filter(([, count]) => count >= 5).sort((a, b) => b[1] - a[1]);
  const duplicateRows = Array.from(duplicateIso.entries())
    .filter(([, count]) => count > 1)
    .map(([iso, count]) => {
      const grouped = events.filter((event) => event.iso === iso);
      return {
        iso,
        count,
        formats: Array.from(new Set(grouped.map((event) => event.format))).join(", "),
        lines: grouped.slice(0, 12).map((event) => String(event.line)).join(", "),
        contexts: grouped.slice(0, 3).map((event) => event.context).join("\n")
      };
    })
    .sort((a, b) => b.count - a.count || a.iso.localeCompare(b.iso))
    .slice(0, 60);
  const sessionRows: Array<{ start: string; end: string; events: number; duration: string; sources: string; categories: string; risks: string; firstContext: string; lastContext: string }> = [];
  let currentSession: TimelineEvent[] = [];
  const flushSession = () => {
    if (!currentSession.length) return;
    const start = currentSession[0];
    const end = currentSession[currentSession.length - 1];
    const durationSeconds = Math.max(0, Math.floor(((end.epochMs ?? 0) - (start.epochMs ?? 0)) / 1000));
    const sourceCounts = new Map<string, number>();
    const categoryCounts = new Map<string, number>();
    const risks = new Set<string>();
    currentSession.forEach((event) => {
      sourceCounts.set(event.source, (sourceCounts.get(event.source) ?? 0) + 1);
      const category = event.category ?? classifyTimelineContext(event.context, event.source);
      categoryCounts.set(category, (categoryCounts.get(category) ?? 0) + 1);
      event.risk?.forEach((risk) => risks.add(risk));
    });
    sessionRows.push({
      start: start.iso,
      end: end.iso,
      events: currentSession.length,
      duration: formatTimelineDuration(durationSeconds),
      sources: Array.from(sourceCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 4).map(([item, count]) => `${item} (${count})`).join(", "),
      categories: Array.from(categoryCounts.entries()).sort((a, b) => b[1] - a[1]).slice(0, 5).map(([item, count]) => `${item} (${count})`).join(", "),
      risks: Array.from(risks).join(", ") || "--",
      firstContext: start.context,
      lastContext: end.context
    });
    currentSession = [];
  };
  sortedEvents.forEach((event) => {
    const previous = currentSession[currentSession.length - 1];
    if (previous && (event.epochMs ?? 0) - (previous.epochMs ?? 0) > 30 * 60 * 1000) flushSession();
    currentSession.push(event);
  });
  flushSession();
  const spanMs = first?.epochMs != null && last?.epochMs != null ? last.epochMs - first.epochMs : 0;
  const rows: Array<[string, string]> = [
    ["Events", String(events.length)],
    ["Filtered", String(filteredEvents.length)],
    ["First", first?.iso ?? "--"],
    ["Last", last?.iso ?? "--"],
    ["Span", events.length > 1 ? formatTimelineDuration(Math.floor(spanMs / 1000)) : "--"],
    ["Largest gap", gapRows[0] ? `${gapRows[0].duration} (${gapRows[0].from} -> ${gapRows[0].to})` : "--"],
    ["Sources", String(sources.size)],
    ["Days", String(days.size)],
    ["Sessions", String(sessionRows.length)],
    ["Formats", Array.from(formats.entries()).map(([format, count]) => `${format}: ${count}`).join(", ") || "--"],
    ["Categories", Array.from(categories.entries()).map(([category, count]) => `${category}: ${count}`).join(", ") || "--"],
    ["Source", source]
  ];
  const findings: Array<{ level: string; title: string; detail: string }> = [];
  const future = events.filter((event) => event.risk?.includes("future timestamp"));
  const old = events.filter((event) => event.risk?.includes("very old timestamp"));
  const denseLines = Array.from(lines.entries()).filter(([, count]) => count > 3);
  const duplicates = Array.from(duplicateIso.entries()).filter(([, count]) => count > 1);
  if (!events.length) findings.push({ level: "warn", title: "No timestamp extracted", detail: "No supported timestamp pattern was found in the current input." });
  if (events.length >= 5000) findings.push({ level: "warn", title: "Timeline truncated", detail: "Only the first 5000 normalized events are kept in this browser view." });
  if (future.length) findings.push({ level: "warn", title: "Future timestamps", detail: future.slice(0, 8).map((event) => `${event.iso} line ${event.line}`).join("\n") });
  if (old.length) findings.push({ level: "info", title: "Very old timestamps", detail: old.slice(0, 8).map((event) => `${event.iso} line ${event.line}`).join("\n") });
  if (denseLines.length) findings.push({ level: "info", title: "Multiple timestamps on same line", detail: denseLines.slice(0, 8).map(([line, count]) => `line ${line}: ${count}`).join(", ") });
  if (duplicates.length) findings.push({ level: "info", title: "Repeated normalized times", detail: duplicates.slice(0, 8).map(([iso, count]) => `${iso} x${count}`).join("\n") });
  if (Array.from(categories.keys()).filter((category) => category !== "Other").length >= 4) findings.push({ level: "info", title: "Multi-domain activity", detail: Array.from(categories.entries()).sort((a, b) => b[1] - a[1]).map(([category, count]) => `${category}: ${count}`).join(", ") });
  const riskySessions = sessionRows.filter((session) => session.risks !== "--");
  if (riskySessions.length) findings.push({ level: "warn", title: "Activity sessions worth review", detail: riskySessions.slice(0, 6).map((session) => `${session.start} -> ${session.end}: ${session.risks}`).join("\n") });
  if (formats.size > 3) findings.push({ level: "info", title: "Mixed timestamp formats", detail: Array.from(formats.keys()).join(", ") });
  if (gapRows[0]?.seconds > 3600) findings.push({ level: "info", title: "Large timeline gap", detail: `${gapRows[0].duration} between ${gapRows[0].from} and ${gapRows[0].to}` });
  if (denseBuckets.length) findings.push({ level: "info", title: "Dense minute bucket", detail: denseBuckets.slice(0, 8).map(([bucket, count]) => `${bucket}: ${count}`).join("\n") });
  if (!findings.length) findings.push({ level: "info", title: "Timeline normalized", detail: `${events.length} event(s) sorted by UTC time.` });
  return {
    rows,
    findings,
    formatRows: Array.from(formats.entries()).sort((a, b) => b[1] - a[1]).map(([format, count]) => [format, String(count)] as [string, string]),
    categoryRows: Array.from(categories.entries()).sort((a, b) => b[1] - a[1]).map(([category, count]) => [category, String(count)] as [string, string]),
    sourceRows: Array.from(sources.entries()).sort((a, b) => b[1] - a[1]).map(([item, count]) => [item, String(count)] as [string, string]),
    dayRows: Array.from(days.entries()).sort((a, b) => a[0].localeCompare(b[0])).map(([item, count]) => [item, String(count)] as [string, string]),
    gapRows,
    denseRows: denseBuckets.map(([bucket, count]) => [bucket, String(count)] as [string, string]),
    duplicateRows,
    sessionRows
  };
}

export function timelineToCsv(events: TimelineEvent[]) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  const columns = ["iso", "local", "epoch_ms", "format", "category", "raw", "line", "source", "risk", "context"];
  const includeLocation = events.some((event) => event.column != null || event.sourceId || event.contextTruncated);
  const includeTimeBasis = events.some((event) => event.timeBasis);
  const includeAssumedYear = events.some((event) => event.timeBasis?.kind === "assumed" && event.timeBasis.assumedYear !== undefined);
  const includeAlternate = events.some((event) => event.timeBasis?.kind === "assumed" && event.timeBasis.alternateIso !== undefined);
  const includeSearchContext = events.some((event) => event.matchingContext);
  if (includeLocation) columns.push("column", "source_id", "context_truncated");
  if (includeTimeBasis) columns.push("time_basis", "time_zone", "utc_offset_minutes", "possible_interpretations");
  if (includeAssumedYear) columns.push("assumed_year");
  if (includeAlternate) columns.push("alternate_utc");
  if (includeSearchContext) columns.push("search_context_column", "search_context");
  return [columns.join(","), ...events.map((event) => {
    const cells = [event.iso, event.local, event.epochMs ?? "", event.format,
      event.category ?? classifyTimelineContext(event.context, event.source), event.raw, event.line, event.source,
      event.risk?.join("; ") ?? "", event.context];
    if (includeLocation) cells.push(event.column ?? "", event.sourceId ?? "", event.contextTruncated ? "true" : "");
    if (includeTimeBasis) {
      const basis = event.timeBasis;
      cells.push(basis?.kind ?? "", basis && "zone" in basis ? basis.zone : "",
        basis && "offsetMinutes" in basis ? basis.offsetMinutes : "", basis?.kind === "inferred" ? basis.alternatives : "");
    }
    if (includeAssumedYear) cells.push(event.timeBasis?.kind === "assumed" ? event.timeBasis.assumedYear ?? "" : "");
    if (includeAlternate) cells.push(event.timeBasis?.kind === "assumed" ? event.timeBasis.alternateIso ?? "" : "");
    const encoded = cells.map((cell, index) => (index === 7 || index === 9) ? spreadsheetCsvCell(cell) : escape(cell));
    if (includeSearchContext) encoded.push(escape(event.matchingContext?.column ?? ""), spreadsheetCsvCell(event.matchingContext?.text));
    return encoded.join(",");
  })].join("\n");
}

export function timelineEventPriorityScore(event: TimelineEvent) {
  const context = `${event.format} ${event.category ?? ""} ${event.context}`.toLowerCase();
  return (
    (event.risk?.length ?? 0) * 220
    + (/login|auth|password|token|session|admin|remote|download|execute|deleted?|failed?|error|attachment|email|ip|url/.test(context) ? 80 : 0)
    + (/filetime|chrome|webkit|uuid|objectid|ulid|ksuid|snowflake|ldap|exif|hfs|ole|cocoa/i.test(event.format) ? 45 : 0)
  );
}

export function timelineGapsToCsv(gaps: Array<{ from: string; to: string; seconds: number; duration: string; fromContext: string; toContext: string }>) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["from", "to", "seconds", "duration", "from_context", "to_context"].join(","),
    ...gaps.map((gap) => [gap.from, gap.to, gap.seconds, gap.duration, gap.fromContext, gap.toContext].map(escape).join(","))
  ].join("\n");
}

export function timelineSessionsToCsv(sessions: Array<{ start: string; end: string; events: number; duration: string; sources: string; categories: string; risks: string; firstContext: string; lastContext: string }>) {
  const escape = (value: string | number) => {
    const text = String(value);
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["start", "end", "events", "duration", "sources", "categories", "risks", "first_context", "last_context"].join(","),
    ...sessions.map((session) => [session.start, session.end, session.events, session.duration, session.sources, session.categories, session.risks, session.firstContext, session.lastContext].map(escape).join(","))
  ].join("\n");
}

export function timelineEventSummary(event: TimelineEvent) {
  return [
    `ISO: ${event.iso}`,
    `Local: ${event.local}`,
    `Epoch ms: ${event.epochMs ?? "--"}`,
    `Format: ${event.format}`,
    `Category: ${event.category ?? classifyTimelineContext(event.context, event.source)}`,
    `Raw: ${event.raw}`,
    `Line: ${event.line}`,
    `Source: ${event.source}`,
    `Check: ${event.risk?.join(", ") || "--"}`,
    "",
    event.context
  ].join("\n");
}

export function timelineReportText(events: TimelineEvent[], findings: Array<{ level: string; title: string; detail: string }>, rows: Array<[string, string]>, sessions: Array<{ start: string; end: string; events: number; duration: string; sources: string; categories: string; risks: string; firstContext: string; lastContext: string }> = []) {
  const lines = [
    "# Timeline Analysis",
    "",
    "## Summary",
    ...rows.map(([key, value]) => `- ${key}: ${limitReportText(value, 800)}`),
    "",
    "## Findings",
    ...findings.map((finding) => `- [${finding.level.toUpperCase()}] ${finding.title}: ${limitReportText(finding.detail, 1200)}`),
    "",
    "## Activity Sessions",
    ...(sessions.length
      ? sessions.slice(0, 80).map((session) => `- ${session.start} -> ${session.end} | ${session.events} event(s) | ${session.duration} | ${session.categories}${session.risks !== "--" ? ` | review=${session.risks}` : ""}`)
      : ["- --"]),
    "",
    "## Events",
    ...(events.length
      ? events.slice(0, 200).map((event) => `- ${event.iso} | ${event.format} | ${event.category ?? classifyTimelineContext(event.context, event.source)} | line ${event.line} | ${limitReportText(event.context, 1200)}`)
      : ["- --"])
  ];
  return limitReportText(lines.join("\n"), 30000);
}
