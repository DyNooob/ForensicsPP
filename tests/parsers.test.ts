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

import { describe, expect, it, vi } from "vitest";
import { zipSync } from "fflate";
import initSqlJs from "sql.js";
import { analyzeIocs, locateIocOccurrences } from "../src/features/ioc/analyzer";
import { qrOriginalLocation } from "../src/features/qr/analyzer";
import { filterSqlRows, parseSqlDump, sqlRowsToCsv } from "../src/features/sql/analyzer";
import { displaySqliteCell, exportSqliteTableCsv, getSqliteColumns, getSqliteTables, loadSqliteTableRows, loadSqliteTableRowsForExport, quoteSqlIdentifier, quoteSqlLiteral, runSqliteQuery, sqliteFilterWhere, sqliteHexDump, sqliteInternalRowidIdentifier, sqliteQueryExport, sqliteRowJsonPayload, sqliteRowsToCsv, sqliteSelectedRowJson } from "../src/features/sqlite/analyzer";
import { preferredSqliteWriteKind, sqliteFieldBinding, sqliteFieldDraft, sqliteFieldDraftChanged, SqliteWriteValueError, type SqliteFieldDraft } from "../src/features/sqlite/writeFields";
import { dateRows, MAX_TIMESTAMP_BATCH_CHARS, parseFatPackedDateTime, parseMongoObjectIdTimestamp, parseTimelineTimestamp, parseTimestampBatch, parseTimestampCandidates, parseTimestampRows, parseUlidTimestamp, timelineToCsv, timestampCandidateRows, timestampRowsToCsv, timestampSourceExcerpt } from "../src/features/timestamp/analyzer";
import { analyzeTimelineSources, MAX_TIMELINE_TEXT_BYTES, timelineJson, timelineUtcDayRange } from "../src/features/timeline/analysis";
import { readTimelineSourceContext } from "../src/features/timeline/sourceContext";
import type { TimestampWorkerRequest } from "../src/features/timestamp/timestamp.worker";
import { parseArchiveEntries } from "../src/tools/ArchiveTool";

describe("forensic timestamp identifiers", () => {
  it("reads the exact original log line and bounded neighbors using parsed coordinates", () => {
    const raw = "2025-01-01T01:02:03Z";
    const lineText = `  report ${raw}  ${"x".repeat(5_000)} END  `;
    const preceding = "x".repeat(399) + "🌙 aligned";
    const text = [preceding, "", lineText].join("\r\n") + "\rnext\n";
    const event = parseTimestampBatch(text, "source.log").events[0];
    const location = { line: event.line, column: event.column!, raw: event.raw };
    const context = readTimelineSourceContext(text, location);
    expect(location).toEqual({ line: 3, column: 10, raw });
    expect(context).toEqual({
      lineText,
      before: [{ number: 1, text: "x".repeat(399), truncated: true }, { number: 2, text: "", truncated: false }],
      after: [{ number: 4, text: "next", truncated: false }, { number: 5, text: "", truncated: false }],
    });
    expect(readTimelineSourceContext(text, { ...location, column: 11 })).toBeNull();
    expect(readTimelineSourceContext(text, { ...location, line: 20 })).toBeNull();
  });

  it("maps a case-insensitive keyword to the complete original characters", () => {
    const raw = "2025-01-01T01:02:03Z";
    const lineText = `${raw} ${"İ".repeat(4_000)} EDGE🌙 İ`;
    const location = { line: 1, column: 1, raw };
    const range = readTimelineSourceContext(lineText, location, "edge🌙")?.keyword;
    const start = lineText.indexOf("EDGE🌙");
    expect(range).toEqual({ start, end: start + "EDGE🌙".length });
    expect(readTimelineSourceContext(lineText, location, "🌙 i")?.keyword)
      .toEqual({ start: lineText.indexOf("🌙"), end: lineText.length });
    expect(readTimelineSourceContext(lineText, location, "01:02:04")?.keyword).toBeUndefined();
  });

  it("sets the event's UTC calendar day, including dates before the Unix epoch", () => {
    expect(timelineUtcDayRange(Date.parse("1969-12-31T23:59:59.999Z"))).toEqual({ from: -86_400_000, until: 0 });
    expect(timelineUtcDayRange(Date.parse("2024-02-29T23:59:59Z"))).toEqual({
      from: Date.parse("2024-02-29T00:00:00Z"), until: Date.parse("2024-03-01T00:00:00Z"),
    });
    expect(timelineUtcDayRange(NaN)).toBeNull();
  });

  it("decodes a known ULID timestamp", () => {
    expect(parseUlidTimestamp("01ARZ3NDEKTSV4RRFFQ69G5FAV")).toBe(1469922850259);
  });

  it("decodes the timestamp prefix of a MongoDB ObjectId", () => {
    expect(parseMongoObjectIdTimestamp("507f1f77bcf86cd799439011")).toBe(1350508407000);
  });

  it("decodes a FAT packed timestamp", () => {
    const packed = ((2026 - 1980) << 25) | (7 << 21) | (12 << 16) | (14 << 11) | (35 << 5) | 14;
    expect(parseFatPackedDateTime(packed)).toBe(Date.UTC(2026, 6, 12, 14, 35, 28));
    expect(parseFatPackedDateTime(((2025 - 1980) << 25) | (2 << 21) | (29 << 16))).toBeNull();
  });

  it.each([
    "2025-02-30T12:00:00Z", "2025:02:29 12:00:00", "2025/2/29 12:00:00",
    "20250229120000Z", "Sat, 30 Feb 2025 12:00:00 GMT",
    "2025-01-01T12:00:00+2360", "2025-01-01T24:00:00Z"
  ])("rejects rollover for %s in conversion and extraction", (raw) => {
    expect(timestampCandidateRows(parseTimestampRows(raw))).toEqual([]);
    expect(parseTimelineTimestamp(raw)).toBeNull();
    expect(parseTimestampCandidates(`time=${raw}`)).toEqual([]);
  });

  it("validates leap days and preserves the original offset until conversion", () => {
    const events = parseTimestampCandidates("time=2024-02-29t00:30:00.999999+0530. LDAP=20240229003000,9999+0530");
    expect(events.map(({ raw, iso }) => [raw, iso])).toEqual([
      ["2024-02-29t00:30:00.999999+0530", "2024-02-28T19:00:00.999Z"],
      ["20240229003000,9999+0530", "2024-02-28T19:00:00.999Z"]
    ]);
    expect(timestampCandidateRows(parseTimestampRows("2024-02-29"))).toEqual([["ISO date (UTC)", "2024-02-29T00:00:00.000Z"]]);
    expect(timestampCandidateRows(parseTimestampRows("2024-02-29 09:30"))).toEqual([
      ["ISO local (system time zone)", new Date(2024, 1, 29, 9, 30).toISOString()]
    ]);
  });

  it.each([
    ["1700000000000999999", "Unix / APFS nanoseconds", "2023-11-14T22:13:20.000Z"],
    ["-1700000000000000001", "Unix / APFS nanoseconds", "1916-02-18T01:46:39.999Z"],
    ["1700000000000999", "Unix microseconds", "2023-11-14T22:13:20.000Z"],
    ["1700000000.0009999999999", "Unix seconds with fraction", "2023-11-14T22:13:20.000Z"],
    ["-0.00001", "Unix seconds with fraction", "1969-12-31T23:59:59.999Z"]
  ])("uses integer arithmetic before truncating %s to milliseconds", (raw, label, iso) => {
    expect(timestampCandidateRows(parseTimestampRows(raw))).toContainEqual([label, iso]);
    if (!raw.startsWith("-")) {
      // Keep the plausible-date heuristic independent of the day this suite runs.
      vi.useFakeTimers();
      try {
        vi.setSystemTime(new Date(iso));
        expect(parseTimestampCandidates(`time=${raw}`)).toEqual([expect.objectContaining({ iso, raw })]);
      } finally {
        vi.useRealTimers();
      }
    }
  });

  it("reports coverage and keeps the earliest bounded matches across input order", () => {
    const input = Array.from({ length: 64 }, (_, index) => `2024-01-01T00:00:${String(59 - (index % 60)).padStart(2, "0")}Z`).join("\r");
    const actual = parseTimestampBatch(input, "clock.log", 5);
    expect(actual.total).toBe(64);
    expect(actual.events.map(({ line }) => line)).toEqual([60, 59, 58, 57, 56]);
  });

  it("keeps the first matching source locations when the timeline is capped in line order", async () => {
    const first = "2025-01-01T00:00:00Z skip\n2025-01-03T00:00:00Z keep\n" + "2025-01-02T00:00:00Z keep\n".repeat(4998);
    const sources = [
      { id: "first", name: "audit.log", content: first, size: first.length, lastModified: 0 },
      { id: "second", name: "audit.log", content: "2024-01-01T00:00:00Z keep\n".repeat(3), size: 78, lastModified: 0 },
    ];
    const filters = { query: "keep" };
    const parse = async ({ source, name, sourceId, limit, options }: TimestampWorkerRequest) =>
      parseTimestampBatch(String(source), name, limit, sourceId, options);
    const signal = new AbortController().signal;
    const byLine = await analyzeTimelineSources(sources, parse, signal, undefined, filters, "line");
    expect([byLine.total, byLine.matchingTotal, byLine.events.length]).toEqual([5003, 5002, 5000]);
    expect(byLine.events[0]).toMatchObject({ sourceId: "first", line: 2, iso: "2025-01-03T00:00:00.000Z" });
    expect(byLine.events.at(-1)).toMatchObject({ sourceId: "second", line: 1 });
    expect(byLine.outcomes[1]).toMatchObject({ matches: 3, matchedFilters: 3 });
    expect(JSON.parse(timelineJson("audit", byLine.events, byLine))).toMatchObject({ retentionOrder: "line", truncated: true });
    const byTime = await analyzeTimelineSources(sources, parse, signal, undefined, filters);
    expect(byTime.events[0]).toMatchObject({ sourceId: "second", line: 1 });
    expect(byTime.events.some(event => event.sourceId === "first" && event.line === 2)).toBe(false);
    expect(byTime.bounds).toEqual(byLine.bounds);
  });

  it("documents the assumed source zone without shifting timestamps that specify their own offsets", () => {
    const { events } = parseTimestampBatch([
      "assumed 2024-01-02 09:30:00",
      "explicit 2024-01-02T09:30:00+08:00",
      "utc 2024-01-02T09:30:00Z",
    ].join("\r\n"), "zones.log", undefined, undefined, { assumedZone: "+05:45" });
    expect(events.map(({ iso, line, timeBasis }) => ({ iso, line, timeBasis }))).toEqual([
      { iso: "2024-01-02T01:30:00.000Z", line: 2, timeBasis: { kind: "explicit", zone: "+08:00", offsetMinutes: 480 } },
      { iso: "2024-01-02T03:45:00.000Z", line: 1, timeBasis: { kind: "assumed", zone: "+05:45", offsetMinutes: 345 } },
      { iso: "2024-01-02T09:30:00.000Z", line: 3, timeBasis: { kind: "explicit", zone: "UTC", offsetMinutes: 0 } },
    ]);
    expect(timelineToCsv(events)).toContain("time_basis,time_zone,utc_offset_minutes,possible_interpretations");
    expect(timelineToCsv(events)).toContain("assumed,+05:45,345,");
    const first = parseTimestampBatch("event=1700000000", "raw", undefined, undefined, { assumedZone: "Z" }).events[0];
    const second = parseTimestampBatch("event=1700000000", "raw", undefined, undefined, { assumedZone: "+05:45" }).events[0];
    expect(first.iso).toBe(second.iso);
    expect(first.timeBasis).toMatchObject({ kind: "inferred", alternatives: expect.any(Number) });
  });

  it("extracts Apache and Nginx access timestamps with their source offsets", () => {
    const access = '192.0.2.15 - - [10/Oct/2000:13:55:36 -0700] "GET / HTTP/1.1" 200 42';
    const text = [
      access,
      "invalid [31/Apr/2025:08:00:00 +0800] [10/Oct/2025:08:00:00 +1260]",
      '2000-10-10T20:50:00Z response',
    ].join("\r\n");
    const { total, events } = parseTimestampBatch(text, "access.log", undefined, "evid:access", { assumedZone: "+08:00" });
    expect(total).toBe(2);
    expect(events.map(({ iso, line }) => [iso, line])).toEqual([
      ["2000-10-10T20:50:00.000Z", 3], ["2000-10-10T20:55:36.000Z", 1],
    ]);
    expect(events[1]).toMatchObject({
      format: "Web access log (CLF)", raw: "10/Oct/2000:13:55:36 -0700", column: access.indexOf("[") + 2,
      sourceId: "evid:access", timeBasis: { kind: "explicit", zone: "-07:00", offsetMinutes: -420 },
    });
    expect(timestampCandidateRows(parseTimestampRows("[10/Oct/2000:13:55:36 -0700]"))).toEqual([
      ["Web access log (CLF)", "2000-10-10T20:55:36.000Z"],
    ]);
    expect(timestampCandidateRows(parseTimestampRows("[31/Apr/2025:08:00:00 +0800]"))).toEqual([]);
  });

  it("requires a source year for legacy Syslog and exports both assumptions with the event", async () => {
    const content = [
      "<34>Feb 29 11:05:00 host service: ready",
      "Feb  9 10:00:00 other test: Feb 29 11:05:00 in message body",
      "Feb 30 10:00:00 host invalid day",
      "2024-02-01T00:00:00Z explicit outside source year",
    ].join("\r");
    const source = { id: "evid:syslog", name: "syslog", content, size: content.length, lastModified: 0, assumedZone: "+05:45" as const };
    const parse = async ({ source, name, sourceId, limit, options }: import("../src/features/timestamp/timestamp.worker").TimestampWorkerRequest) =>
      parseTimestampBatch(String(source), name, limit, sourceId, options);
    const signal = new AbortController().signal;
    expect(parseTimelineTimestamp("Feb  9 10:00:00")).toBeNull();
    const unresolved = await analyzeTimelineSources([source], parse, signal);
    expect(unresolved.total).toBe(1);
    expect(JSON.parse(timelineJson("syslog", unresolved.events, unresolved)).sources[0]).toMatchObject({
      unresolvedSyslog: { missingYear: 2, invalidTime: 1 },
    });
    const resolved = await analyzeTimelineSources([{ ...source, syslogYear: 2024 }], parse, signal, undefined, { format: "Syslog (RFC 3164)" });
    expect([resolved.total, resolved.matchingTotal]).toEqual([3, 2]);
    expect(resolved.events.map(({ iso, line, column }) => [iso, line, column])).toEqual([
      ["2024-02-09T04:15:00.000Z", 2, 1], ["2024-02-29T05:20:00.000Z", 1, 5],
    ]);
    const exported = JSON.parse(timelineJson("syslog", resolved.events, resolved));
    expect(exported).toMatchObject({
      sources: [{ syslogYear: 2024, unresolvedSyslog: { missingYear: 0, invalidTime: 1 } }],
    });
    expect(exported.events.map((event: { timeBasis: unknown }) => event.timeBasis))
      .toEqual(Array.from({ length: 2 }, () => ({ kind: "assumed", zone: "+05:45", offsetMinutes: 345, assumedYear: 2024 })));
    expect(timelineToCsv(resolved.events)).toMatch(/possible_interpretations,assumed_year\n.*assumed,\+05:45,345,,2024/s);
    const nonLeapYear = parseTimestampBatch(content, source.name, undefined, source.id, { assumedZone: "Z", syslogYear: 2025 });
    expect(nonLeapYear.unresolvedSyslog).toEqual({ missingYear: 0, invalidTime: 2 });
    expect(nonLeapYear.events.map(({ line }) => line)).toEqual([4, 2]);
  });

  it("filters by a UTC range before dropping matches outside the retention limit", async () => {
    const from = Date.parse("2025-02-01T00:00:00Z");
    const until = Date.parse("2025-02-02T00:00:00Z");
    const history = "old 2020-01-01T00:00:00Z\n".repeat(5_010);
    const content = history + "start 2025-02-01T00:00Z\ninside 2025-02-01T23:59:59.999Z\nend 2025-02-02T00:00Z";
    const sources = [{ name: "history.log", content, size: content.length, lastModified: 0, assumedZone: "Z" as const }];
    const analysis = await analyzeTimelineSources(sources, async ({ source, name, sourceId, limit, options }) =>
      parseTimestampBatch(String(source), name, limit, sourceId, options), new AbortController().signal, { from, until });
    expect(analysis.events.map(({ line }) => line)).toEqual([5_011, 5_012]);
    expect(JSON.parse(timelineJson("history.log", analysis.events, analysis))).toMatchObject({
      truncated: false, totalMatches: 5_013, matchedInRange: 2, retainedEvents: 2,
      utcRange: { fromInclusive: "2025-02-01T00:00:00.000Z", untilExclusive: "2025-02-02T00:00:00.000Z" },
      sources: [{ name: "history.log", matches: 5_013, matchedInRange: 2, assumedZone: "Z" }],
    });
  });

  it("searches the entire log line before retention and exports the separate search excerpt", () => {
    const longLine = "2025-02-01T08:00:00+05:45 " + "İ".repeat(15_000) + " LATE-MARKER " + "x".repeat(7_000);
    const history = "2024-01-01T00:00:00Z history\r\n".repeat(5_010);
    const result = parseTimestampBatch(history + longLine, "audit.log", 5_000, "evid:search", { query: "late-marker" });
    expect([result.total, result.matchingTotal]).toEqual([5_011, 1]);
    const [event] = result.events;
    expect(event.line).toBe(5_011);
    expect(event.column).toBe(1);
    expect(event.context).not.toContain("LATE-MARKER");
    expect(event.matchingContext?.text).toContain(" LATE-MARKER ");
    const at = event.matchingContext!.column - 1;
    expect(longLine.slice(at, at + 4000)).toBe(event.matchingContext?.text);
    const csv = timelineToCsv([event]);
    expect(csv).toContain("search_context_column,search_context");
    expect(csv).toContain(" LATE-MARKER ");
    expect(parseTimestampBatch(longLine, "audit.log", 5_000, undefined, { query: "02:15:00" }).events[0]?.iso)
      .toBe("2025-02-01T02:15:00.000Z");
  });

  it("combines source, format, time range and query while counting analysis and export coverage independently", async () => {
    const sources = [
      { id: "evid:first", name: "audit.log", content: "shared 2025-02-02T00:00:00Z", size: 27, lastModified: 0 },
      { id: "evid:second", name: "audit.log", content: "shared 2025-02-02T00:00:00Z\nshared 2025-02-02 00:00:01\nshared 2025-02-01T00:00:00Z",
        size: 86, lastModified: 0, assumedZone: "Z" as const },
    ];
    const filters = { query: "shared", source: "evid:second", format: "ISO / RFC3339" };
    const range = { from: Date.parse("2025-02-02T00:00:00Z") };
    const analysis = await analyzeTimelineSources(sources, async ({ source, name, sourceId, limit, options }) =>
      parseTimestampBatch(String(source), name, limit, sourceId, options), new AbortController().signal, range, filters);
    expect(analysis.formats).toEqual(["ISO / RFC3339", "ISO local (assumed time zone)"]);
    expect(JSON.parse(timelineJson("2 sources", analysis.events, analysis))).toMatchObject({
      totalMatches: 4, matchedInRange: 3, matchedFilters: 1, filters,
      sources: [{ id: "evid:first", matchedInRange: 1, matchedFilters: 0 }, { id: "evid:second", matchedInRange: 2, matchedFilters: 1 }],
      events: [{ sourceId: "evid:second", line: 1 }],
    });
  });

  it("exports the selected interpretation and its conversion values", () => {
    const raw = "1700000000";
    const candidates = timestampCandidateRows(parseTimestampRows(raw));
    const selected = candidates.find(([label]) => label === "Cocoa / CoreData seconds")!;
    const output = timestampRowsToCsv(raw, selected, dateRows(new Date(selected[1])), candidates);
    expect(output).toContain("selected,Cocoa / CoreData seconds,2054-11-14T22:13:20.000Z");
    expect(output).toContain("output,Unix milliseconds,2678307200000");
    expect(output).not.toContain("output,Unix milliseconds,1700000000000");
  });

  it("offers Cocoa fractional seconds while preserving the default for unlabelled Unix seconds", () => {
    const rows = parseTimestampRows("818129120.269");
    const candidates = timestampCandidateRows(rows);
    expect(candidates).toEqual([
      ["Unix seconds with fraction", "1995-12-05T02:05:20.269Z"],
      ["Cocoa / CoreData seconds", "2026-12-05T02:05:20.269Z"],
    ]);
    expect(timestampCandidateRows(parseTimestampRows("-0.125")))
      .toContainEqual(["Cocoa / CoreData seconds", "2000-12-31T23:59:59.875Z"]);
  });

  it("keeps event identity separate when two sources share the same line", () => {
    const first = parseTimestampCandidates("event at 2026-07-12T14:35:28Z", "auth.log")[0];
    const second = parseTimestampCandidates("event at 2026-07-12T14:35:28Z", "system.log")[0];

    expect(first?.source).toBe("auth.log");
    expect(second?.source).toBe("system.log");
    expect(first?.id).not.toBe(second?.id);
  });

  it("retains repeated timestamps on the same line with one-based columns and bounded context", () => {
    const raw = "2024-01-01T00:00:00Z";
    const input = "  " + raw + " " + "x".repeat(19_000) + " " + raw;
    const result = parseTimestampBatch(input, "audit.log", 5000, "evid:fixture");
    expect(result.total).toBe(2);
    expect(result.events.map((event) => event.column)).toEqual([3, input.lastIndexOf(raw) + 1]);
    expect(new Set(result.events.map((event) => event.id)).size).toBe(2);
    for (const event of result.events) {
      expect(event.sourceId).toBe("evid:fixture");
      expect(event.contextTruncated).toBe(true);
      expect(event.context.length).toBeLessThanOrEqual(4000);
      expect(event.context).toContain(raw);
    }
    expect(timelineToCsv(result.events)).toMatch(/context,column,source_id,context_truncated/m);
  });

  it("locates the selected occurrence with mixed line endings and an astral character", () => {
    const raw = "2024-01-01T00:00:00Z";
    const prefix = `🗂 ${raw} ${"x".repeat(300)} selected `;
    const source = `heading\r\nquiet line\r${prefix}${raw} following\nend`;
    const [first, second] = parseTimestampBatch(source, "audit.log").events;
    expect(first.line).toBe(3);
    expect(second.column).toBe(prefix.length + 1);
    expect(timestampSourceExcerpt(source, second)).toEqual({
      before: prefix.slice(-240), match: raw, after: " following", truncatedBefore: true, truncatedAfter: false,
    });
    expect(timestampSourceExcerpt(source, { ...second, column: second.column! + 1 })).toBeNull();
  });

  it("merges sources in chronological order and exports their coverage independently", async () => {
    const selectedSources = [
      { id: "evid:a", name: "audit.log", content: "2024-01-02T00:00:00Z", size: 20, lastModified: 3 },
      { id: "evid:b", name: "audit.log", content: "2024-01-01T00:00:00Z", size: 20, lastModified: 3 },
      { id: "evid:bad", name: "read-error.log", content: "", size: 20, lastModified: 3 },
      { name: "old input", content: "2024-01-01T00:00:00Z", size: MAX_TIMELINE_TEXT_BYTES + 1, lastModified: 0 },
    ];
    const analysis = await analyzeTimelineSources(selectedSources, async ({ source, name, sourceId, limit }) => {
      if (source === "") throw new Error("read failed");
      const result = parseTimestampBatch(String(source), name, limit, sourceId);
      return { ...result, total: sourceId === "evid:a" ? 5010 : result.total };
    }, new AbortController().signal);
    expect(analysis.total).toBe(5011);
    expect(analysis.events.map((event) => event.sourceId)).toEqual(["evid:b", "evid:a"]);
    expect(JSON.parse(timelineJson("4 sources", analysis.events.slice(0, 1), analysis))).toMatchObject({
      truncated: true, totalMatches: 5011, retainedEvents: 2,
      sources: [
        { id: "evid:a", matches: 5010 }, { id: "evid:b", matches: 1 },
        { id: "evid:bad", error: "read failed" }, { name: "old input", error: "TIMELINE_TEXT_TOO_LARGE" }
      ],
      events: [{ sourceId: "evid:b" }]
    });
  });

  it("rejects oversized batch input before scanning it", () => {
    expect(() => parseTimestampCandidates("x".repeat(MAX_TIMESTAMP_BATCH_CHARS + 1))).toThrow("TIMESTAMP_BATCH_TOO_LARGE");
  });
});

describe("archive directory parsing", () => {
  it("reads names and sizes from the ZIP central directory", () => {
    const archive = zipSync({
      "folder/readme.txt": new TextEncoder().encode("hello"),
      "empty.bin": new Uint8Array()
    });
    const result = parseArchiveEntries(archive);
    expect(result.skipped).toBe(0);
    expect(result.entries.map((entry) => entry.name)).toEqual(["folder/readme.txt", "empty.bin"]);
    expect(result.entries[0].uncompressed).toBe(5);
  });
});

describe("SQL dump parsing", () => {
  it("preserves columns, escaped strings, NULL and row order", () => {
    const sql = `
      CREATE TABLE users (id INTEGER PRIMARY KEY, name TEXT, note TEXT);
      INSERT INTO users (id, name, note) VALUES
        (1, 'Alice', 'first'),
        (2, 'Bob', NULL),
        (3, 'O''Brien', 'line\\nvalue');
    `;
    const result = parseSqlDump(sql, "fixture.sql", sql.length);
    expect(result.tables).toHaveLength(1);
    expect(result.tables[0].columns.map((column) => column.name)).toEqual(["id", "name", "note"]);
    expect(result.tables[0].rows).toEqual([
      { id: "1", name: "Alice", note: "first" },
      { id: "2", name: "Bob", note: null },
      { id: "3", name: "O'Brien", note: "line\nvalue" }
    ]);
  });

  it("keeps schemas and quoted names separate and only counts tuples from VALUES", () => {
    const text = [
      "USE alpha;",
      "CREATE TABLE logs (id INT, value TEXT);",
      "INSERT INTO logs VALUES (5, NULL), (6, 'NULL') ON DUPLICATE KEY UPDATE id = VALUES(id);",
      "USE beta;",
      'CREATE TABLE "log.files" ("display name" TEXT, [count] INT);',
      "INSERT OR IGNORE INTO [log.files] ([count], \"display name\") VALUES (7, 'last, first;') ON CONFLICT DO NOTHING;",
      "INSERT INTO alpha.logs SELECT id FROM beta.logs;",
      "DELIMITER //",
      "CREATE PROCEDURE fill() BEGIN SET @v=0; INSERT INTO ignored VALUES (9); END//",
      "DELIMITER ;",
    ].join("\n");
    const parsed = parseSqlDump(text, "multi.sql", text.length);
    expect(parsed.tables.map(({ name, insertRows }) => [name, insertRows])).toEqual([
      ["alpha.logs", 2], ['beta."log.files"', 1],
    ]);
    expect(parsed.tables[0].rows).toEqual([{ id: "5", value: null }, { id: "6", value: "NULL" }]);
    expect(parsed.tables[1].rows).toEqual([{ count: "7", "display name": "last, first;" }]);
    expect(parsed.unsupportedDataStatements).toBe(1);
    expect(sqlRowsToCsv(["value"], parsed.tables[0].rows)).toBe('value\nNULL\n"NULL"');
  });

  it("makes bounded retention explicit and searches immutable source row numbers", () => {
    const text = "INSERT INTO events (id) VALUES " + Array.from({ length: 601 }, (_, i) => "(" + (i + 1) + ")").join(",") + ";";
    const [table] = parseSqlDump(text, "large.sql", text.length).tables;
    expect(table.rows).toHaveLength(601);
    expect(filterSqlRows(table, "#601")).toEqual([{ number: 601, row: { id: "601" } }]);
    expect(filterSqlRows(table, "＃６０１")).toEqual([{ number: 601, row: { id: "601" } }]);
    const [limited] = parseSqlDump(text, "large.sql", text.length, { rows: 700, cells: 600 }).tables;
    expect(limited.insertRows).toBe(601);
    expect(limited.rows).toHaveLength(600);
  });

  it("keeps omitted columns and empty values separate and escapes CSV formula fields", () => {
    const sql = "INSERT INTO audit (a,b) VALUES ('',NULL); INSERT INTO audit (b,c) VALUES ('=literal', '')";
    const [table] = parseSqlDump(sql, "audit.sql", sql.length).tables;
    expect(table.columns.map(column => column.name)).toEqual(["a", "b", "c"]);
    expect(Object.keys(table.rows[1])).toEqual(["b", "c"]);
    expect(sqlRowsToCsv(["a", "b", "c"], table.rows)).toBe('a,b,c\n"",NULL,\n,\'=literal,""');
  });
});

describe("SQLite value helpers", () => {
  it("quotes identifiers and literals safely", () => {
    expect(quoteSqlIdentifier('event"name')).toBe('"event""name"');
    expect(quoteSqlLiteral("O'Brien")).toBe("'O''Brien'");
  });

  it("writes explicit storage classes and separates defaults from empty values", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run("CREATE TABLE evidence (saved TEXT DEFAULT 'seed', literal, empty, missing, binary, empty_binary, large, small_real, infinity)");
      const drafts: SqliteFieldDraft[] = [
        { kind: "text", text: "NULL" }, { kind: "text", text: "" }, { kind: "null", text: "ignored" },
        { kind: "blob", text: "0x00 FF" }, { kind: "blob", text: "" },
        { kind: "integer", text: "9223372036854775807" }, { kind: "real", text: "2" }, { kind: "real", text: "-Infinity" },
      ];
      const bindings = drafts.map((draft) => sqliteFieldBinding(draft)!);
      db.run(`INSERT INTO evidence(literal, empty, missing, binary, empty_binary, large, small_real, infinity)
        VALUES (${bindings.map(({ placeholder }) => placeholder).join(", ")})`, bindings.map(({ parameter }) => parameter));
      expect(runSqliteQuery(db, `SELECT saved, typeof(literal), literal, typeof(empty), empty,
        typeof(missing), hex(binary), typeof(empty_binary), length(empty_binary), typeof(large), large,
        typeof(small_real), small_real, typeof(infinity), infinity FROM evidence`).values).toEqual([
        ["seed", "text", "NULL", "text", "", "null", "00FF", "blob", 0, "integer", 9223372036854775807n, "real", 2, "real", -Infinity]
      ]);
      expect(sqliteFieldBinding({ kind: "default", text: "" })).toBeUndefined();
      expect(preferredSqliteWriteKind("DOUBLE PRECISION")).toBe("real");
      expect(sqliteFieldDraft(2, "REAL")).toEqual({ kind: "real", text: "2" });
      expect(sqliteFieldDraft(-0)).toEqual({ kind: "real", text: "-0" });
      expect(sqliteFieldDraftChanged(sqliteFieldDraft(null), { kind: "text", text: "" })).toBe(true);
      expect(sqliteFieldDraftChanged(sqliteFieldDraft(null), { kind: "null", text: "unused" })).toBe(false);
    } finally { db.close(); }
  });

  it("rejects invalid typed input before binding SQL", () => {
    for (const draft of [
      { kind: "blob", text: "0g" },
      { kind: "blob", text: "F" },
      { kind: "blob", text: "0x" },
      { kind: "integer", text: "1.2" },
      { kind: "integer", text: "9223372036854775808" },
      { kind: "integer", text: "-9223372036854775809" },
      { kind: "real", text: "123suffix" },
      { kind: "real", text: "NaN" },
    ] as const) expect(() => sqliteFieldBinding(draft)).toThrow(SqliteWriteValueError);
    expect(sqliteFieldBinding({ kind: "integer", text: "-9223372036854775808" })?.value).toBe(-9223372036854775808n);
    expect(sqliteFieldBinding({ kind: "integer", text: "+" + "0".repeat(10000) + "7" })?.value).toBe(7n);
  });

  it("reads precise signed integers and row identifiers from SQLite WASM", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run("CREATE TABLE records (id INTEGER PRIMARY KEY, n INTEGER); INSERT INTO records VALUES (7, 42), (9223372036854775807, -9223372036854775808)");
      const table = getSqliteTables(db)[0];
      const columns = getSqliteColumns(db, table.name);
      const result = loadSqliteTableRows(db, table, columns, 100, 0, "", "id", "asc");
      expect(result.rowids).toEqual([7, "9223372036854775807"]);
      expect(result.values).toEqual([[7, 42], [9223372036854775807n, -9223372036854775808n]]);
      expect(runSqliteQuery(db, "SELECT n FROM records ORDER BY id").values).toEqual([[42], [-9223372036854775808n]]);
      expect(sqliteRowsToCsv(result.columns, result.values)).toBe("id,n\n7,42\n9223372036854775807,-9223372036854775808");
    } finally { db.close(); }
  });

  it("escapes exported CSV values", () => {
    expect(sqliteRowsToCsv(["id", "note"], [[1, "a,b"], [2, "line\nvalue"]])).toBe('id,note\n1,"a,b"\n2,"line\nvalue"');
  });

  it("reports the CSV limit from matching rows and preserves the selected sort order", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run("CREATE TABLE data(id INTEGER, label TEXT); INSERT INTO data VALUES (1, 'match-a'), (2, 'other'), (3, 'match-b');");
      const table = getSqliteTables(db)[0];
      const columns = getSqliteColumns(db, table.name);
      const filtered = loadSqliteTableRowsForExport(db, table, columns, "match", "id", "desc", 2, "label");
      expect(filtered).toMatchObject({ values: [[3, "match-b"], [1, "match-a"]], truncated: false });
      const capped = loadSqliteTableRowsForExport(db, table, columns, "", "id", "desc", 2);
      expect(capped).toMatchObject({ values: [[3, "match-b"], [2, "other"]], truncated: true });
    } finally { db.close(); }
  });

  it("streams SQLite table CSV with exact values, ordering and a header for an empty range", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run(`CREATE TABLE fixture (id INTEGER PRIMARY KEY, label TEXT, payload BLOB);
        INSERT INTO fixture VALUES (1, 'match NULL', X'FF00'), (2, 'other', NULL),
        (3, 'match,written', X'AB'), (9223372036854775807, 'match exact', NULL);`);
      const [table] = getSqliteTables(db);
      const columns = getSqliteColumns(db, table.name);
      const scope = { filter: "match", filterColumn: "label", sortColumn: "id", sortDirection: "desc" as const, limit: 2 };
      const result = await exportSqliteTableCsv(db, table, columns, scope, new AbortController().signal, () => {});
      expect(result).toMatchObject({ rows: 2, truncated: true });
      expect(await result.blob.text()).toBe('id,label,payload\n9223372036854775807,match exact,NULL\n3,"match,written",X\'ab\'');
      const empty = await exportSqliteTableCsv(db, table, columns, { ...scope, filter: "absent" }, new AbortController().signal, () => {});
      expect(empty).toMatchObject({ rows: 0, truncated: false });
      expect(await empty.blob.text()).toBe("id,label,payload");
    } finally { db.close(); }
  });

  it("releases the CSV cursor as soon as cancellation is requested", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run(`CREATE TABLE fixture (id INTEGER PRIMARY KEY);
        WITH RECURSIVE n(value) AS (SELECT 1 UNION ALL SELECT value + 1 FROM n WHERE value < 5000)
        INSERT INTO fixture SELECT value FROM n;`);
      const [table] = getSqliteTables(db);
      const columns = getSqliteColumns(db, table.name);
      const controller = new AbortController();
      let exportedRows = 0;
      const pending = exportSqliteTableCsv(db, table, columns, {
        filter: "", filterColumn: "", sortColumn: "id", sortDirection: "asc", limit: 5000,
      }, controller.signal, rows => {
        exportedRows = rows;
        controller.abort();
        db.run("DROP TABLE fixture;");
      });
      await expect(pending).rejects.toHaveProperty("name", "AbortError");
      expect(exportedRows).toBeGreaterThan(0);
      expect(exportedRows).toBeLessThan(5000);
      expect(getSqliteTables(db)).toEqual([]);
    } finally { db.close(); }
  });

  it("keeps selected evidence tied to its rowid while sorting and filtering generated columns", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run(`CREATE TABLE records(id INTEGER PRIMARY KEY, label TEXT, rowid TEXT AS ('gen:' || upper(label)) STORED);
        INSERT INTO records (id, label) VALUES (1, 'zebra'), (2, 'alpha'), (3, 'middle')`);
      const [table] = getSqliteTables(db);
      const columns = getSqliteColumns(db, table.name);
      expect(table.columns).toBe(3);
      expect(columns[2]).toMatchObject({ name: "rowid", generated: true });
      const initial = loadSqliteTableRows(db, table, columns, 10, 0, "", "", "asc");
      const selection = { rowIndex: 0, columnIndex: 1, column: "label", rowid: initial.rowids[0], value: "zebra" };
      const sorted = loadSqliteTableRows(db, table, columns, 10, 0, "", "rowid", "asc");
      expect(sorted.rowids).toEqual([2, 3, 1]);
      expect(JSON.parse(sqliteSelectedRowJson(sorted, selection))).toEqual({ rowid: 1, rowIndex: 3, values: { id: 1, label: "zebra", rowid: "gen:ZEBRA" } });
      const filtered = loadSqliteTableRows(db, table, columns, 10, 0, "gen:a", "rowid", "asc", "rowid");
      expect(filtered.rowids).toEqual([2]);
      expect(sqliteSelectedRowJson(filtered, selection)).toBe("");
      const exported = loadSqliteTableRowsForExport(db, table, columns, "gen:a", "rowid", "asc", 10, "rowid");
      expect(exported.values).toEqual(filtered.values);
      const absent = loadSqliteTableRowsForExport(db, table, columns, "zebra", "id", "asc", 10, "missing");
      expect(absent).toMatchObject({ columns: ["id", "label", "rowid"], values: [], truncated: false });
    } finally { db.close(); }
  });

  it("keeps empty tables insertable and disambiguates hidden virtual-table names", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run(`CREATE TABLE empty (id INTEGER PRIMARY KEY, label TEXT DEFAULT 'baseline');
        CREATE VIRTUAL TABLE rowid USING fts4(content);
        INSERT INTO rowid (content) VALUES ('evidence');`);
      const tables = getSqliteTables(db);
      const empty = tables.find((table) => table.name === "empty")!;
      const columns = getSqliteColumns(db, empty.name);
      const page = loadSqliteTableRows(db, empty, columns, 10, 0, "", "", "asc");
      expect(page).toMatchObject({ columns: ["id", "label"], editable: true, values: [], totalRows: 0 });

      const virtual = tables.find((table) => table.name === "rowid")!;
      const virtualColumns = getSqliteColumns(db, virtual.name);
      expect(virtual.columns).toBe(1);
      expect(virtualColumns).toContainEqual(expect.objectContaining({ name: "rowid", hidden: true }));
      expect(loadSqliteTableRows(db, virtual, virtualColumns, 10, 0, "", "", "asc")).toMatchObject({ columns: ["content"], rowids: [1], values: [["evidence"]] });
    } finally { db.close(); }
  });

  it("keeps pages and CSV in the same order across tied sort values and composite primary keys", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    try {
      db.run(`CREATE TABLE with_rowid(id INTEGER PRIMARY KEY, label TEXT);
        CREATE TABLE without_rowid(sequence INTEGER, group_id INTEGER, label TEXT, PRIMARY KEY(group_id, sequence)) WITHOUT ROWID;
        WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < 23)
          INSERT INTO with_rowid SELECT i, 'same' FROM n;
        INSERT INTO without_rowid SELECT id % 5, id / 5, label FROM with_rowid;
        CREATE INDEX rowid_label ON with_rowid(label); CREATE INDEX without_label ON without_rowid(label);`);
      for (const table of getSqliteTables(db)) {
        const columns = getSqliteColumns(db, table.name);
        const first = loadSqliteTableRows(db, table, columns, 10, 0, "same", "label", "desc");
        const exec = vi.spyOn(db, "exec");
        const second = loadSqliteTableRows(db, table, columns, 10, 10, "same", "label", "desc", "", first.totalRows);
        const repeatedCount = exec.mock.calls.some(([sql]) => sql.startsWith("SELECT COUNT(*)"));
        exec.mockRestore();
        expect(repeatedCount).toBe(false);
        const exported = loadSqliteTableRowsForExport(db, table, columns, "same", "label", "desc", 20);
        expect(first.totalRows).toBe(23);
        expect(exported.values).toEqual([...first.values, ...second.values]);
        expect(exported.truncated).toBe(true);
        if (table.name === "without_rowid") {
          expect(first.editable).toBe(true);
          expect(first.rowids).toEqual([]);
          expect(first.primaryKeys?.map((key) => key?.map(({ value }) => value))).toEqual(first.values.map(([sequence, groupId]) => [groupId, sequence]));
          expect(first.values.slice(0, 6)).toEqual([[3, 4, "same"], [2, 4, "same"], [1, 4, "same"], [0, 4, "same"], [4, 3, "same"], [3, 3, "same"]]);
        } else {
          expect(first.rowids).toEqual([23, 22, 21, 20, 19, 18, 17, 16, 15, 14]);
        }
      }
    } finally { db.close(); }
  });

  it("preserves distinguishable evidence in row JSON, query JSON and CSV", async () => {
    const { Database } = await initSqlJs();
    const db = new Database();
    const sql = `SELECT NULL AS missing, 'NULL' AS literal, '' AS empty,
      X'00ABFF' AS payload, X'' AS empty_payload, 9223372036854775807 AS large,
      '9223372036854775807' AS digits, 1.0e999 AS overflow`;
    try {
      const data = runSqliteQuery(db, sql);
      const row = data.values[0];
      const exact = {
        missing: null, literal: "NULL", empty: "",
        payload: { type: "blob", hex: "00abff" }, empty_payload: { type: "blob", hex: "" },
        large: { type: "integer", decimal: "9223372036854775807" },
        digits: "9223372036854775807", overflow: { type: "real", decimal: "Infinity" },
      };
      expect(sqliteRowJsonPayload(data.columns, row)).toEqual(exact);
      const selected = { rowIndex: 0, columnIndex: 0, column: "missing", rowid: null, value: null };
      expect(JSON.parse(sqliteSelectedRowJson(data, selected))).toEqual({ rowid: null, rowIndex: 1, values: exact });
      expect(JSON.parse(JSON.stringify(sqliteQueryExport(sql, data)))).toMatchObject({
        columns: data.columns, integerCells: [[0, 5]],
        rows: [[null, "NULL", "", exact.payload, exact.empty_payload, "9223372036854775807", "9223372036854775807", exact.overflow]],
      });
      expect(sqliteRowsToCsv(data.columns, data.values)).toBe(
        `missing,literal,empty,payload,empty_payload,large,digits,overflow\nNULL,"NULL","",X'00abff',X'',9223372036854775807,9223372036854775807,Infinity`
      );
      expect(sqliteRowsToCsv(["looks_like_blob"], [["X'00abff'"]])).toBe(`looks_like_blob\n"X'00abff'"`);
      const aliases = runSqliteQuery(db, "SELECT NULL AS duplicate, 'NULL' AS duplicate");
      expect(sqliteRowJsonPayload(aliases.columns, aliases.values[0])).toEqual({ columns: ["duplicate", "duplicate"], values: [null, "NULL"] });
      expect(sqliteRowJsonPayload(["real"], [-0])).toEqual({ real: { type: "real", decimal: "-0" } });
      expect([null, "NULL", "", '""'].map((value) => displaySqliteCell(value))).toEqual(["NULL", '"NULL"', '""', '"\\"\\""']);
      expect(displaySqliteCell("abcdef", 3)).toBe("abc…");
    } finally { db.close(); }
  });

  it("filters only a verified column and escapes LIKE wildcards", () => {
    const columns = [
      { name: "id", type: "INTEGER", notNull: true, defaultValue: "NULL", primaryKey: true },
      { name: "note", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false }
    ];
    expect(sqliteFilterWhere(columns, "50%_off", "note")).toContain('CAST("note" AS TEXT)');
    expect(sqliteFilterWhere(columns, "50%_off", "note")).toContain("%50\\%\\_off%");
    expect(sqliteFilterWhere(columns, "value", 'note\" OR 1=1')).toBe(" WHERE 0");
  });

  it("renders a readable BLOB hex dump", () => {
    const dump = sqliteHexDump(new Uint8Array([0x41, 0x00, 0xff, 0x42]));
    expect(dump).toContain("00000000  41 00 FF 42");
    expect(dump).toContain("A..B");
  });

  it("keeps a real column named like the internal rowid alias and only allows exact rowids for edits", () => {
    const queries: string[] = [];
    const result = loadSqliteTableRows(
      {
        exec: (sql) => {
          queries.push(sql);
          if (sql.startsWith("SELECT COUNT")) return [{ columns: ["COUNT(*)"], values: [[2]] }];
          return [{ columns: ["___forensicspp_rowid__", "id", "__forensicspp_rowid__", "note"], values: [
            [7, 1, "real-column", "value"],
            [2 ** 53, 2, "real-column", "unsafe rowid"],
          ] }];
        }
      },
      { name: "records", type: "table", sql: "", rows: 2, columns: 3 },
      [
        { name: "id", type: "INTEGER", notNull: true, defaultValue: "NULL", primaryKey: true },
        { name: "__forensicspp_rowid__", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false },
        { name: "note", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false }
      ],
      100,
      0,
      "",
      "",
      "asc"
    );
    expect(queries.some((query) => query.includes('AS "___forensicspp_rowid__"'))).toBe(true);
    expect(result.columns).toEqual(["id", "__forensicspp_rowid__", "note"]);
    expect(result.rowids).toEqual([7, null]);
    expect(result.values).toEqual([[1, "real-column", "value"], [2, "real-column", "unsafe rowid"]]);
  });

  it("does not treat a user rowid column as SQLite's internal rowid", () => {
    expect(sqliteInternalRowidIdentifier([
      { name: "rowid", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false },
      { name: "_rowid_", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false }
    ])).toBe("oid");
    expect(sqliteInternalRowidIdentifier([
      { name: "rowid", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false },
      { name: "_rowid_", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false },
      { name: "oid", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false }
    ])).toBeNull();
  });
});

describe("IOC extraction", () => {
  it("retains exact source line bounds and projects defanged sightings back to the original spelling", () => {
    const first = "192[.]0[.]2[.]10";
    const second = "192 dot 0 dot 2 dot 10";
    const line = `  🌙 ${first} and ${second},  `;
    const url = "hxxps://Evidence[.]example/Case";
    const urlLine = `${url}, hxxps://Evidence[.]example/case  `;
    const text = `intro\r\n\r\n${line}\r\n${urlLine}`;
    const lines: Array<[number, string]> = [];
    const result = analyzeIocs(text, "test.log", (number, start, end) => lines.push([number, text.slice(start, end)]));
    expect(lines).toEqual([[3, line], [4, urlLine]]);
    expect(result.records.find(record => record.type === "IPv4")).toMatchObject({ count: 2, lines: [3] });
    expect(Array.from(locateIocOccurrences(line, "IPv4", "192.0.2.10"))).toEqual([
      line.indexOf(first), line.indexOf(first) + first.length,
      line.indexOf(second), line.indexOf(second) + second.length,
    ]);
    expect(Array.from(locateIocOccurrences(urlLine, "URL", "https://evidence.example/Case"))).toEqual([0, url.length]);
  });

  it("counts repeated sightings separately while recording each source line once in order", () => {
    const repeated = "observed 192.0.2.10 and 192.0.2.10";
    const record = analyzeIocs([repeated, "", "192.0.2.10", repeated].join("\r\n")).records[0];
    expect(record).toMatchObject({
      normalized: "192.0.2.10", count: 5, line: 1, lines: [1, 3, 4], contexts: [repeated, "192.0.2.10"],
    });
  });

  it("refangs, deduplicates and records sightings", () => {
    const result = analyzeIocs("hxxps://example[.]com/a\nexample.com\nexample.com\nCVE-2026-12345", "fixture");
    const domain = result.records.find((record) => record.type === "Domain" && record.normalized === "example.com");
    expect(domain).toBeDefined();
    expect(domain?.count).toBeGreaterThanOrEqual(2);
    expect(result.records.some((record) => record.type === "CVE" && record.normalized === "cve-2026-12345")).toBe(true);
  });
});

describe("QR coordinates", () => {
  it("maps scaled and mirrored positions back to the pixels of the original image", () => {
    const location = { topLeftCorner: { x: 207, y: 21 }, topRightCorner: { x: 180, y: 20 } };
    expect(qrOriginalLocation(location, 250, 125, 1000, 500, true)).toEqual({
      topLeftCorner: { x: 168, y: 84 }, topRightCorner: { x: 276, y: 80 },
    });
    expect(qrOriginalLocation(location, 250, 125, 1000, 500, false)).toEqual({
      topLeftCorner: { x: 828, y: 84 }, topRightCorner: { x: 720, y: 80 },
    });
  });
});
