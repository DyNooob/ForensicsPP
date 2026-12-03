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
import { analyzeIocs } from "../src/features/ioc/analyzer";
import { parseSqlDump } from "../src/features/sql/analyzer";
import { coerceSqliteEditValue, loadSqliteTableRows, quoteSqlIdentifier, quoteSqlLiteral, sqliteFilterWhere, sqliteHexDump, sqliteInternalRowidIdentifier, sqliteRowsToCsv } from "../src/features/sqlite/analyzer";
import { dateRows, MAX_TIMESTAMP_BATCH_CHARS, parseFatPackedDateTime, parseMongoObjectIdTimestamp, parseTimelineTimestamp, parseTimestampBatch, parseTimestampCandidates, parseTimestampRows, parseUlidTimestamp, timelineToCsv, timestampCandidateRows, timestampRowsToCsv } from "../src/features/timestamp/analyzer";
import { analyzeTimelineSources, MAX_TIMELINE_TEXT_BYTES, timelineJson } from "../src/features/timeline/analysis";
import { parseArchiveEntries } from "../src/tools/ArchiveTool";

describe("forensic timestamp identifiers", () => {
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

  it("exports the selected interpretation and its conversion values", () => {
    const raw = "1700000000";
    const candidates = timestampCandidateRows(parseTimestampRows(raw));
    const selected = candidates.find(([label]) => label === "Cocoa / CoreData seconds")!;
    const output = timestampRowsToCsv(raw, selected, dateRows(new Date(selected[1])), candidates);
    expect(output).toContain("selected,Cocoa / CoreData seconds,2054-11-14T22:13:20.000Z");
    expect(output).toContain("output,Unix milliseconds,2678307200000");
    expect(output).not.toContain("output,Unix milliseconds,1700000000000");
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
      { id: "2", name: "Bob", note: "NULL" },
      { id: "3", name: "O'Brien", note: "line\nvalue" }
    ]);
  });
});

describe("SQLite value helpers", () => {
  it("quotes identifiers and literals safely", () => {
    expect(quoteSqlIdentifier('event"name')).toBe('"event""name"');
    expect(quoteSqlLiteral("O'Brien")).toBe("'O''Brien'");
  });

  it("preserves numeric and blob value types while editing", () => {
    expect(coerceSqliteEditValue(10, "42")).toBe(42);
    expect(coerceSqliteEditValue(new Uint8Array([0]), "00ff")).toEqual(new Uint8Array([0, 255]));
    expect(coerceSqliteEditValue("value", "NULL")).toBeNull();
  });

  it("escapes exported CSV values", () => {
    expect(sqliteRowsToCsv(["id", "note"], [[1, "a,b"], [2, "line\nvalue"]])).toBe('id,note\n1,"a,b"\n2,"line\nvalue"');
  });

  it("filters only a verified column and escapes LIKE wildcards", () => {
    const columns = [
      { name: "id", type: "INTEGER", notNull: true, defaultValue: "NULL", primaryKey: true },
      { name: "note", type: "TEXT", notNull: false, defaultValue: "NULL", primaryKey: false }
    ];
    expect(sqliteFilterWhere(columns, "50%_off", "note")).toContain('CAST("note" AS TEXT)');
    expect(sqliteFilterWhere(columns, "50%_off", "note")).toContain("%50\\%\\_off%");
    expect(sqliteFilterWhere(columns, "value", 'note\" OR 1=1')).toBe("");
  });

  it("renders a readable BLOB hex dump", () => {
    const dump = sqliteHexDump(new Uint8Array([0x41, 0x00, 0xff, 0x42]));
    expect(dump).toContain("00000000  41 00 FF 42");
    expect(dump).toContain("A..B");
  });

  it("keeps a real column named like the internal rowid alias", () => {
    const queries: string[] = [];
    const result = loadSqliteTableRows(
      {
        exec: (sql) => {
          queries.push(sql);
          if (sql.startsWith("SELECT COUNT")) return [{ columns: ["COUNT(*)"], values: [[1]] }];
          return [{ columns: ["___forensicspp_rowid__", "id", "__forensicspp_rowid__", "note"], values: [[7, 1, "real-column", "value"]] }];
        }
      },
      { name: "records", type: "table", sql: "", rows: 1, columns: 3 },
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
    expect(result.rowids).toEqual([7]);
    expect(result.values).toEqual([[1, "real-column", "value"]]);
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
  it("refangs, deduplicates and records sightings", () => {
    const result = analyzeIocs("hxxps://example[.]com/a\nexample.com\nexample.com\nCVE-2026-12345", "fixture");
    const domain = result.records.find((record) => record.type === "Domain" && record.normalized === "example.com");
    expect(domain).toBeDefined();
    expect(domain?.count).toBeGreaterThanOrEqual(2);
    expect(result.records.some((record) => record.type === "CVE" && record.normalized === "cve-2026-12345")).toBe(true);
  });
});
