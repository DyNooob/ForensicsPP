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

import { describe, expect, it } from "vitest";
import * as CFB from "cfb";
import initSqlJs from "sql.js";
import { parseMsg } from "../src/features/email/msg";
import { parsePlist } from "../src/features/plist/analyzer";
import { parseRegistryHive } from "../src/features/registry/analyzer";
import { inspectSqliteDatabase } from "../src/features/sqlite/forensic";
import { planSqliteQuery, runSqliteQuery, sqliteObjectRisk, sqliteSensitiveHits, sqliteValueRisk } from "../src/features/sqlite/analyzer";
import { applySqliteWal, inspectSqliteWal } from "../src/features/sqlite/wal";
import { selectSqliteInputFiles } from "../src/features/sqlite/inputFiles";

function writeBe32(bytes: Uint8Array, offset: number, value: number) {
  new DataView(bytes.buffer).setUint32(offset, value, false);
}

function checksum(bytes: Uint8Array, offset: number, length: number, state: [number, number]): [number, number] {
  const view = new DataView(bytes.buffer);
  let [s0, s1] = state;
  for (let cursor = offset; cursor < offset + length; cursor += 8) {
    s0 = (s0 + view.getUint32(cursor, true) + s1) >>> 0;
    s1 = (s1 + view.getUint32(cursor + 4, true) + s0) >>> 0;
  }
  return [s0, s1];
}

function sqliteDatabase(pageSize = 512) {
  const bytes = new Uint8Array(pageSize);
  bytes.set(new TextEncoder().encode("SQLite format 3\0"));
  new DataView(bytes.buffer).setUint16(16, pageSize === 65536 ? 1 : pageSize, false);
  return bytes;
}

function sqliteWal(frameCommits: number[]) {
  const pageSize = 512;
  const frameSize = 24 + pageSize;
  const wal = new Uint8Array(32 + frameSize * frameCommits.length);
  writeBe32(wal, 0, 0x377f0682);
  writeBe32(wal, 4, 3007000);
  writeBe32(wal, 8, pageSize);
  writeBe32(wal, 16, 11);
  writeBe32(wal, 20, 22);
  let state = checksum(wal, 0, 24, [0, 0]);
  writeBe32(wal, 24, state[0]);
  writeBe32(wal, 28, state[1]);
  frameCommits.forEach((commitPages, index) => {
    const offset = 32 + frameSize * index;
    writeBe32(wal, offset, 1);
    writeBe32(wal, offset + 4, commitPages);
    writeBe32(wal, offset + 8, 11);
    writeBe32(wal, offset + 12, 22);
    wal[offset + 24] = index + 7;
    state = checksum(wal, offset, 8, state);
    state = checksum(wal, offset + 24, pageSize, state);
    writeBe32(wal, offset + 16, state[0]);
    writeBe32(wal, offset + 20, state[1]);
  });
  return wal;
}

function sqliteForensicDatabase() {
  const pageSize = 512;
  const bytes = new Uint8Array(pageSize * 3);
  const view = new DataView(bytes.buffer);
  bytes.set(new TextEncoder().encode("SQLite format 3\0"));
  view.setUint16(16, pageSize, false);
  writeBe32(bytes, 28, 3);
  writeBe32(bytes, 32, 3);
  writeBe32(bytes, 36, 1);
  writeBe32(bytes, 56, 1);
  bytes[100] = 0x0d;
  view.setUint16(105, pageSize, false);
  bytes[pageSize] = 0x0d;
  view.setUint16(pageSize + 1, 300, false);
  view.setUint16(pageSize + 5, 280, false);
  view.setUint16(pageSize + 300, 0, false);
  view.setUint16(pageSize + 302, 32, false);
  bytes.set(new TextEncoder().encode("deleted-note-fragment"), pageSize + 304);
  bytes.set(new TextEncoder().encode("freelist-text-fragment"), pageSize * 2 + 16);
  return bytes;
}

function registryFixture(sequence2 = 1) {
  const bytes = new Uint8Array(0x2000);
  const view = new DataView(bytes.buffer);
  bytes.set(new TextEncoder().encode("regf"));
  view.setUint32(0x04, 1, true);
  view.setUint32(0x08, sequence2, true);
  view.setUint32(0x14, 1, true);
  view.setUint32(0x18, 5, true);
  view.setUint32(0x1c, 0, true);
  view.setUint32(0x20, 1, true);
  view.setUint32(0x24, 0x20, true);
  view.setUint32(0x28, 0x1000, true);
  bytes.set(new TextEncoder().encode("hbin"), 0x1000);
  view.setUint32(0x1004, 0, true);
  view.setUint32(0x1008, 0x1000, true);
  const root = 0x1020;
  view.setInt32(root, -0x80, true);
  bytes.set(new TextEncoder().encode("nk"), root + 4);
  view.setUint16(root + 6, 0x20, true);
  view.setUint32(root + 4 + 28, 0xffffffff, true);
  view.setUint32(root + 4 + 36, 1, true);
  view.setUint32(root + 4 + 40, 0xa0, true);
  view.setUint16(root + 4 + 72, 4, true);
  bytes.set(new TextEncoder().encode("ROOT"), root + 4 + 76);
  const valueList = 0x10a0;
  view.setInt32(valueList, -0x10, true);
  view.setUint32(valueList + 4, 0xb0, true);
  const value = 0x10b0;
  view.setInt32(value, -0x28, true);
  bytes.set(new TextEncoder().encode("vk"), value + 4);
  view.setUint16(value + 6, 4, true);
  view.setUint32(value + 8, 0x80000004, true);
  view.setUint32(value + 12, 42, true);
  view.setUint32(value + 16, 4, true);
  view.setUint16(value + 20, 1, true);
  bytes.set(new TextEncoder().encode("Test"), value + 24);
  let headerChecksum = 0;
  for (let offset = 0; offset < 0x1fc; offset += 4) headerChecksum = (headerChecksum ^ view.getUint32(offset, true)) >>> 0;
  view.setUint32(0x1fc, headerChecksum, true);
  return bytes;
}

describe("SQLite input file association", () => {
  const fileAt = (path: string) => {
    const file = new File([], path.split("/").pop()!);
    if (path.includes("/")) Object.defineProperty(file, "webkitRelativePath", { value: path });
    return file;
  };

  it("selects the main file of a leading sidecar and requires its full filename", () => {
    const main = fileAt("case.sqlite");
    const wal = fileAt("case.sqlite-wal");
    const shm = fileAt("case.sqlite.shm");
    const other = fileAt("recent.sqlite");
    expect(selectSqliteInputFiles([wal, other, main, shm])).toEqual({ database: main, wal, shm });
    expect(selectSqliteInputFiles([main, fileAt("case.wal"), fileAt("case.sqlite.backup-wal"), fileAt("recent.sqlite-wal")])).toEqual({ database: main });
  });

  it("preserves relative directories and skips duplicate companion or database names", () => {
    const main = fileAt("profile-a/data.db");
    const otherFolder = fileAt("profile-b/data.db-wal");
    const wal = fileAt("profile-a/data.db-wal");
    expect(selectSqliteInputFiles([main, otherFolder, wal])).toEqual({ database: main, wal });
    expect(selectSqliteInputFiles([main, otherFolder])).toEqual({ database: main });
    expect(selectSqliteInputFiles([main, wal, fileAt("profile-a/data.db-wal")])).toEqual({ database: main });
    expect(selectSqliteInputFiles([main, wal, fileAt("profile-a/data.db")])).toEqual({ database: main });
    expect(selectSqliteInputFiles([wal])).toBeUndefined();
  });
});

describe("SQLite WAL", () => {
  it("applies frames through the last commit", () => {
    const database = sqliteDatabase();
    const wal = sqliteWal([1, 0]);

    const result = applySqliteWal(database, wal);
    expect(result.bytes[0]).toBe(7);
    expect(result.info.committedFrames).toBe(1);
    expect(result.info.ignoredFrames).toBe(1);
    expect(result.info.validFrames).toBe(2);
    expect(result.info.checksumVerified).toBe(true);
  });

  it("ignores a corrupt tail after the last complete commit", () => {
    const wal = sqliteWal([1, 0]);
    wal[32 + 24 + 512 + 24] ^= 0xff;
    const result = applySqliteWal(sqliteDatabase(), wal);
    expect(result.bytes[0]).toBe(7);
    expect(result.info.invalidFrame).toBe(2);
    expect(result.info.validFrames).toBe(1);
  });

  it("rejects a WAL whose page size does not match the database", () => {
    expect(() => applySqliteWal(sqliteDatabase(1024), sqliteWal([1]))).toThrow(/页大小/);
  });

  it("rejects a commit size that cannot be produced by its frames", () => {
    expect(() => applySqliteWal(sqliteDatabase(), sqliteWal([1000]))).toThrow(/完整提交/);
  });

  it("lists committed and uncommitted frames without merging the tail", () => {
    const inspection = inspectSqliteWal(sqliteDatabase(), sqliteWal([1, 0]));
    expect(inspection.info.committedFrames).toBe(1);
    expect(inspection.frames).toMatchObject([
      { index: 1, pageNumber: 1, committed: true, latestForPage: true },
      { index: 2, pageNumber: 1, committed: false, latestForPage: false }
    ]);
  });
});

describe("SQLite forensic pages", () => {
  it("maps b-tree and freelist pages and keeps text hits tied to offsets", () => {
    const result = inspectSqliteDatabase(sqliteForensicDatabase());
    expect(result.header.pageSize).toBe(512);
    expect(result.pages.map((page) => page.kind)).toEqual(["database-header", "table-leaf", "freelist-trunk"]);
    expect(result.pages[1].firstFreeblock).toBe(300);
    expect(result.fragments).toEqual(expect.arrayContaining([
      expect.objectContaining({ pageNumber: 2, area: "freeblock", text: "deleted-note-fragment" }),
      expect.objectContaining({ pageNumber: 3, area: "freelist", text: "freelist-text-fragment" })
    ]));
  });

  it("keeps the main database available when an attached WAL is invalid", () => {
    const result = inspectSqliteDatabase(sqliteForensicDatabase(), new Uint8Array(64));
    expect(result.pages).toHaveLength(3);
    expect(result.wal).toBeNull();
    expect(result.walError).toMatch(/WAL/);
  });
});

describe("SQLite triage markers", () => {
  it("stops evaluating read-only rows at the limit, including with comments and quoted semicolons", async () => {
    const SQL = await initSqlJs();
    const db = new SQL.Database();
    try {
      let evaluated = 0;
      db.create_function("observe", (id) => { evaluated += 1; return id; });
      const result = runSqliteQuery(db, `-- UPDATE not a command
        WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<10000)
        SELECT 'UPDATE; END' AS [DROP], observe(n) AS n FROM numbers; -- trailing comment`);
      expect(evaluated).toBe(2001);
      expect(result.columns).toEqual(["DROP", "n"]);
      expect(result.values).toHaveLength(2000);
      expect(result.truncated).toBe(true);
    } finally {
      db.close();
    }
  });

  it("does not mark exactly 2,000 rows as truncated and keeps the last empty result", async () => {
    const SQL = await initSqlJs();
    const db = new SQL.Database();
    try {
      const values = runSqliteQuery(db, `WITH RECURSIVE numbers(n) AS (VALUES(1) UNION ALL SELECT n+1 FROM numbers WHERE n<2000)
        SELECT n FROM numbers;`);
      expect(values.values).toHaveLength(2000);
      expect(values.truncated).toBe(false);
      const empty = runSqliteQuery(db, "SELECT 1 AS prior; SELECT 'literal; quote''s' AS last WHERE 0;");
      expect(empty.columns).toEqual(["last"]);
      expect(empty.values).toEqual([]);
    } finally {
      db.close();
    }
  });

  it("distinguishes inspection from a write, including CTEs, PRAGMAs and ANALYZE", () => {
    expect(planSqliteQuery("PRAGMA main.user_version; PRAGMA [main].[table_info]('evidence'); SELECT 'DELETE';").mode).toBe("read");
    expect(planSqliteQuery("EXPLAIN QUERY PLAN DELETE FROM evidence").mode).toBe("read");
    expect(planSqliteQuery("WITH x(v) AS MATERIALIZED (VALUES(1)), y AS NOT MATERIALIZED (SELECT v FROM x) DELETE FROM evidence;").mode).toBe("write");
    expect(planSqliteQuery("ANALYZE").mode).toBe("write");
    expect(planSqliteQuery("\uFEFF UPDATE evidence SET id=2").mode).toBe("write");
    expect(planSqliteQuery("-- comment\r UPDATE skipped\nSELECT 1;").mode).toBe("read");
    expect(planSqliteQuery("PRAGMA main.user_version(2)").mode).toBe("write");
    expect(planSqliteQuery("PRAGMA foreign_keys=1; VACUUM;").mode).toBe("isolated");
    expect(planSqliteQuery("BEGIN; UPDATE evidence SET id=2; COMMIT;").mode).toBe("isolated");
  });

  it("rolls back an entire write batch after a SQL error or partial constraint failure", async () => {
    const SQL = await initSqlJs();
    const db = new SQL.Database();
    try {
      db.run("CREATE TABLE evidence(n INTEGER CHECK(n > 0)); INSERT INTO evidence VALUES(1);");
      expect(() => runSqliteQuery(db, "UPDATE evidence SET n = 5; SELECT missing FROM evidence")).toThrow("missing");
      expect(() => runSqliteQuery(db, "INSERT OR FAIL INTO evidence VALUES(3),(0)")).toThrow("CHECK constraint");
      expect(() => runSqliteQuery(db, "UPDATE evidence SET n = 5; INSERT OR ROLLBACK INTO evidence VALUES(0)")).toThrow("CHECK constraint");
      expect(runSqliteQuery(db, "SELECT n FROM evidence").values).toEqual([[1]]);
      const explanation = runSqliteQuery(db, `EXPLAIN CREATE TEMP TRIGGER no_change BEFORE UPDATE ON evidence BEGIN
        SELECT 'semicolon;'; SELECT CASE WHEN new.n > 0 THEN 1 ELSE 0 END;
        END;`);
      expect(explanation.columns).toContain("opcode");
      expect(runSqliteQuery(db, "SELECT name FROM sqlite_temp_master").values).toEqual([]);
      const result = runSqliteQuery(db, `CREATE TABLE audit(n INTEGER);
        CREATE TRIGGER evidence_check AFTER INSERT ON evidence BEGIN
          INSERT INTO audit VALUES(CASE WHEN new.n > 0 THEN new.n ELSE 0 END);
          UPDATE audit SET n = n + 1 WHERE n = new.n;
        END;
        WITH RECURSIVE rows(n) AS (VALUES(2) UNION ALL SELECT n+1 FROM rows WHERE n<2100)
        INSERT INTO evidence SELECT n FROM rows RETURNING n;`);
      expect(result.values).toHaveLength(2000);
      expect(result.truncated).toBe(true);
      expect(runSqliteQuery(db, "SELECT count(*) FROM audit").values).toEqual([[2099]]);
    } finally {
      db.close();
    }
  });

  it("marks only useful high-signal values", () => {
    expect(sqliteValueRisk("password", "secret-value")).toEqual(["sensitive column name"]);
    expect(sqliteValueRisk("url", "https://example.test/path")).toContain("URL value");
    expect(sqliteValueRisk("contact", "analyst@example.test")).toContain("email value");
    expect(sqliteValueRisk("remote_ip", "192.168.1.10")).toContain("IPv4 value");
    expect(sqliteValueRisk("token", "eyJhbGciOiJub25lIn0.eyJzdWIiOiIxIn0.signature")).toContain("JWT-like value");
    expect(sqliteValueRisk("digest", "900150983cd24fb0d6963f7d28e17f72")).toContain("hash-like MD5-like");
    expect(sqliteValueRisk("notes", new Uint8Array([0x41, 0x42]))).toEqual([]);
  });

  it("reports sensitive rows and structural SQLite actions", () => {
    const data = {
      columns: ["id", "email", "password"],
      values: [[1, "analyst@example.test", "secret-value"]] as Array<[number, string, string]>,
      rowids: [7],
      editable: true,
      message: "1/1 rows",
      totalRows: 1
    };
    expect(sqliteSensitiveHits(data)).toEqual(expect.arrayContaining([
      expect.objectContaining({ type: "Email", column: "email", rowid: 7 }),
      expect.objectContaining({ type: "Sensitive Column", column: "password", rowid: 7 })
    ]));
    expect(sqliteObjectRisk("trigger", "cleanup", "CREATE TRIGGER cleanup AS ATTACH DATABASE 'other.db' AS other;")).toEqual(["attaches external database"]);
    expect(sqliteObjectRisk("view", "load", "SELECT load_extension('x')")).toEqual(["loads SQLite extension"]);
  });
});

describe("binary Plist", () => {
  it("reads a simple dictionary", () => {
    const bytes = new Uint8Array(50);
    bytes.set(new TextEncoder().encode("bplist00"));
    bytes.set([0x51, 0x61, 0x51, 0x62, 0xd1, 0x00, 0x01, 8, 10, 12], 8);
    const trailer = 18;
    bytes[trailer + 6] = 1;
    bytes[trailer + 7] = 1;
    new DataView(bytes.buffer).setBigUint64(trailer + 8, 3n, false);
    new DataView(bytes.buffer).setBigUint64(trailer + 16, 2n, false);
    new DataView(bytes.buffer).setBigUint64(trailer + 24, 15n, false);
    expect(parsePlist(bytes).value).toEqual({ a: "b" });
  });
});

describe("Registry Hive", () => {
  it("reads the root NK cell and an inline DWORD value", () => {
    const result = parseRegistryHive(registryFixture());
    expect(result.keys[0].name).toBe("ROOT");
    expect(result.keys[0].values).toContainEqual({ name: "Test", type: "REG_DWORD", value: "42", size: 4 });
    expect(result.warnings).toEqual([]);
  });

  it("treats a small binary value beginning with db as literal bytes", () => {
    const bytes = registryFixture();
    const view = new DataView(bytes.buffer);
    const payload = new TextEncoder().encode("db binary value");
    view.setUint32(0x10b8, payload.length, true);
    view.setUint32(0x10bc, 0xd8, true);
    view.setUint32(0x10c0, 3, true);
    view.setInt32(0x10d8, -0x18, true);
    bytes.set(payload, 0x10dc);
    expect(parseRegistryHive(bytes).keys[0].values).toEqual([
      { name: "Test", type: "REG_BINARY", value: "64 62 20 62 69 6e 61 72 79 20 76 61 6c 75 65", size: payload.length },
    ]);
  });

  it("marks a short data cell as incomplete", () => {
    const bytes = registryFixture();
    const view = new DataView(bytes.buffer);
    view.setUint32(0x10b8, 16, true);
    view.setUint32(0x10bc, 0xd8, true);
    view.setUint32(0x10c0, 3, true);
    view.setInt32(0x10d8, -8, true);
    bytes.set([1, 2, 3, 4], 0x10dc);
    expect(parseRegistryHive(bytes).keys[0].values).toEqual([
      { name: "Test", type: "REG_BINARY", value: "01 02 03 04", size: 16, incomplete: true },
    ]);
  });

  it("reports a dirty hive sequence without rejecting readable data", () => {
    const result = parseRegistryHive(registryFixture(2));
    expect(result.dirty).toBe(true);
    expect(result.warnings[0]).toMatch(/序列号/);
  });

  it("rejects a REGF header without an HBIN data block", () => {
    const bytes = registryFixture();
    bytes.fill(0, 0x1000, 0x1004);
    expect(() => parseRegistryHive(bytes)).toThrow(/HBIN/);
  });

  it("does not read cells from trailing data outside the declared HBIN area", () => {
    const source = registryFixture();
    const bytes = new Uint8Array(0x2100);
    bytes.set(source);
    new DataView(bytes.buffer).setUint32(0x24, 0x1000, true);
    expect(() => parseRegistryHive(bytes)).toThrow(/偏移越界/);
  });
});

describe("Outlook MSG", () => {
  it("maps MAPI streams into the email workbench", async () => {
    const container = CFB.utils.cfb_new();
    const utf16 = (value: string) => new Uint8Array(Array.from(new TextEncoder().encode(`${value}\0`)).flatMap((byte) => [byte, 0]));
    CFB.utils.cfb_add(container, "__substg1.0_0037001F", utf16("Fixture subject"));
    CFB.utils.cfb_add(container, "__substg1.0_0C1A001F", utf16("Sender"));
    CFB.utils.cfb_add(container, "__substg1.0_5D01001F", utf16("sender@example.test"));
    CFB.utils.cfb_add(container, "__substg1.0_0E04001F", utf16("recipient@example.test"));
    CFB.utils.cfb_add(container, "__substg1.0_1000001F", utf16("Message body"));
    CFB.utils.cfb_add(container, "__attach_version1.0_#00000000/__substg1.0_3707001F", utf16("note.txt"));
    CFB.utils.cfb_add(container, "__attach_version1.0_#00000000/__substg1.0_37010102", new TextEncoder().encode("attachment"));
    const bytes = new Uint8Array(CFB.write(container, { type: "array", fileType: "cfb" }) as number[]);
    const result = await parseMsg(bytes);
    expect(result.analysis.rows).toContainEqual(["Subject", "Fixture subject"]);
    expect(result.analysis.bodyText).toBe("Message body");
    expect(result.analysis.attachments[0].filename).toBe("note.txt");
  });

  it("rejects a generic OLE compound file without MAPI properties", async () => {
    const container = CFB.utils.cfb_new();
    CFB.utils.cfb_add(container, "Document", new TextEncoder().encode("not a message"));
    const bytes = new Uint8Array(CFB.write(container, { type: "array", fileType: "cfb" }) as number[]);
    await expect(parseMsg(bytes)).rejects.toThrow(/MSG|邮件属性流/);
  });
});
