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
import { launchTarget, recommendTextLaunch } from "../src/core/launchTarget";
import { parseUrlInput } from "../src/utils/url";
import { toolSamples } from "../src/tools/samples";
import { visibleTools } from "../src/config/app";
import { searchTools } from "../src/utils/toolSearch";

describe("workbench input routing", () => {
  it("recognizes short canonical encodings of text without redirecting ordinary logs", () => {
    for (const input of ["SGVsbG8=", "YWJjZGVm", "SGVsbG8gd29ybGQ="]) expect(launchTarget(input)).toBe("codec");
    for (const input of ["hello world", "Rj7pQv9z", "TKT-08419"]) expect(launchTarget(input)).toBe("ioc");
    for (const query of ["浏览器历史", "浏览记录"]) expect(searchTools(visibleTools, query)[0]?.id).toBe("browserartifacts");
  });
  it("routes hidden text with its original BOM and preserves structured inputs", () => {
    for (const value of ["A\u200bB", "text\u202eend", "\ufeff"]) {
      expect(recommendTextLaunch(value)).toEqual({ tool: "codec", action: "inspectText" });
    }
    expect(recommendTextLaunch('{"emoji":"👩‍🔬"}')).toEqual({ tool: "json", action: "processJson" });
    expect(recommendTextLaunch("hello world")).toEqual({ tool: "ioc" });
  });
  it("distinguishes timestamps from supported identifiers", () => {
    expect(launchTarget("1719795600")).toBe("timestamp");
    expect(launchTarget("1719795600000")).toBe("timestamp");
    expect(launchTarget("2026-10-13T08:21:00Z")).toBe("timestamp");
    expect(launchTarget("133649928000000000")).toBe("timestamp");
    expect(launchTarget("13800138000")).toBe("lookup");
    expect(launchTarget("11010519491231002X")).toBe("lookup");
    expect(launchTarget("4111111111111111")).toBe("lookup");
    expect(launchTarget("378282246310005")).toBe("lookup");
    expect(launchTarget("130503670401001\n378282246310005")).toBe("lookup");
  });
  it("recognizes structured clues and exact digest lengths", () => {
    expect(launchTarget(toolSamples.jwt.en)).toBe("jwt");
    expect(launchTarget("Bearer " + toolSamples.jwt.en)).toBe("jwt");
    expect(launchTarget('GET /case HTTP/1.1\r\nHost: example.org')).toBe("http");
    expect(launchTarget('{"case":42}')).toBe("json");
    expect(launchTarget("a".repeat(64))).toBe("hash");
    expect(launchTarget("a".repeat(42))).toBe("ioc");
    expect(launchTarget("ip=192.0.2.1 user=sample")).toBe("ioc");
  });
  it("routes structured JSON lines without misrouting logs with JSON fragments", () => {
    expect(launchTarget('{"case":1}\r\n\r\n{"case":2}')).toBe("json");
    expect(launchTarget('{"case":1}\nINFO complete')).toBe("ioc");
  });

  it("routes defanged addresses and refangs bracketed scheme separators", () => {
    const input = "hxxps[:]//example[.]org/case?id=42";
    expect(launchTarget(input)).toBe("urltool");
    expect(parseUrlInput(input).href).toBe("https://example.org/case?id=42");
  });
  it("keeps a log or list beginning with a URL in IOC extraction", () => {
    const single = "https://example.org/report.txt?id=abc.def#part.2";
    expect(launchTarget(single)).toBe("urltool");
    expect(launchTarget(`\r\n ${single} \r\n`)).toBe("urltool");
    expect(launchTarget("//example.org/report.txt")).toBe("urltool");
    expect(launchTarget("example{.}org/report.txt")).toBe("urltool");
    for (const content of ["\nhttps://other.example/index.txt", "\r\nINFO case complete", " observed in input", "\tseen"]) {
      expect(recommendTextLaunch(single + content)).toEqual({ tool: "ioc" });
    }
  });
  it("bounds automatic detection without losing the large input's intended tool", () => {
    expect(launchTarget('{"data":"' + "x".repeat(100000) + '"}')).toBe("json");
    expect(launchTarget("x".repeat(100000))).toBe("ioc");
  });
});

describe("tool discovery", () => {
  it("finds digest tools, English terms and merged aliases in the same catalog", () => {
    const find = (query: string) => searchTools(visibleTools, query).map((tool) => tool.id);
    expect(find(" SHA256 ")[0]).toBe("hash");
    expect(find("strings")[0]).toBe("binary");
    expect(find("Image")[0]).toBe("image");
    expect(find("png")[0]).toBe("image");
    expect(find(".pcapng")[0]).toBe("pcap");
    expect(find("ＪＳＯＮ  minify")[0]).toBe("json");
    expect(find("凯撒")[0]).toBe("codec");
    expect(find("JSON nonexistent-token")).toEqual([]);
  });
  it("finds established route aliases by slug and pasted relative path", () => {
    const best = (query: string) => searchTools(visibleTools, query)[0]?.id;
    expect(best("APK-SIGNATURE-ANALYZER")).toBe("android");
    expect(best("/tools/sqlite-wal-recovery/")).toBe("sqlite");
    expect(best("event-logs")).toBe("evtx");
    expect(best("timeline")).toBe("timeline");
  });
  it("finds tools from pasted file names and paths, with input-specific ranking", () => {
    const fileTypes = [
      ["Session (1).PCAPNG", "pcap"],
      [String.raw`"C:\Cases\2026 December\NTUSER.DAT"`, "registry"],
      [String.raw`\\archive\cases\123\Login Data`, "browserartifacts"],
      ["/cases/places.sqlite", "browserartifacts"],
      ["/tmp/case.sqlite3-shm", "sqlite"],
      ["case.db-wal", "sqlite"],
      ["file:///tmp/cases/Case%20Notes.jsonl", "json"],
      ["case.eml", "email"], ["dump.sql", "sql"], ["access.log", "timeline"],
      ["capture.http", "http"], ["report.xlsm", "documentforensics"],
      ["table.tsv", "sqlite"], ["$MFT", "windows"],
    ];
    const find = (query: string) => searchTools(visibleTools, query).map(tool => tool.id);
    for (const [query, id] of fileTypes) expect(find(query)[0], query).toBe(id);
    expect(find("app.apk").slice(0, 2)).toEqual(["android", "archive"]);
    expect(find("places.sqlite").slice(0, 2)).toEqual(["browserartifacts", "sqlite"]);
    expect(find("export.csv")).toEqual(["sqlite", "timeline"]);
    expect(find("dump.unknown-extension")).toEqual([]);
    expect(find("192.0.2.1")).toEqual([]);
  });

  it("handles complete workbench links, offline hashes and punctuation in combined terms", () => {
    const find = (query: string) => searchTools(visibleTools, query).map(tool => tool.id);
    expect(find("https://46pp.com/tools/sqlite-wal-recovery/?lang=zh")).toEqual(["sqlite"]);
    expect(find("file:///portable/index.html#png")).toEqual(["image"]);
    expect(find("/tools/sqlite-wal-recovery?lang=zh#json")).toEqual(["sqlite"]);
    expect(find("#png")).toEqual(["image"]);
    expect(find("https://example.org/tools/sqlite-wal-recovery/")).toEqual([]);
    expect(find("https://example.org/file.pdf")).toEqual([]);
    expect(find("/tools/missing?format=json#json")).toEqual([]);
    expect(find("hash，sha256")[0]).toBe("hash");
  });
  it("provides help for every visible tool beyond the launcher", () => {
    expect(visibleTools.filter((tool) => tool.id !== "home" && (!tool.help?.zh || !tool.help.en))).toEqual([]);
  });
});
