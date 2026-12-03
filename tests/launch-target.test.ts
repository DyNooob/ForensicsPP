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
  it("provides help for every visible tool beyond the launcher", () => {
    expect(visibleTools.filter((tool) => tool.id !== "home" && (!tool.help?.zh || !tool.help.en))).toEqual([]);
  });
});
