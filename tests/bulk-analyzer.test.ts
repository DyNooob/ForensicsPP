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
import { scanBulkArtifacts } from "../src/features/bulk/analyzer";

const CHUNK_BYTES = 256 * 1024;
const url = "https://example.org/CaseSensitiveValue?q=Exact";

function encodeUtf16(text: string, order: "LE" | "BE") {
  const bytes = Buffer.from(text, "utf16le");
  return order === "LE" ? bytes : bytes.swap16();
}

describe("bulk artifact scanner", () => {
  it("extracts typed indicators with byte offsets across encodings", async () => {
    const ascii = new TextEncoder().encode("mail analyst@example.org url https://example.org/a ip 198.51.100.7 token eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature");
    const utf16 = new TextEncoder().encode("\u0000");
    const file = new Blob([ascii, utf16]);
    const result = await scanBulkArtifacts(file, "sample.bin", { chunkSize: 64, maxItems: 100 });
    expect(result.counts.Email).toBeGreaterThanOrEqual(1);
    expect(result.counts.URL).toBeGreaterThanOrEqual(1);
    expect(result.counts.IPv4).toBeGreaterThanOrEqual(1);
    expect(result.counts.JWT).toBeGreaterThanOrEqual(1);
    expect(result.items.every((item) => item.offset >= 0)).toBe(true);
  });

  it("reports one full, case-preserving URL across a chunk boundary", async () => {
    const offset = CHUNK_BYTES - 22;
    const input = Buffer.alloc(CHUNK_BYTES + 80, 0x20);
    input.write(url, offset);
    const file = new Blob([input]);
    const result = await scanBulkArtifacts(file, "boundary.bin", { chunkSize: CHUNK_BYTES });
    const reference = await scanBulkArtifacts(file, "boundary.bin", { chunkSize: CHUNK_BYTES * 2 });
    expect(result).toEqual(reference);
    expect(result.items.filter((item) => item.type === "URL")).toMatchObject([
      { offset, endOffset: offset + url.length, value: url, encoding: "ASCII" },
    ]);
  });

  it.each(["LE", "BE"] as const)("finds an odd-aligned UTF-16%s URL split across a chunk boundary", async (order) => {
    const offset = CHUNK_BYTES - 25;
    const text = encodeUtf16(url, order);
    const input = Buffer.alloc(offset + text.length + 4, 0x01);
    if (order === "BE") Buffer.from([0xfe, 0xff]).copy(input, offset - 2);
    text.copy(input, offset);
    input.fill(0, offset + text.length);
    const result = await scanBulkArtifacts(new Blob([input]), "odd.bin", { chunkSize: CHUNK_BYTES });
    expect(result.items.filter((item) => item.type === "URL")).toMatchObject([
      { offset, endOffset: offset + text.length, value: url, encoding: `UTF-16${order}` },
    ]);
    expect(result.items.find((item) => item.type === "URL")?.alternateLocation).toBeUndefined();
  });

  it("lists both possible ranges once when byte order is ambiguous across a chunk boundary", async () => {
    const input = Buffer.alloc(CHUNK_BYTES + url.length * 2 + 8, 0x01);
    input[CHUNK_BYTES - 1] = 0;
    encodeUtf16(url, "LE").copy(input, CHUNK_BYTES);
    input.fill(0, CHUNK_BYTES + url.length * 2);
    const result = await scanBulkArtifacts(new Blob([input]), "ambiguous.bin", { chunkSize: CHUNK_BYTES });
    expect(result.items.filter((item) => item.type === "URL")).toMatchObject([{
      offset: CHUNK_BYTES - 1,
      endOffset: CHUNK_BYTES - 1 + url.length * 2,
      encoding: "UTF-16BE",
      value: url,
      alternateLocation: { offset: CHUNK_BYTES, endOffset: CHUNK_BYTES + url.length * 2, encoding: "UTF-16LE" },
    }]);
  });

  it("uses a nearby UTF-16 BOM to resolve the encoding and offset", async () => {
    const prefix = Buffer.from([0x01, 0xfe, 0xff]);
    const encoded = encodeUtf16(url, "BE");
    const input = new Blob([prefix, encoded, new Uint8Array([0])]);
    const result = await scanBulkArtifacts(input, "bom.bin");
    const hits = result.items.filter((item) => item.type === "URL");
    expect(hits).toHaveLength(1);
    expect(hits[0]).toMatchObject({ offset: 3, endOffset: 3 + encoded.length, encoding: "UTF-16BE", value: url });
    expect(hits[0].alternateLocation).toBeUndefined();
  });

  it("stops URL values at binary delimiters and labels Windows-1252 matches", async () => {
    const input = Buffer.concat([Buffer.from("https://example.org/caf"), Buffer.of(0xe9, 0x00), Buffer.from("unused")]);
    const result = await scanBulkArtifacts(new Blob([input]), "legacy.bin");
    expect(result.items.filter((item) => item.type === "URL")).toMatchObject([{
      value: "https://example.org/café",
      encoding: "Windows-1252",
      offset: 0,
      endOffset: input.indexOf(0),
    }]);
  });

  it("recognizes full IPv6 literals and avoids reporting an IPv4 suffix from a longer dotted token", async () => {
    const input = "https://[2001:db8::1]/case ::1 ::ffff:192.0.2.1 12:34:56 1.192.0.2.3";
    const result = await scanBulkArtifacts(new Blob([input]), "addresses.log");
    expect(result.items.filter((item) => item.type === "IPv6").map((item) => item.value))
      .toEqual(["2001:db8::1", "::1", "::ffff:192.0.2.1"]);
    expect(result.items.filter((item) => item.type === "URL").map((item) => item.value)).toEqual(["https://[2001:db8::1]/case"]);
    expect(result.items.filter((item) => item.type === "IPv4").map((item) => item.value)).toEqual(["192.0.2.1"]);
  });

  it("never emits a shortened URL to fit either the value limit or the chunk boundary", async () => {
    const longUrl = "https://example.org/" + "x".repeat(2300);
    const offset = CHUNK_BYTES - 19;
    const input = Buffer.alloc(offset + longUrl.length + 4, 0x20);
    input.write(longUrl, offset);
    const result = await scanBulkArtifacts(new Blob([input]), "long.bin", { chunkSize: CHUNK_BYTES });
    expect(result.items.filter((item) => item.type === "URL")).toEqual([]);
  });

  it("applies the result cap in file order and measures the prefix before the first omitted match", async () => {
    const text = "ip 203.0.113.9 " + " ".repeat(CHUNK_BYTES) + url;
    const progress: number[] = [];
    const result = await scanBulkArtifacts(new Blob([text]), "limited.bin", {
      chunkSize: CHUNK_BYTES, maxItems: 1, onProgress: (bytes) => progress.push(bytes),
    });
    expect(result.items).toMatchObject([{ type: "IPv4", offset: 3 }]);
    expect(result).toMatchObject({ scannedBytes: text.indexOf(url), truncated: true, itemLimit: 1 });
    expect(progress).toEqual([0, CHUNK_BYTES, text.indexOf(url)]);
  });

  it("checks the rest of the file when the last retained match exactly fills the limit", async () => {
    const file = new Blob(["ip 203.0.113.9 ", new Uint8Array(CHUNK_BYTES)]);
    const result = await scanBulkArtifacts(file, "at-limit.bin", { chunkSize: CHUNK_BYTES, maxItems: 1 });
    expect(result.items).toHaveLength(1);
    expect(result).toMatchObject({ scannedBytes: file.size, truncated: false });
  });

  it("skips zero padding while retaining offsets and a match in the last partial word", async () => {
    const input = Buffer.alloc(CHUNK_BYTES * 2 + 3);
    input.write("::", input.length - 2, "ascii");
    const result = await scanBulkArtifacts(new Blob([input]), "sparse.bin", { chunkSize: CHUNK_BYTES });
    expect(result.items).toContainEqual(expect.objectContaining({ type: "IPv6", offset: input.length - 2, value: "::" }));
    expect(result.scannedBytes).toBe(input.length);
  });

  it("respects cancellation between ranges", async () => {
    const controller = new AbortController();
    const file = new Blob([new Uint8Array(CHUNK_BYTES + 1)]);
    await expect(scanBulkArtifacts(file, "cancel.bin", {
      chunkSize: CHUNK_BYTES, signal: controller.signal,
      onProgress: (bytes) => { if (bytes >= CHUNK_BYTES) controller.abort(); },
    })).rejects.toMatchObject({ name: "AbortError" });
  });
});
