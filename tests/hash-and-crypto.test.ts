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

import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { atbash, caesar, morseDecode, morseEncode, railFence, railFenceDecode, vigenere } from "../src/features/crypto/algorithms";
import { annotateBatchHashMatches, duplicateSha256ManifestName, formatSha256Manifest, matchesTextHash, parseExpectedHashSet, verifyBatchHashTargets } from "../src/features/hash/matching";
import { restoreHashWorkspace } from "../src/features/hash/workspace";
import { extractJwtTokens, MAX_JWT_TOKEN_CHARS } from "../src/features/jwt/analyzer";
import { verifyPasswordCandidates } from "../src/features/password/analyzer";
import { detectHashType, formatHashCase, hashBytes, hashSelectedBytes, hashSelectedFile, normalizeHashAlgorithms, SM3_FILE_SIZE_LIMIT } from "../src/utils/hash";

const SHA3_ABC = "b751850b1a57168a5693cd924b6b096e08f621827444f70d884f5d0240d2712e10e116e9192af3c91a7ec57647e3934057340b4cf408d5a56592f8274eec53f0";
const KECCAK_ABC = "18587dc2ea106b9a1563e32b3312421ca164c7f1f07bc922a9c83d77cea3a1e5d0c69910739025372dc14ac9642629379540c17e2a65b19d77aa511a9d00bb96";

describe("standard digest vectors", () => {
  const input = new TextEncoder().encode("abc");
  const hashes = hashBytes(input);

  it("matches MD5, SHA-1, SHA-256 and SHA-512 vectors", () => {
    expect(hashes.md5).toBe("900150983cd24fb0d6963f7d28e17f72");
    expect(hashes.sha1).toBe("a9993e364706816aba3e25717850c26c9cd0d89d");
    expect(hashes.sha256).toBe("ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    expect(hashes.sha512).toBe("ddaf35a193617abacc417349ae20413112e6fa4e89a97ea20a9eeee64b55d39a2192992a274fc1a836ba3c23a3feebbd454d4423643ce80e2a9ac94fa54ca49f");
  });

  it("matches the SM3 abc vector", () => {
    expect(hashes.sm3).toBe("66c7f0f462eeedd9d1f2d46bdc10e4e24167c4875cf2f7a2297da02b8f4ba8e0");
  });

  it("matches the FIPS SHA3-512 vector and exposes the legacy Keccak digest separately", async () => {
    expect(hashes.sha3).toBe(SHA3_ABC);
    expect(await hashSelectedBytes(input, ["sha3", "keccak512"])).toEqual({ sha3: SHA3_ABC, keccak512: KECCAK_ABC });
    expect(await hashSelectedFile(new Blob([input]), ["sha3", "keccak512"])).toEqual({ sha3: SHA3_ABC, keccak512: KECCAK_ABC });
  });

  it.each([0, 71, 72, 73, 65535, 65536, 65537])("matches SHA3-512 reference padding for %d bytes", async (length) => {
    const bytes = Uint8Array.from({ length }, (_, index) => (index * 53 + 7) & 0xff);
    const reference = createHash("sha3-512").update(bytes).digest("hex");
    expect((await hashSelectedFile(new Blob([bytes]), ["sha3"], { chunkSize: 65536 })).sha3).toBe(reference);
  });

  it("keeps legacy SHA-3 workspace outputs under Keccak-512 and leaves marked outputs under SHA3-512", () => {
    const stored = {
      mode: "file" as const,
      batchRows: [{ name: "abc.txt", size: 3, sha3: KECCAK_ABC, sha256: hashes.sha256 }],
      textHashes: { sha3: KECCAK_ABC },
      resultAlgorithms: ["sha3", "sha256"],
    };
    const restored = restoreHashWorkspace(stored);
    expect(restored.resultAlgorithms).toEqual(["keccak512", "sha256"]);
    expect(restored.batchRows[0]).toEqual({ name: "abc.txt", size: 3, keccak512: KECCAK_ABC, sha256: hashes.sha256 });
    expect(restored.textHashes).toEqual({ keccak512: KECCAK_ABC });
    expect(restored.sha3Standard).toBe("fips202");
    expect(stored.batchRows[0].sha3).toBe(KECCAK_ABC);
    const modern = { ...stored, textHashes: { sha3: SHA3_ABC }, sha3Standard: "fips202" as const };
    expect(restoreHashWorkspace(modern)).toBe(modern);
  });

  it("labels verified sample strings with the actual SHA3-512 or Keccak-512 algorithm", async () => {
    expect((await verifyPasswordCandidates(SHA3_ABC, ["abc"]))[0]).toMatchObject({ hashType: "SHA3-512", matched: true });
    expect((await verifyPasswordCandidates(KECCAK_ABC, ["abc"]))[0]).toMatchObject({ hashType: "Keccak-512", matched: true });
  });

  it("formats and detects common hash representations", () => {
    expect(formatHashCase(hashes.sha256, "upper")).toBe(hashes.sha256.toUpperCase());
    expect(detectHashType(hashes.md5)).toBe("MD5-like");
    expect(detectHashType(hashes.sha256)).toBe("SHA256-like");
    expect(detectHashType(`*${hashes.sha1.toUpperCase()}`)).toBe("MySQL native password");
  });

  it("ignores stale or unsupported persisted algorithm selections", () => {
    expect(normalizeHashAlgorithms(["SHA256", "legacy", "sha256", "SM3"])).toEqual(["sha256", "sm3"]);
    expect(normalizeHashAlgorithms(["legacy"])).toEqual(["sha256"]);
  });
});

describe("checksum manifest matching", () => {
  it("reports each named check and requires all named checks on a file to pass", () => {
    const md5 = "b".repeat(32);
    const sha256 = "a".repeat(64);
    const wrong = "c".repeat(64);
    const result = verifyBatchHashTargets([
      { name: "changed.txt", size: 1, md5, sha256 },
      { name: "partial.txt", size: 1, sha256 },
      { name: "extra.txt", size: 1, sha256 },
      { name: "left/same.bin", size: 1, sha256 },
      { name: "right/same.bin", size: 1, sha256 },
    ], [
      `MD5 (changed.txt) = ${md5}`,
      `SHA256 (changed.txt) = ${wrong}`,
      `SHA256 (partial.txt) = ${sha256}`,
      `MD5 (partial.txt) = ${md5}`,
      `${sha256}  absent.txt`,
      `${sha256}  same.bin`,
    ].join("\n"));
    expect(result.checks.map(({ target, status }) => [target.fileName, status])).toEqual([
      ["changed.txt", "match"], ["changed.txt", "mismatch"], ["partial.txt", "match"],
      ["partial.txt", "not-calculated"], ["absent.txt", "missing"], ["same.bin", "ambiguous"],
    ]);
    expect(result.checks.map(({ rowPositions }) => rowPositions)).toEqual([[0], [0], [1], [1], [], [3, 4]]);
    expect(result.rows.map(row => row.verification)).toEqual(["mismatch", "not-calculated", "not-listed", "ambiguous", "ambiguous"]);
    expect(result.rows[0]).toMatchObject({ matched: false, matchedAlgorithms: ["md5"] });
    expect(verifyBatchHashTargets([result.rows[0]], `${md5}\nSHA256 (changed.txt) = ${wrong}`).rows[0].verification).toBe("mismatch");
  });

  it("only blocks a SHA256SUM export when two entries identify the same path", () => {
    const sha256 = "a".repeat(64);
    expect(duplicateSha256ManifestName([{ name: "a/x", size: 1, sha256 }, { name: "b/x", size: 1, sha256 }])).toBeUndefined();
    expect(duplicateSha256ManifestName([{ name: "x", size: 1, sha256 }, { name: "./x", size: 1, sha256 }])).toBe("./x");
    expect(duplicateSha256ManifestName([{ name: "x", size: 1, sha256 }, { name: "x", size: 1 }])).toBeUndefined();
  });

  it("matches a labeled checksum only against its named file", () => {
    const first = "a".repeat(64);
    const second = "b".repeat(64);
    const targets = parseExpectedHashSet(`${first}  evidence.bin\n${second}  other.bin`);
    const rows = annotateBatchHashMatches([
      { name: "evidence.bin", size: 1, sha256: first },
      { name: "other.bin", size: 1, sha256: second },
      { name: "wrong.bin", size: 1, sha256: first }
    ], `${first}  evidence.bin\n${second}  other.bin`);

    expect(targets[0]).toMatchObject({ hash: first, fileName: "evidence.bin" });
    expect(rows.map((row) => row.matched)).toEqual([true, true, false]);
  });

  it("keeps a standalone digest as a global target", () => {
    const digest = "c".repeat(64);
    const rows = annotateBatchHashMatches([
      { name: "one.bin", size: 1, sha256: digest },
      { name: "two.bin", size: 1, sha256: digest }
    ], digest);

    expect(rows.every((row) => row.matched)).toBe(true);
  });

  it("uses the selected directory and exact case for named targets", () => {
    const digest = "a".repeat(64);
    const rows = annotateBatchHashMatches([
      { name: "bundle/source-a/same.bin", relativePath: "source-a/same.bin", size: 20, sha256: digest },
      { name: "bundle/source-b/same.bin", relativePath: "source-b/same.bin", size: 20, sha256: digest },
      { name: "bundle/source-a/Same.bin", relativePath: "source-a/Same.bin", size: 20, sha256: digest },
    ], `\uFEFF${digest}  ./source-a/same.bin\r\n`);
    expect(rows.map((row) => row.matched)).toEqual([true, false, false]);
  });

  it("marks a bare filename with several possible sources as ambiguous", () => {
    const digest = "b".repeat(64);
    const rows = annotateBatchHashMatches([
      { name: "left/same.bin", size: 20, sha256: digest },
      { name: "right/same.bin", size: 20, sha256: digest },
    ], `${digest}  same.bin`);
    expect(rows.map((row) => [row.matched, row.ambiguousExpectedPath])).toEqual([[false, true], [false, true]]);
    expect(annotateBatchHashMatches(rows.slice(0, 1), `${digest}  same.bin`)[0].matched).toBe(true);
  });

  it("checks the named algorithm for BSD and plain labeled digests", () => {
    const row = { name: "folder/notes (copy).txt", size: 3, sha3: SHA3_ABC, keccak512: KECCAK_ABC };
    const standard = parseExpectedHashSet(`SHA3-512 (${row.name}) = ${SHA3_ABC}`);
    expect(standard).toMatchObject([{ fileName: row.name, algorithm: "sha3" }]);
    expect(annotateBatchHashMatches([row], standard)[0].matchedAlgorithms).toEqual(["sha3"]);
    expect(annotateBatchHashMatches([row], `SHA3-512 (${row.name}) = ${KECCAK_ABC}`)[0].matched).toBe(false);
    expect(annotateBatchHashMatches([row], `Keccak-512: ${KECCAK_ABC}`)[0].matchedAlgorithms).toEqual(["keccak512"]);
    expect(matchesTextHash(row, standard)).toBe(false);
    expect(matchesTextHash(row, parseExpectedHashSet(`SHA3-512: ${SHA3_ABC}`))).toBe(true);
  });

  it("round-trips literal backslashes, whitespace and newlines in GNU exports", () => {
    const digest = "d".repeat(64);
    const original = [
      { name: "literal\\part.bin", size: 20, sha256: digest },
      { name: "  spaced.bin ", size: 20, sha256: digest },
      { name: "line\nbreak.bin", size: 20, sha256: digest },
    ];
    const exported = formatSha256Manifest(original, "upper");
    expect(parseExpectedHashSet(exported).map((target) => target.fileName)).toEqual(original.map((row) => row.name));
    const rows = annotateBatchHashMatches([...original, { name: "literal/part.bin", size: 20, sha256: digest }], exported);
    expect(rows.map((row) => row.matched)).toEqual([true, true, true, false]);
  });
});

describe("streamed file hashing", () => {
  it("matches in-memory hashes across small chunks", async () => {
    const bytes = new TextEncoder().encode("abc".repeat(5000));
    const expected = hashBytes(bytes);
    const progress: number[] = [];
    const actual = await hashSelectedFile(new Blob([bytes]), ["md5", "sha1", "sha256", "sha512", "sha3", "sm3"], {
      chunkSize: 1024,
      onProgress: ({ loaded }) => progress.push(loaded)
    });
    expect(actual).toEqual(expected);
    expect(progress.at(-1)).toBe(bytes.length);
  });

  it("supports cancellation between chunks", async () => {
    const controller = new AbortController();
    const hashing = hashSelectedFile(new Blob([new Uint8Array(256 * 1024)]), ["sha256"], {
      chunkSize: 64 * 1024,
      signal: controller.signal,
      onProgress: ({ loaded }) => {
        if (loaded >= 64 * 1024) controller.abort();
      }
    });
    await expect(hashing).rejects.toMatchObject({ name: "AbortError" });
  });

  it("computes the same digest when given an invalid chunk size", async () => {
    const source = new Blob(["evidence hash fixture"]);
    const expected = await hashSelectedFile(source, ["sha256"]);
    for (const chunkSize of [NaN, Infinity, 1.5, -1]) {
      await expect(hashSelectedFile(source, ["sha256"], { chunkSize })).resolves.toEqual(expected);
    }
  });

  it("rejects oversized SM3 files before reading them", async () => {
    const oversized = { size: SM3_FILE_SIZE_LIMIT + 1, slice: () => new Blob() } as Blob;
    await expect(hashSelectedFile(oversized, ["sm3"])).rejects.toThrow("SM3_FILE_TOO_LARGE");
  });
});

describe("classical cipher round trips", () => {
  it("handles Caesar and Atbash", () => {
    expect(caesar("Attack at Dawn", 3)).toBe("Dwwdfn dw Gdzq");
    expect(atbash(atbash("ForensicsPP"))).toBe("ForensicsPP");
  });

  it("matches the Vigenere reference vector", () => {
    const encrypted = vigenere("ATTACKATDAWN", "LEMON");
    expect(encrypted).toBe("LXFOPVEFRNHR");
    expect(vigenere(encrypted, "LEMON", true)).toBe("ATTACKATDAWN");
  });

  it("round-trips Morse and rail fence", () => {
    expect(morseDecode(morseEncode("SOS TEST"))).toBe("SOS TEST");
    const encrypted = railFence("WEAREDISCOVEREDFLEEATONCE", 3);
    expect(encrypted).toBe("WECRLTEERDSOEEFEAOCAIVDEN");
    expect(railFenceDecode(encrypted, 3)).toBe("WEAREDISCOVEREDFLEEATONCE");
  });
});

describe("JWT input bounds", () => {
  it("ignores an oversized embedded token instead of parsing it", () => {
    const oversized = `eyJ${"a".repeat(MAX_JWT_TOKEN_CHARS)}.eyJx`;
    const valid = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.signature";

    expect(extractJwtTokens(`${oversized}\n${valid}`)).toEqual([valid]);
  });
});
