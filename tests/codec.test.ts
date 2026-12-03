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
import { transformText } from "../src/features/codec/analyzer";
import { readCodecBytes } from "../src/features/codec/byteFormats";
import { quickDecode } from "../src/features/codec/quickDecode";
import { inspectCodecText, markCodecCharacters, readCharacterLocations } from "../src/features/codec/textInspection";
import { decodeTextWithBom } from "../src/utils/textEncoding";

describe("codec conversion", () => {
  it("round-trips Unicode escapes for both BMP and supplementary characters", () => {
    const text = "汉🙂\n";
    const escaped = transformText("unicode", text);
    expect(escaped).toBe("\\u6c49\\ud83d\\ude42\\u000a");
    expect(transformText("ununicode", escaped)).toBe(text);
  });

  it.each([
    ["unhex", "4869", "Hi"],
    ["unhex", "0x48,  0x69", "Hi"],
    ["unhex", "\\x48\\x69", "Hi"],
    ["unbin", "0100100001101001", "Hi"],
    ["unbin", "0b01001000  0b01101001", "Hi"],
    ["urld", "forensics%20%2B%E6%B1%89", "forensics +汉"]
  ])("decodes %s input %s", (operation, input, result) => {
    expect(transformText(operation, input)).toBe(result);
  });

  it.each([
    ["unhex", "48 6", "codecInvalidHex"],
    ["unhex", "48zz69", "codecInvalidHex"],
    ["unbin", "0100100", "codecInvalidBinary"],
    ["unbin", "01002000", "codecInvalidBinary"],
    ["urld", "%ZZ", "codecInvalidUrl"],
    ["urld", "%E6", "codecInvalidUrl"]
  ])("fails explicitly on %s input %s", (operation, input, messageKey) => {
    expect(() => transformText(operation, input)).toThrow(messageKey);
  });
});

describe("byte formats and character sets", () => {
  it.each([
    ["1tDOxMTjusM=", "中文你好", "Base64", "gb18030", "charsetGuess"],
    ["A4 A4 A4 E5 A7 41 A6 6E", "中文你好", "Hex", "big5", "charsetGuess"],
    ["grGC8YLJgr+CzQ==", "こんにちは", "Base64", "shift_jis", "charsetGuess"],
    ["x9Gx2w==", "한글", "Base64", "euc-kr", "charsetGuess"],
    ["Q2Fm6SBub2ly", "Café noir", "Base64", "windows-1252", "charsetGuess"],
    ["FF FE 2D 4E 87 65", "中文", "Hex", "utf-16le", "bom"],
    ["/v9OLWWH", "中文", "Base64", "utf-16be", "bom"],
    ["SABlAGwAbABvAA==", "Hello", "Base64", "utf-16le", "utf16Pattern"],
    ["=D6=D0=CE=C4=C4=E3=BA=C3", "中文你好", "Quoted-Printable", "gb18030", "charsetGuess"]
  ])("ranks the decoded text and identifies its source charset for %s", (input, value, method, charset, signal) => {
    expect(quickDecode(input).candidates[0]).toMatchObject({
      value,
      steps: [{ method, charset }],
      signals: expect.arrayContaining([signal])
    });
  });

  it.each([
    ["b64d", "1tDOxMTjusM=", "gb18030", "中文你好"],
    ["b64ud", "1tDO\r\nxMTjusM", "gb18030", "中文你好"],
    ["unhex", "fe ff 4e 2d 65 87", "utf-16be", "中文"],
    ["unbin", "11010110110100001100111011000100", "gb18030", "中文"],
    ["qpd", "=A4=A4=A4=E5=A7=41=A6=6E", "big5", "中文你好"]
  ] as const)("uses the explicit charset after parsing %s", (operation, input, charset, output) => {
    expect(transformText(operation, input, "", charset)).toBe(output);
  });

  it("reports mismatched charsets and invalid Base64 instead of displaying replacement text", () => {
    expect(() => transformText("b64d", "1tDOxMTjusM=", "", "utf-8")).toThrow("codecInvalidByteCharset");
    expect(() => transformText("b64d", "SG=k", "", "utf-8")).toThrow("codecInvalidBase64");
    expect(quickDecode("5Lit5paH").candidates[0]).toMatchObject({ value: "中文", steps: [{ method: "Base64" }] });
  });

  it("keeps charset provenance on layered results", () => {
    expect(quickDecode("1tDOxMTjusM%3D").candidates[0]).toMatchObject({
      value: "中文你好",
      steps: [{ method: "URL" }, { method: "Base64", charset: "gb18030" }]
    });
  });
});

describe("Quick Decode", () => {
  it.each([
    ["SGk=", "Hi", ["Base64"]],
    ["SGVsbG8gd29ybGQ", "Hello world", ["Base64"]],
    ["S%47VsbG8lMjB3b3JsZA%3D%3D", "Hello world", ["URL", "Base64", "URL"]],
    ["48 65 6c 6c 6f", "Hello", ["Hex"]],
    ["... --- ...", "SOS", ["Morse"]],
    ["Khoor Zruog", "Hello World", ["Caesar"]],
    ["Qbvat nyy gur jbex", "Doing all the work", ["ROT13"]],
    ["Gsv jfrxp yildm ulc qfnkh levi gsv ozab wlt", "The quick brown fox jumps over the lazy dog", ["Atbash"]]
  ] as const)("ranks readable results first for %s", (cipher, plaintext, methods) => {
    const result = quickDecode(cipher);
    expect(result.attempts).toBeGreaterThan(0);
    expect(result.candidates[0]?.value).toBe(plaintext);
    expect(result.candidates[0]?.steps.map(({ method }) => method)).toEqual(methods);
    expect(new Set(result.candidates.map(({ value }) => value)).size).toBe(result.candidates.length);
  });

  it("tries all Caesar shifts and reports the successful one", () => {
    const result = quickDecode("Xli wigvix qiwweki");
    expect(result.attempts).toBeGreaterThanOrEqual(25);
    expect(result.candidates[0]).toMatchObject({
      value: "The secret message",
      steps: [{ method: "Caesar", shift: 4 }],
      signals: expect.arrayContaining(["words"])
    });
  });

  it("uses a supplied Vigenère key for manual and automatic decoding", () => {
    expect(transformText("vigeneree", "ATTACKATDAWN", "LEMON")).toBe("LXFOPVEFRNHR");
    expect(transformText("vigenered", "LXFOPVEFRNHR", "LEMON")).toBe("ATTACKATDAWN");
    expect(quickDecode("LXFOPVEFRNHR", "LEMON").candidates[0]).toMatchObject({ value: "ATTACKATDAWN", steps: [{ method: "Vigenère" }] });
    expect(quickDecode("LXFOPVEFRNHR").candidates.some(({ value }) => value === "ATTACKATDAWN")).toBe(false);
    expect(() => quickDecode("secret", "123")).toThrow("codecInvalidKey");
    expect(() => transformText("caesard", "secret", "26")).toThrow("codecInvalidShift");
  });

  it("preserves encoded whitespace and bounds work on large inputs", () => {
    expect(quickDecode(btoa(" Hello world\n")).candidates[0]?.value).toBe(" Hello world\n");
    expect(quickDecode("   ")).toEqual({ candidates: [], attempts: 0, decision: "uncertain" });
    expect(() => quickDecode("汉".repeat(2731))).toThrow("codecQuickLimit");
  });
});

describe("additional codec formats", () => {
  it.each([
    ["oct", "unoct", "Hi", "110 151"],
    ["dec", "undec", "Hi", "72 105"],
    ["base32hexe", "base32hexd", "foo", "CPNMU==="],
    ["base45e", "base45d", "AB", "BB8"],
    ["base45e", "base45d", "Hello!!", "%69 VD92EX0"],
    ["ascii85e", "ascii85d", "Hello world", "<~87cURD]j7BEbo7~>"],
    ["base91e", "base91d", "Hello World!", ">OwJh>Io0Tv!8PE"],
    ["uue", "uud", "Cat", "begin 644 data.bin\n#0V%T\n`\nend"],
    ["emoji100e", "emoji100d", "the ", "👫👟👜🐗"],
    ["codepointse", "codepointsd", "A🙂", "U+0041 U+1F642"],
    ["urlforme", "urlformd", "a b+c", "a+b%2Bc"],
    ["bacone", "bacond", "HI", "AABBB ABAAA"],
    ["a1z26e", "a1z26d", "ABC XYZ", "1 2 3 / 24 25 26"],
    ["polybiuse", "polybiusd", "HELLO", "23 15 31 31 34"],
    ["tape", "tapd", "HI", ".. ... .. ...."],
    ["natoe", "natod", "HI", "Hotel India"],
    ["escapee", "escaped", "A🙂", "%41%ud83d%ude42"],
    ["htmldecimale", "unhtml", "A🙂", "&#65;&#128578;"],
  ])("matches the known %s vector and reverses it", (forward, reverse, plaintext, encoded) => {
    expect(transformText(forward, plaintext)).toBe(encoded);
    expect(transformText(reverse, encoded, "", "utf-8")).toBe(plaintext);
  });

  it("decodes the Z85 reference bytes without a text round trip", () => {
    expect(Array.from(readCodecBytes("z85d", "HelloWorld"))).toEqual([0x86, 0x4f, 0xd2, 0x6f, 0xb5, 0x59, 0xf7, 0x5b]);
    expect(transformText("z85d", transformText("z85e", "TEST🙂"))).toBe("TEST🙂");
    expect(() => transformText("z85e", "abc")).toThrow("codecInvalidZ85Bytes");
  });

  it("validates truncated, overflowing and malformed blocks", () => {
    expect(() => readCodecBytes("unoct", "400")).toThrow("codecInvalidOctal");
    expect(() => readCodecBytes("undec", "256")).toThrow("codecInvalidDecimal");
    expect(() => readCodecBytes("base45d", ":::")).toThrow("codecInvalidBase45");
    expect(() => readCodecBytes("ascii85d", "<~!~>")).toThrow("codecInvalidAscii85");
    expect(() => readCodecBytes("ascii85d", "<~uuuuu~>")).toThrow("codecInvalidAscii85");
    expect(() => readCodecBytes("base32hexd", "CPNMV===")).toThrow("codecInvalidBase32");
    expect(() => transformText("codepointsd", "U+D800")).toThrow("codecInvalidCodePoint");
    expect(() => transformText("bacond", "BBBBB")).toThrow("codecInvalidLetterCode");
    expect(() => readCodecBytes("uud", "begin 644 x\n#0V%T")).toThrow("codecInvalidLineArmor");
    expect(() => readCodecBytes("base91d", "A\\B")).toThrow("codecInvalidBase91");
  });

  it("keeps outer spaces when a Base45 symbol occupies an edge", () => {
    expect(transformText("base45e", "Q")).toBe(" 1");
    expect(transformText("base45d", " 1")).toBe("Q");
    expect(quickDecode(" 1").candidates).toContainEqual(expect.objectContaining({ value: "Q", steps: [{ method: "Base45" }] }));
  });

  it("round-trips line armor across the 45-byte line boundary and preserves null bytes", () => {
    const original = "🎉 Hello\n\0".repeat(9);
    const encoded = transformText("xxe", original);
    expect(encoded.split("\n").length).toBeGreaterThan(4);
    expect(transformText("xxd", encoded.replaceAll("\n", "\r\n"))).toBe(original);
  });

  it("uses sample transposition keys and retains code points across both directions", () => {
    for (const [forward, reverse] of [["railfencee", "railfenced"], ["scytalee", "scytaled"]]) {
      for (const key of ["2", "3", "5", "12"]) {
        const original = "Forensics 中文🙂⛵";
        expect(transformText(reverse, transformText(forward, original, key), key)).toBe(original);
      }
    }
    const original = "The secret message";
    const encrypted = transformText("railfencee", original, "3");
    expect(quickDecode(encrypted, "", { format: "railfence", value: "3" }).candidates[0]).toMatchObject({
      value: original, steps: [{ method: "Rail Fence", parameter: 3 }],
    });
  });

  it("decodes embedded zero-width bits and complete HTML entities in a worker-compatible engine", () => {
    const hidden = transformText("zwe", "Hello world");
    const carrier = "Start" + hidden.slice(0, 12) + "middle" + hidden.slice(12) + "end";
    expect(transformText("zwd", carrier)).toBe("Hello world");
    expect(quickDecode(carrier).candidates[0]).toMatchObject({ value: "Hello world", steps: [{ method: "Zero-width" }] });
    expect(transformText("unhtml", "&copy;&#x1f642;&NotEqualTilde;")).toBe("©🙂≂̸");
    expect(quickDecode("Hello&#32;world").candidates[0]).toMatchObject({ value: "Hello world", steps: [{ method: "HTML Entity" }] });
  });
});

describe("Unicode inspection", () => {
  it("reports exact locations for zero-width, Bidi and special spacing, including CRLF and emoji", () => {
    const input = "\ufeff🙂A\u200b\r\nB\u202e\u00a0A\ufffd\u{E0100}";
    const result = inspectCodecText(input);
    expect(result.counts).toEqual({ zeroWidth: 2, bidi: 1, spaces: 1, controls: 1, formatting: 1 });
    expect(readCharacterLocations(input, result, 0, 8)).toMatchObject([
      { code: "U+FEFF", line: 1, column: 1, offset: 0 },
      { code: "U+200B", line: 1, column: 4, offset: 4 },
      { code: "U+202E", line: 2, column: 2, offset: 8 },
      { code: "U+00A0", line: 2, column: 3, offset: 9 },
      { code: "U+FFFD", line: 2, column: 5, offset: 11 },
      { code: "U+E0100", line: 2, column: 6, offset: 12, units: 2 },
    ]);
    expect(result.frequency[0]).toEqual({ character: "A", code: "U+0041", count: 2 });
    expect(markCodecCharacters(input)).toBe("[U+FEFF]🙂A[U+200B]\r\nB[U+202E][U+00A0]A[U+FFFD][U+E0100]");
  });

  it("finds arbitrary and filtered pages through long gaps and CRLF block boundaries", () => {
    const prefix = "a".repeat(2047) + "\r\n";
    const gap = "🙂".repeat(20000);
    const input = prefix + "\u200b".repeat(150) + gap + "\u202e" + gap + "\u2066\u{E0100}";
    const report = inspectCodecText(input);
    expect(report.total).toBe(153);
    const rows = readCharacterLocations(input, report, 148, 8);
    expect(rows.map(row => row.code)).toEqual(["U+200B", "U+200B", "U+202E", "U+2066", "U+E0100"]);
    expect(rows.at(-1)).toMatchObject({ line: 2, column: 40153, units: 2, textareaOffset: input.length - 3 });
    expect(readCharacterLocations(input, report, 0, 8, "bidi")).toEqual(rows.slice(2, 4));
    expect(readCharacterLocations(input, report, 1, 1, "bidi")).toEqual(rows.slice(3, 4));
    expect(readCharacterLocations(input, report, report.total, 8)).toEqual([]);
    expect(readCharacterLocations(input, report, 0, 8, "spaces")).toEqual([]);
  });

  it("bounds index size even when every character matches", () => {
    const input = "\u0000".repeat(256 * 1024);
    const report = inspectCodecText(input);
    expect(report.total).toBe(input.length);
    expect(report.checkpoints.length).toBeLessThanOrEqual(128);
    expect(readCharacterLocations(input, report, 131071, 2).map(row => row.offset)).toEqual([131071, 131072]);
  });

  it("preserves file BOM on request", () => {
    const file = new Uint8Array([0xff, 0xfe, 65, 0]);
    expect(decodeTextWithBom(file)).toBe("A");
    expect(decodeTextWithBom(file, true)).toBe("\ufeffA");
  });
});

describe("workbench acceptance corpus", () => {
  it.each([
    ["YWJjZGVm", "abcdef"], ["4c 4f 47 2d 32 30 36", "LOG-206"], ["A&#38;B", "A&B"],
    ["U0dWc2JHOGdkMjl5YkdRPQ==", "Hello world"], ["57yW5Y+377ya6IuPQTcwMzI=", "编号：苏A7032"],
    ["SGVsbG8=", "Hello"], [btoa("TKT-08419"), "TKT-08419"],
    [btoa("2026-12-02 13:20:17 WARN retry=2"), "2026-12-02 13:20:17 WARN retry=2"],
    ["%E6%97%A5%E5%BF%97", "日志"], ["Xli wigvix qiwweki", "The secret message"]
  ])("chooses the expected plaintext for %s", (input, expected) => {
    const result = quickDecode(input);
    expect([result.decision, result.candidates[0]?.value]).toEqual(["decoded", expected]);
  });

  it("preserves readable input and abstains on weak evidence", () => {
    expect(quickDecode("hello world").decision).toBe("readable");
    expect(quickDecode("Rj7pQv9z").decision).toBe("uncertain");
  });
});
