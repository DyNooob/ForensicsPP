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
import { base32Decode, base32Encode, parseEmail } from "../src/features/email/workbench";
import { indexEmailRawHeaders } from "../src/features/email/rawHeaders";
import { limitEmailHtmlPreview, MAX_EMAIL_HTML_PREVIEW_CHARS } from "../src/tools/EmailTool";

describe("email encoding helpers", () => {
  it("round-trips UTF-8 through Base32", () => {
    const value = "Forensics++ 邮件";
    expect(base32Decode(base32Encode(value))).toBe(value);
  });
});

describe("EML parsing", () => {
  it("maps repeated decoded fields to their original bytes with folding and exact line endings", async () => {
    const first = "X-Trace: =?UTF-8?Q?first?=\r\n\tcontinuation\r\n";
    const second = "x-trace: =?UTF-8?Q?second?=\n";
    const source = Buffer.from("Subject: résumé\r\n" + first + second + "\r\nX-Trace: body text\r\n");
    const parsed = await parseEmail(source);
    expect(parsed.headers.slice(1)).toEqual([["X-Trace", "first continuation"], ["x-trace", "second"]]);
    expect(parsed.rawHeaderSpans?.map(({ start, end }) => source.subarray(start, end).toString())).toEqual([
      "Subject: résumé\r\n", first, second,
    ]);
    expect(indexEmailRawHeaders(source, [...parsed.headers].reverse())).toBeNull();
    expect(indexEmailRawHeaders(source.subarray(0, source.indexOf("\r\nX-Trace: body")), parsed.headers, source.byteLength)).toBeNull();
  });

  it("keeps oversized HTML previews bounded", () => {
    const oversized = "x".repeat(MAX_EMAIL_HTML_PREVIEW_CHARS + 100);
    expect(limitEmailHtmlPreview(oversized)).toHaveLength(MAX_EMAIL_HTML_PREVIEW_CHARS);
  });

  it("extracts identity, authentication and Received hops", async () => {
    const raw = [
      "From: Forensics++ Alerts <alerts@example.org>",
      "To: analyst@example.net",
      "Subject: Synthetic triage fixture",
      "Date: Sun, 12 Jul 2026 10:00:00 +0800",
      "Message-ID: <fixture@example.org>",
      "Received: from sender.example.org (sender.example.org [203.0.113.8]) by mx.example.net; Sun, 12 Jul 2026 10:00:01 +0800",
      "Authentication-Results: mx.example.net; spf=pass smtp.mailfrom=example.org; dkim=pass header.d=example.org; dmarc=pass header.from=example.org",
      "DKIM-Signature: v=1; a=rsa-sha256; d=example.org; s=mail; bh=fixture; b=fixture",
      "MIME-Version: 1.0",
      "Content-Type: text/plain; charset=utf-8",
      "",
      "Synthetic body for local parser verification."
    ].join("\r\n");

    const parsed = await parseEmail(raw);
    const summary = Object.fromEntries(parsed.rows);
    expect(summary.From).toContain("alerts@example.org");
    expect(summary.To).toContain("analyst@example.net");
    expect(summary.Subject).toBe("Synthetic triage fixture");
    expect(parsed.receivedHops).toHaveLength(1);
    expect(parsed.authAssessments.map((row) => [row.mechanism, row.result])).toEqual(expect.arrayContaining([
      ["SPF", "pass"],
      ["DKIM", "pass"],
      ["DMARC", "pass"]
    ]));
  });

  it("keeps text and HTML bodies and decodes attachments", async () => {
    const raw = [
      "From: sender@example.org",
      "To: analyst@example.net",
      "Subject: =?UTF-8?B?5rWL6K+V6YKu5Lu2?=",
      "MIME-Version: 1.0",
      'Content-Type: multipart/mixed; boundary="outer"',
      "",
      "--outer",
      'Content-Type: multipart/alternative; boundary="body"',
      "",
      "--body",
      "Content-Type: text/plain; charset=utf-8",
      "Content-Transfer-Encoding: base64",
      "",
      "5pys5Zyw5paH5pys5q2j5paH",
      "--body",
      "Content-Type: text/html; charset=utf-8",
      "Content-Transfer-Encoding: quoted-printable",
      "",
      "<html><body><strong>HTML body</strong></body></html>",
      "--body--",
      "--outer",
      'Content-Type: image/png; name="fixture.png"',
      'Content-Disposition: attachment; filename="fixture.png"',
      "Content-Transfer-Encoding: base64",
      "",
      "iVBORw0KGgo=",
      "--outer--"
    ].join("\r\n");

    const parsed = await parseEmail(raw);

    expect(Object.fromEntries(parsed.rows).Subject).toBe("测试邮件");
    expect(parsed.bodyText).toContain("本地文本正文");
    expect(parsed.bodyHtml).toContain("<strong>HTML body</strong>");
    expect(parsed.attachments).toHaveLength(1);
    expect(parsed.attachments[0]).toMatchObject({ filename: "fixture.png", contentType: "image/png", signature: "PNG image" });
    expect(Array.from(parsed.attachments[0].content.slice(0, 8))).toEqual([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  });

  it("preserves the charset and binary attachment bytes of a file-backed EML", async () => {
    const header = Buffer.from([
      "From: sender@example.org",
      "MIME-Version: 1.0",
      "Content-Type: multipart/mixed; boundary=review",
      "",
      "--review",
      "Content-Type: text/plain; charset=iso-8859-1",
      "Content-Transfer-Encoding: 8bit",
      "",
      "  caf",
    ].join("\r\n"), "ascii");
    const attachment = Buffer.from([
      "", "--review", "Content-Type: multipart/mixed;", ' boundary="inner-boundary"', "",
      "--inner-boundary", "Content-Type: application/octet-stream", "Content-Disposition: attachment; filename=sample.bin",
      "Content-Transfer-Encoding:", " Binary", "", "",
    ].join("\r\n"), "ascii");
    const payload = Buffer.from([0, 0x80, 0xff, 0xe9, 13, 10, 0x41, 13, 10]);
    const raw = Buffer.concat([header, Buffer.from([0xe9]), attachment, payload,
      Buffer.from("\r\n--inner-boundary--\r\n--review--\r\n", "ascii")]);
    const parsed = await parseEmail(raw);
    expect(parsed.rawSize).toBe(raw.byteLength);
    expect(parsed.bodyText).toContain("  café");
    expect(parsed.attachments[0].content).toEqual(new Uint8Array(payload));
  });

  it("reports the original top-level binary transfer encoding and keeps a final line break in the payload", async () => {
    const raw = Buffer.concat([Buffer.from([
      "MIME-Version: 1.0", "Content-Type: application/octet-stream",
      "Content-Disposition: attachment; filename=file.bin", "Content-Transfer-Encoding: BINARY", "", "",
    ].join("\r\n")), Buffer.from([0, 0xff, 13, 10])]);
    const parsed = await parseEmail(raw);
    expect(parsed.headers).toContainEqual(["Content-Transfer-Encoding", "BINARY"]);
    const encoding = parsed.rawHeaderSpans?.at(-1);
    expect(encoding && raw.subarray(encoding.start, encoding.end).toString()).toBe("Content-Transfer-Encoding: BINARY\r\n");
    expect([...parsed.attachments[0].content]).toEqual([0, 0xff, 13, 10]);
  });
});
