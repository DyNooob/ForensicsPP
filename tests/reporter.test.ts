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

import { File } from "node:buffer";
import { createHash } from "node:crypto";
import { describe, expect, it } from "vitest";
import { buildReportHtml, buildReportMarkdown, caseNoteRiskLevel } from "../src/features/reporter/CaseReporter";
import { caseReportTimelineEntries, caseReportTimelineRows, findTimelineEvidence } from "../src/features/reporter/reportDocument";
import { rememberedTimelineEvents, rememberTimelineEvents, timelineBounds } from "../src/features/reporter/timeline";
import { normalizeCaseBundle, recoverStoredCaseNotes } from "../src/features/reporter/importer";
import { selectEvidenceVerificationFiles, verifyEvidenceRegister } from "../src/features/reporter/verification";
import { copy } from "../src/i18n";
import { fingerprintEvidenceFiles } from "../src/features/reporter/evidence";
import { evidenceIdForFile } from "../src/core/evidence/identity";
import type { CaseNote } from "../src/models";
import { envelopeReportMarkdown, type AnalysisEnvelope } from "../src/features/analysis/result";

describe("report evidence registration", () => {
  it("links a timeline event by evidence identity while keeping the exported timeline shape and digest", () => {
    const first = { name: "sample.log", id: "evid:first", size: 1, type: "text/plain" };
    const second = { ...first, id: "evid:second", size: 2 };
    const event = { iso: "2025-01-01T00:00:00.000Z", local: "", raw: "original", format: "ISO", line: 2,
      source: first.name, sourceId: second.id, context: "Recorded event" };
    const note: CaseNote = { id: "report-item", title: "Sample", tool: "Timeline", content: "Sample report",
      createdAt: "2025-02-01T00:00:00.000Z", timelineEvents: [event], evidenceFiles: [first, second] };
    expect(findTimelineEvidence(note, event)).toBe(second);
    expect(findTimelineEvidence(note, { ...event, sourceId: undefined })).toBeUndefined();
    expect(findTimelineEvidence({ ...note, evidenceFiles: [first] }, event)).toBeUndefined();
    expect(findTimelineEvidence({ ...note, evidenceFiles: [first] }, { ...event, sourceId: undefined })).toBe(first);
    expect(caseReportTimelineEntries([note]).map(({ note, eventIndex }) => [note.id, eventIndex])).toEqual([[note.id, 0], [note.id, -1]]);
    const [exported] = caseReportTimelineRows([note]);
    expect(exported).toEqual({ index: 1, at: event.iso, tool: note.tool, title: event.context,
      detail: "ISO · sample.log · 2", risk: "normal",
      digest: createHash("sha256").update(`${note.id}:${event.iso}:${event.raw}:${event.context}:0`).digest("hex") });
  });

  it("does not promote ordinary evidence text to a review item", () => {
    const note = {
      id: "note-risk-normal",
      tool: "邮件解析",
      title: "邮件内容",
      content: "The message mentions a password and a token, but contains no failed check.",
      createdAt: "2026-07-14T10:00:00.000Z"
    } satisfies Parameters<typeof caseNoteRiskLevel>[0];

    expect(caseNoteRiskLevel(note)).toBe("normal");
    expect(caseNoteRiskLevel({ ...note, content: "DKIM=fail; DMARC=fail" })).toBe("review");
  });

  it("fingerprints separate acquisitions with identical metadata and deduplicates repeated references", async () => {
    const first = new File([new TextEncoder().encode("evidence")], "sample.bin", { type: "application/octet-stream", lastModified: 1_700_000_000_000 });
    const second = new File([new TextEncoder().encode("EVIDENCE")], "sample.bin", { type: "application/octet-stream", lastModified: 1_700_000_000_000 });

    const records = await fingerprintEvidenceFiles([first, first, second]);

    expect(records.map((record) => record.id)).toEqual([evidenceIdForFile(first), evidenceIdForFile(second)]);
    expect(records[0].id).not.toBe(records[1].id);
    expect(records[0]).toMatchObject({
      name: "sample.bin",
      size: 8,
      type: "application/octet-stream",
      lastModified: "2023-11-14T22:13:20.000Z"
    });
    expect(records.map((record) => record.sha256)).toEqual(
      ["evidence", "EVIDENCE"].map((value) => createHash("sha256").update(value).digest("hex"))
    );
  });

  it("stops fingerprinting when the report flow is cancelled", async () => {
    const file = new File([new TextEncoder().encode("evidence")], "sample.bin");
    const controller = new AbortController();
    controller.abort();

    await expect(fingerprintEvidenceFiles([file], { signal: controller.signal }))
      .rejects.toMatchObject({ name: "AbortError" });
  });

  it("puts source file metadata into the report register", () => {
    const markdown = buildReportMarkdown([
      {
        id: "note-1",
        tool: "文件哈希计算",
        title: "文件哈希计算 · 2026-07-14",
        content: "SHA-256 result",
        evidenceFiles: [{ name: "sample.bin", size: 8, type: "application/octet-stream", sha256: "a".repeat(64) }],
        createdAt: "2026-07-14T10:00:00.000Z"
      }
    ], copy.zh);

    expect(markdown).toContain("## Evidence Register");
    expect(markdown).toContain("sample.bin");
    expect(markdown).toContain("a".repeat(64));
  });

  it("builds a self-contained HTML report and escapes evidence text", () => {
    const html = buildReportHtml([{
      id: "note-html",
      tool: "HTML 工具",
      title: "<script>not code</script>",
      content: "<img src=x onerror=alert(1)>\nEvidence content",
      summary: "<b>summary</b>",
      createdAt: "2026-07-14T10:00:00.000Z"
    }], copy.zh, { caseName: "Case <001>", examiner: "Analyst", organization: "", evidenceId: "", timezone: "UTC", classification: "", remarks: "" });

    expect(html).toContain("<!doctype html>");
    expect(html).toContain("<style>");
    expect(html).toContain("&lt;script&gt;not code&lt;/script&gt;");
    expect(html).not.toContain("<script>not code</script>");
    expect(html).not.toContain("<img src=x onerror=alert(1)>");
    expect(html).toContain("Evidence content");
  });

  it("keeps parsed timeline events attached to the report item", () => {
    const target = {};
    rememberTimelineEvents(target, [{
      id: "event-1",
      iso: "2026-07-14T10:20:30.000Z",
      local: "2026/7/14 18:20:30",
      raw: "1720952430",
      format: "Unix seconds",
      line: 4,
      column: 7,
      source: "auth.log",
      sourceId: "evid:06fb8002-29cf-46e0-9f24-3bd5c017d04d",
      context: "user login from 192.0.2.10",
      contextTruncated: true,
      matchingContext: { text: "remote keyword", column: 6_201 },
      timeBasis: { kind: "assumed", zone: "+08:00", offsetMinutes: 480 },
      epochMs: 1_752_503_230_000
    }]);

    expect(rememberedTimelineEvents(target)).toEqual([expect.objectContaining({
      iso: "2026-07-14T10:20:30.000Z",
      source: "auth.log",
      sourceId: "evid:06fb8002-29cf-46e0-9f24-3bd5c017d04d",
      column: 7,
      context: "user login from 192.0.2.10",
      contextTruncated: true,
      matchingContext: { text: "remote keyword", column: 6_201 },
      timeBasis: { kind: "assumed", zone: "+08:00", offsetMinutes: 480 },
    })]);

    const markdown = buildReportMarkdown([{
      id: "note-2",
      tool: "时间线构建",
      title: "时间线构建 · 2026-07-14",
      content: "user login from 192.0.2.10",
      timelineEvents: rememberedTimelineEvents(target),
      createdAt: "2026-07-14T10:21:00.000Z"
    }], copy.zh);

    expect(markdown).toContain("## Parsed Timeline Events");
    expect(markdown).toContain("按 UTC+08:00 解释");
    expect(markdown).toContain("auth.log · evid:06fb8002-29cf-46e0-9f24-3bd5c017d04d | 4:7 | user login from 192.0.2.10 […]");
    expect(markdown).toContain("关键词附近摘录，起于原行第 6201 列。");
    expect(markdown).toContain("remote keyword");
  });

  it("calculates timeline bounds by event time rather than source order", () => {
    const late = { id: "late", iso: "2026-07-14T12:00:00.000Z", local: "", raw: "", format: "", line: 1, source: "a.log", context: "", epochMs: 2_000 };
    const early = { id: "early", iso: "2026-07-14T08:00:00.000Z", local: "", raw: "", format: "", line: 2, source: "b.log", context: "", epochMs: 1_000 };
    const bounds = timelineBounds([late, early]);

    expect(bounds.first?.id).toBe("early");
    expect(bounds.last?.id).toBe("late");
  });

  it("validates and restores an exported bundle without trusting derived fields", () => {
    const bundle = normalizeCaseBundle({
      meta: { caseName: "Case 001", examiner: "Analyst", remarks: "Review" },
      integrity: { evidenceSetSha256: "not-used-for-import" },
      notes: [{
        id: "note-1",
        tool: "时间线构建",
        title: "Timeline snapshot",
        content: "login event",
        createdAt: "2026-07-14T10:00:00.000Z",
        evidenceFiles: [{ name: "auth.log", size: 12, type: "text/plain", sha256: "b".repeat(64) }],
        timelineEvents: [{
          iso: "2026-07-14T09:59:00.000Z",
          local: "2026/7/14 17:59:00",
          raw: "1752487140",
          format: "Unix seconds",
          line: 3,
          column: 15,
          source: "auth.log",
          sourceId: "evid:06fb8002-29cf-46e0-9f24-3bd5c017d04d",
          context: "login event",
          contextTruncated: true,
          matchingContext: { text: "trace token", column: 5_000 },
          timeBasis: { kind: "explicit", zone: "UTC", offsetMinutes: 0 },
        }, {
          iso: "2025-01-02T00:05:00.000Z",
          format: "Syslog (RFC 3164)",
          timeBasis: { kind: "assumed", zone: "+08:00", offsetMinutes: 480, assumedYear: 2025 },
        }],
        digest: "ignored"
      }]
    });

    expect(bundle.meta.caseName).toBe("Case 001");
    expect(bundle.notes).toHaveLength(1);
    expect(bundle.notes[0].evidenceFiles?.[0].sha256).toBe("b".repeat(64));
    expect(bundle.notes[0].timelineEvents?.[0]).toMatchObject({
      context: "login event", contextTruncated: true, column: 15,
      sourceId: "evid:06fb8002-29cf-46e0-9f24-3bd5c017d04d",
      matchingContext: { text: "trace token", column: 5_000 },
      timeBasis: { kind: "explicit", zone: "UTC", offsetMinutes: 0 },
    });
    expect(bundle.notes[0]).not.toHaveProperty("digest");
    expect(bundle.notes[0].timelineEvents?.[1].timeBasis).toEqual({
      kind: "assumed", zone: "+08:00", offsetMinutes: 480, assumedYear: 2025,
    });
    expect(buildReportMarkdown(bundle.notes, copy.zh)).toContain("按 2025 年、UTC+08:00 解释");
  });

  it("rejects a non-bundle JSON value", () => {
    expect(() => normalizeCaseBundle({ notes: [{ id: "only-id" }] })).toThrow("no content");
    expect(() => normalizeCaseBundle({})).toThrow("Bundle JSON");
  });

  it("recovers legacy notes beside a damaged record without discarding valid provenance", () => {
    const bad = { id: "broken", content: "no timestamp" };
    const evidence = { name: "logs/a.log", size: 14, type: "text/plain", sha256: "a".repeat(64) };
    const coverage = { status: "partial", bytesProcessed: 10, totalBytes: 14 };
    const legacy = {
      id: "old", tool: "Timeline", createdAt: "2026-12-01T00:00:00.000Z", markdown: "legacy body",
      evidenceFiles: [null, evidence], coverage, indicators: [{ type: "label", value: "local", source: { invalid: true } }],
    };
    const empty = { ...legacy, id: "empty", title: "", content: "", markdown: "" };
    const recovered = recoverStoredCaseNotes([bad, legacy, empty]);
    expect(recovered.unreadable).toEqual([bad]);
    expect(recovered.notes[0]).toMatchObject({ title: "Timeline", content: "legacy body", evidenceFiles: [evidence], coverage });
    expect(recovered.notes[0].indicators).toEqual([{ type: "label", value: "local" }]);
    expect(normalizeCaseBundle({ notes: [empty] }).notes[0]).toMatchObject({ title: "", content: "" });
    expect(() => buildReportMarkdown(recovered.notes, copy.en)).not.toThrow();
  });

  it("reports the actual note content digest after importing an outdated digest field", () => {
    const note: CaseNote = {
      id: "n1", tool: "SQLite", title: "Result", content: "new text",
      createdAt: "2026-12-01T00:00:00.000Z", contentSha256: "e".repeat(64),
    };
    const expected = createHash("sha256").update(note.content).digest("hex");
    const markdown = buildReportMarkdown([note], copy.en);
    expect(markdown).toContain(`Content SHA256: ${expected}`);
    expect(markdown).not.toContain(note.contentSha256);
  });

  it("verifies registered source files by name, size, and SHA-256", () => {
    const registered = [
      { name: "case/evidence.bin", size: 4, type: "application/octet-stream", sha256: "a".repeat(64) },
      { name: "notes.txt", size: 5, type: "text/plain", sha256: "b".repeat(64) }
    ];
    const result = verifyEvidenceRegister(registered, [
      { name: "evidence.bin", size: 4, type: "application/octet-stream", sha256: "a".repeat(64) },
      { name: "notes.txt", size: 5, type: "text/plain", sha256: "c".repeat(64) },
      { name: "extra.bin", size: 1, type: "application/octet-stream", sha256: "d".repeat(64) }
    ]);

    expect(result.matchedCount).toBe(1);
    expect(result.mismatchCount).toBe(1);
    expect(result.unregisteredCount).toBe(1);
    expect(result.rows.map((row) => row.status)).toEqual(["match", "mismatch"]);
  });

  it("reserves SHA-256 matches for same-name and same-size evidence before assigning weaker rows", () => {
    const unverified = { name: "report.bin", size: 4, type: "application/octet-stream" };
    const first = { ...unverified, name: "one/report.bin", sha256: "a".repeat(64) };
    const second = { ...unverified, name: "Two/REPORT.bin", sha256: "B".repeat(64) };
    const uploadA = { ...unverified, sha256: first.sha256 };
    const uploadB = { ...unverified, sha256: second.sha256.toLowerCase() };
    const result = verifyEvidenceRegister([unverified, first, second], [uploadB, uploadA]);
    expect(result.rows.map((row) => row.status)).toEqual(["missing", "match", "match"]);
    expect(result.rows.map((row) => row.uploaded)).toEqual([undefined, uploadA, uploadB]);
    expect(result.unregisteredCount).toBe(0);
  });

  it("keeps same-name acquisitions paired to their exact directory when their contents are swapped", () => {
    const file = new File(["abcd"], "evidence.bin");
    const first = { name: "capture\\a\\evidence.bin", size: file.size, type: file.type, id: evidenceIdForFile(file), sha256: "a".repeat(64) };
    const second = { ...first, name: "capture/b/evidence.bin", id: evidenceIdForFile(new File(["efgh"], file.name)), sha256: "b".repeat(64) };
    const uploadA = { name: "capture/a/evidence.bin", size: 4, type: "", sha256: second.sha256 };
    const uploadB = { ...uploadA, name: second.name, sha256: first.sha256 };
    const other = { ...uploadA, name: "capture/A/evidence.bin", sha256: first.sha256 };
    const result = verifyEvidenceRegister([first, second, { ...first }], [uploadB, other, uploadA]);
    expect(result.rows.map((row) => row.status)).toEqual(["mismatch", "mismatch", "mismatch"]);
    expect(result.rows.map((row) => row.uploaded)).toEqual([uploadA, uploadB, uploadA]);
    expect(result.unregisteredCount).toBe(1);
    expect(verifyEvidenceRegister([first], [other]).rows[0].status).toBe("missing");
  });

  it("reserves an exact path for its registered acquisition before pairing a legacy basename", () => {
    const legacy = { name: "evidence.bin", size: 4, type: "", sha256: "a".repeat(64) };
    const registered = { ...legacy, name: "capture/a/evidence.bin" };
    const upload = { ...registered, sha256: "b".repeat(64) };
    const result = verifyEvidenceRegister([legacy, registered], [upload, legacy]);
    expect(result.rows.map((row) => row.status)).toEqual(["match", "mismatch"]);
    expect(result.rows.map((row) => row.uploaded)).toEqual([legacy, upload]);
    expect(verifyEvidenceRegister([legacy], [registered]).rows[0].status).toBe("match");
  });

  it("selects only uploads that can participate in verification and counts distinct File objects", () => {
    const record = { name: "capture/a/evidence.bin", size: 4, type: "" };
    const selectedFile = (name: string, path: string) => {
      const file = new File(["abcd"], name);
      Object.defineProperty(file, "webkitRelativePath", { value: path });
      return file;
    };
    const correct = selectedFile("evidence.bin", record.name);
    const wrongDirectory = selectedFile("evidence.bin", "capture/extra/evidence.bin");
    const wrongCase = selectedFile("evidence.bin", "capture/A/evidence.bin");
    const loose = selectedFile("EVIDENCE.BIN", "");
    const legacy = selectedFile("legacy.bin", "capture/a/legacy.bin");
    const extra = selectedFile("extra.bin", "");
    const selected = [wrongDirectory, wrongCase, correct, loose, loose, legacy, extra];
    expect(selectEvidenceVerificationFiles([record, { ...record, name: "legacy.bin" }], selected))
      .toEqual({ files: [correct, loose, legacy], unregisteredCount: 3 });
    expect(selectEvidenceVerificationFiles([{ ...record, name: loose.name }], [correct, wrongDirectory, wrongCase]))
      .toEqual({ files: [correct, wrongDirectory, wrongCase], unregisteredCount: 0 });
  });

  it("preserves whitespace in imported evidence paths and excludes invalid byte counts", () => {
    const file = { name: " capture/evidence.bin ", size: 0, type: "" };
    const evidenceFiles = [
      file, { ...file, name: " " }, { ...file, size: 4.5 }, { ...file, size: Number.MAX_SAFE_INTEGER + 1 }
    ];
    const note = { id: "imported", tool: "Timeline", title: "Evidence", content: "Imported", createdAt: "2026-12-01T00:00:00.000Z", evidenceFiles };
    expect(normalizeCaseBundle({ notes: [note] }).notes[0].evidenceFiles).toEqual([file]);
  });

  it("verifies repeated references to the same acquisition while counting extra copies separately", () => {
    const file = new File(["abcd"], "evidence.bin");
    const registered = { name: file.name, size: file.size, type: file.type, id: evidenceIdForFile(file), sha256: "a".repeat(64) };
    const uploaded = { name: file.name, size: file.size, type: file.type, sha256: "a".repeat(64) };
    const result = verifyEvidenceRegister([registered, { ...registered }], [uploaded, { ...uploaded }]);
    expect(result.rows.map((row) => row.status)).toEqual(["match", "match"]);
    expect(result.unregisteredCount).toBe(1);
    const distinct = { ...registered, id: evidenceIdForFile(new File(["abcd"], file.name)) };
    expect(verifyEvidenceRegister([registered, distinct], [uploaded, { ...uploaded }]).matchedCount).toBe(2);
  });

  it("reports differing byte counts and leaves metadata-only comparisons unverified when sizes agree", () => {
    const file = { name: "evidence.bin", size: 4, type: "application/octet-stream" };
    expect(verifyEvidenceRegister([file], [{ ...file, size: 5 }]).rows[0].status).toBe("mismatch");
    expect(verifyEvidenceRegister([file], [file]).rows[0].status).toBe("unverified");
    const invalid = { ...file, sha256: "not-a-hash" };
    expect(verifyEvidenceRegister([invalid], [invalid]).rows[0].status).toBe("unverified");
  });
});

describe("report structured findings and IOC appendix (D)", () => {
  const t = copy.zh;

  const sampleEnvelope: AnalysisEnvelope = {
    schemaVersion: "1",
    id: "email/run1",
    analyzer: { id: "email", version: "1.0.0" },
    source: [],
    run: { startedAt: "2026-07-14T10:00:00.000Z", completedAt: "2026-07-14T10:00:01.000Z" },
    summary: { title: "邮件分析", text: "SPF/ DKIM 校验结果" },
    findings: [{ level: "warn", code: "email.spf_fail", title: "SPF 校验失败", detail: "domain example.com" }],
    indicators: [{ type: "domain", value: "evil.example", source: "Received" }],
    artifacts: [{ id: "a1", label: "attachment", kind: "email-attachment", offset: 16, size: 2048 }],
    timeline: [],
    limitations: [{ code: "email.truncated", detail: "邮件被截断" }],
    data: {}
  };

  it("envelopeReportMarkdown renders findings/artifacts/limitations as tables", () => {
    const md = envelopeReportMarkdown(sampleEnvelope, t);
    expect(md).toContain("| Level | Code | Finding | Detail |");
    expect(md).toContain("email.spf_fail");
    expect(md).toContain("| Label | Kind | Offset | Size |");
    expect(md).toContain("0x10");
    expect(md).toContain("| Code | Detail |");
    expect(md).toContain("email.truncated");
  });

  it("report appends an IOC section from note.indicators and passes through the envelope markdown", () => {
    const note: CaseNote = {
      id: "n1",
      tool: "邮件解析",
      title: "邮件分析",
      content: "fallback text",
      createdAt: "2026-07-14T10:00:00.000Z",
      markdown: envelopeReportMarkdown(sampleEnvelope, t),
      indicators: sampleEnvelope.indicators,
      findings: sampleEnvelope.findings
    };
    const md = buildReportMarkdown([note], t);
    expect(md).toContain("| Level | Code | Finding | Detail |");
    expect(md).toContain(`## ${t.indicatorsSection}`);
    expect(md).toContain("evil.example");
  });

  it("deduplicates indicators across notes by type + value", () => {
    const base = { id: "x", tool: "t", title: "s", content: "c", createdAt: "2026-07-14T10:00:00.000Z" } as const;
    const notes: CaseNote[] = [
      { ...base, id: "a", indicators: [{ type: "ipv4", value: "1.2.3.4" }] },
      { ...base, id: "b", indicators: [{ type: "ipv4", value: "1.2.3.4" }] },
      { ...base, id: "c", indicators: [{ type: "ipv4", value: "5.6.7.8" }] }
    ];
    const md = buildReportMarkdown(notes, t);
    expect(md.split("1.2.3.4").length - 1).toBe(1);
    expect(md.split("5.6.7.8").length - 1).toBe(1);
  });
});
