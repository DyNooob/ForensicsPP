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

import { projectLinks } from "../../config/app";
import type { Translation } from "../../i18n";
import type { CaseNote, CaseReportMeta, CaseRiskLevel, CaseTimelineEvent } from "../../models";
import { formatBytes, limitReportText, markdownEscapeCell } from "../../utils/files";
import { sha256Bytes } from "../../utils/sha256";
import { timelineTimeBasisLabel } from "./timeline";

const reportLabelKeys = [
  "caseReporter", "duplicateDigests", "evidenceItems", "evidenceRegister", "indicatorsSection",
  "lastUpdated", "noNotes", "noteContentHash", "noteTitle", "parsedTimelineEvents", "reportIntegrity",
  "reportItems", "reportMeta", "reportNoIndicators", "reportSha256", "reportSummary", "riskCritical",
  "riskItems", "riskNormal", "riskReview", "sourceBytes", "sourceFile", "sourceFiles", "sourceRole",
  "timelineEvents", "timeline_search_excerpt", "timestamp", "tools", "uniqueTools",
  "timeline_basis_inferred", "timeline_basis_assumed_year", "timeline_basis_explicit",
  "timeline_basis_assumed", "timeline_basis_date_only",
] as const satisfies readonly (keyof Translation)[];

export type ReportLabels = Pick<Translation, typeof reportLabelKeys[number]>;

export function reportLabels(t: Translation): ReportLabels {
  return Object.fromEntries(reportLabelKeys.map(key => [key, t[key]])) as ReportLabels;
}

const noteDigests = new WeakMap<CaseNote, string>();
const noteRiskLevels = new WeakMap<CaseNote, CaseRiskLevel>();

function caseReportMetaRows(meta: CaseReportMeta) {
  return [
    ["Case", meta.caseName],
    ["Examiner", meta.examiner],
    ["Organization", meta.organization],
    ["Evidence ID", meta.evidenceId],
    ["Timezone", meta.timezone],
    ["Classification", meta.classification]
  ].filter(([, value]) => value.trim()) as Array<[string, string]>;
}

export function caseNoteDigest(note: CaseNote) {
  const existing = noteDigests.get(note);
  if (existing) return existing;
  const digest = sha256Bytes(new TextEncoder().encode(note.markdown || note.content));
  noteDigests.set(note, digest);
  return digest;
}

export function caseNoteRiskLevel(note: CaseNote): CaseRiskLevel {
  const existing = noteRiskLevels.get(note);
  if (existing) return existing;
  const pattern = /(confirmed malware|confirmed credential leak|已确认恶意|已确认泄露|zip slip|crc mismatch|hash mismatch|signature mismatch|extension\/header mismatch|policy fail|dkim[^.\n]{0,40}fail|dmarc[^.\n]{0,40}fail|spf[^.\n]{0,40}fail|需进一步复核|需要复核|认证失败记录)/i;
  const fields = new Set([note.title, note.tool, note.summary, note.content, note.markdown]);
  const level = Array.from(fields).some(value => value && pattern.test(value)) ? "review" : "normal";
  noteRiskLevels.set(note, level);
  return level;
}

export function caseRiskLabel(level: CaseRiskLevel, t: ReportLabels) {
  if (level === "critical") return t.riskCritical;
  if (level === "review") return t.riskReview;
  return t.riskNormal;
}

export function caseReportToolCount(notes: CaseNote[]) {
  return new Set(notes.map((note) => note.tool).filter(Boolean)).size;
}

export function caseReportSourceFiles(notes: CaseNote[]) {
  return notes.flatMap((note) => (note.evidenceFiles ?? []).map((file) => ({ file, note })));
}

function caseReportSourceBytes(notes: CaseNote[]) {
  return caseReportSourceFiles(notes).reduce((total, item) => total + item.file.size, 0);
}

function caseReportTimelineEventCount(notes: CaseNote[]) {
  return notes.reduce((total, note) => total + (note.timelineEvents?.length ?? 0), 0);
}

function caseReportDuplicateDigestCount(notes: CaseNote[]) {
  const seen = new Set<string>();
  let duplicates = 0;
  notes.forEach((note) => {
    const digest = caseNoteDigest(note);
    if (seen.has(digest)) duplicates += 1;
    else seen.add(digest);
  });
  return duplicates;
}

function caseReportEvidenceSetDigest(notes: CaseNote[]) {
  const manifest = notes.map((note, index) => ({
    index: index + 1,
    id: note.id,
    tool: note.tool,
    title: note.title,
    createdAt: note.createdAt,
    digest: caseNoteDigest(note),
    evidenceFiles: note.evidenceFiles ?? []
  }));
  return sha256Bytes(new TextEncoder().encode(JSON.stringify(manifest)));
}

export function caseReportSummaryCards(notes: CaseNote[], t: ReportLabels) {
  const reviewCount = notes.filter((note) => caseNoteRiskLevel(note) === "review").length;
  const duplicateCount = caseReportDuplicateDigestCount(notes);
  return [
    { label: t.evidenceItems, value: String(notes.length), detail: t.reportItems, tone: "normal" },
    { label: t.uniqueTools, value: String(caseReportToolCount(notes)), detail: t.tools, tone: "normal" },
    { label: t.sourceFiles, value: String(caseReportSourceFiles(notes).length), detail: formatBytes(caseReportSourceBytes(notes)), tone: "normal" },
    { label: t.timelineEvents, value: String(caseReportTimelineEventCount(notes)), detail: t.parsedTimelineEvents, tone: "normal" },
    { label: t.riskItems, value: String(reviewCount), detail: reviewCount ? t.riskReview : t.riskNormal, tone: reviewCount ? "review" : "normal" },
    { label: t.duplicateDigests, value: String(duplicateCount), detail: duplicateCount ? "Matching note content digests" : "No duplicate content digest", tone: duplicateCount ? "review" : "normal" }
  ];
}

export function caseReportIntegrityRows(notes: CaseNote[], meta: CaseReportMeta, reportSha256: string, t: ReportLabels): Array<[string, string]> {
  return [
    [t.evidenceItems, String(notes.length)],
    [t.uniqueTools, String(caseReportToolCount(notes))],
    [t.sourceFiles, String(caseReportSourceFiles(notes).length)],
    [t.sourceBytes, formatBytes(caseReportSourceBytes(notes))],
    [t.timelineEvents, String(caseReportTimelineEventCount(notes))],
    [t.duplicateDigests, String(caseReportDuplicateDigestCount(notes))],
    ["Evidence Set SHA256", caseReportEvidenceSetDigest(notes)],
    [t.reportSha256, reportSha256],
    ["Case", meta.caseName || "--"],
    ["Evidence ID", meta.evidenceId || "--"]
  ];
}

export type CaseReportTimelineEntry = {
  note: CaseNote;
  event?: CaseTimelineEvent;
  eventIndex: number;
  index: number;
  at: string;
  tool: string;
  title: string;
  detail: string;
  risk: CaseRiskLevel;
};

export function findTimelineEvidence(note: CaseNote, event: CaseTimelineEvent) {
  const matches = (note.evidenceFiles ?? []).filter(file => event.sourceId ? file.id === event.sourceId : file.name === event.source);
  return matches.length === 1 ? matches[0] : undefined;
}

export function caseReportTimelineEntries(notes: CaseNote[]) {
  return notes.flatMap<CaseReportTimelineEntry>((note, index) => [
    {
      note,
      eventIndex: -1,
      index: index + 1,
      at: note.createdAt,
      tool: note.tool,
      title: note.title,
      detail: "",
      risk: caseNoteRiskLevel(note)
    },
    ...(note.timelineEvents ?? []).map((event, eventIndex) => ({
      note,
      event,
      eventIndex,
      index: index + 1,
      at: event.iso,
      tool: note.tool,
      title: event.context || event.raw || event.iso,
      detail: `${event.format} · ${event.source} · ${event.line}`,
      risk: "normal" as const,
    }))
  ])
    .sort((a, b) => a.at.localeCompare(b.at));
}

export function caseReportTimelineRows(notes: CaseNote[], includeDigests = true) {
  return caseReportTimelineEntries(notes).map(({ note, event, eventIndex, ...row }) => ({
    ...row,
    digest: includeDigests ? (event
      ? sha256Bytes(new TextEncoder().encode(`${note.id}:${event.iso}:${event.raw}:${event.context}:${eventIndex}`))
      : caseNoteDigest(note)) : undefined,
  }));
}

function caseReportNoteTimelineRows(notes: CaseNote[]) {
  return notes
    .map((note, index) => ({
      index: index + 1,
      at: note.createdAt,
      tool: note.tool,
      title: note.title,
      risk: caseNoteRiskLevel(note),
      digest: caseNoteDigest(note)
    }))
    .sort((a, b) => a.at.localeCompare(b.at));
}

export function caseReportBundle(notes: CaseNote[], meta: CaseReportMeta, markdown: string, analysisResults: unknown[], generatedAt: string) {
  return {
    generatedAt,
    project: projectLinks.repo,
    meta,
    integrity: {
      evidenceItems: notes.length,
      uniqueTools: caseReportToolCount(notes),
      sourceFiles: caseReportSourceFiles(notes).length,
      sourceBytes: caseReportSourceBytes(notes),
      timelineEvents: caseReportTimelineEventCount(notes),
      duplicateDigests: caseReportDuplicateDigestCount(notes),
      evidenceSetSha256: caseReportEvidenceSetDigest(notes),
      reportSha256: sha256Bytes(new TextEncoder().encode(markdown))
    },
    timeline: caseReportTimelineRows(notes),
    evidenceFiles: caseReportSourceFiles(notes).map(({ file, note }) => ({ ...file, noteId: note.id, tool: note.tool, noteTitle: note.title })),
    analysisResults,
    notes: notes.map((note, index) => ({
      ...note,
      index: index + 1,
      riskLevel: caseNoteRiskLevel(note),
      contentSha256: caseNoteDigest(note),
      digest: caseNoteDigest(note)
    })),
    markdown
  };
}

export function caseNotesToCsv(notes: CaseNote[]) {
  const escape = (value: unknown) => {
    const text = String(value ?? "");
    return /[",\n\r]/.test(text) ? `"${text.replace(/"/g, "\"\"")}"` : text;
  };
  return [
    ["index", "id", "tool", "title", "note_level", "created_at", "route", "source_url", "summary", "content_sha256", "source_files", "source_sha256", "timeline_events"].join(","),
    ...notes.map((note, index) => [
      index + 1,
      note.id,
      note.tool,
      note.title,
      caseNoteRiskLevel(note),
      note.createdAt,
      note.route ?? "",
      note.sourceUrl ?? "",
      note.summary || note.content.slice(0, 500),
      caseNoteDigest(note),
      note.evidenceFiles?.length ?? 0,
      (note.evidenceFiles ?? []).map((file) => file.sha256).filter(Boolean).join(";"),
      note.timelineEvents?.length ?? 0
    ].map(escape).join(","))
  ].join("\n");
}

function timelineReportFields(event: CaseTimelineEvent, t: ReportLabels) {
  const context = (event.context || event.raw) + (event.contextTruncated ? " […]" : "");
  const excerpt = event.matchingContext;
  return {
    format: event.timeBasis ? `${event.format} · ${timelineTimeBasisLabel(event.timeBasis, t)}` : event.format,
    source: event.sourceId ? `${event.source} · ${event.sourceId}` : event.source,
    location: event.column == null ? String(event.line) : `${event.line}:${event.column}`,
    context: excerpt ? `${context}\n${t.timeline_search_excerpt.replace("{column}", String(excerpt.column))}\n${excerpt.text}` : context,
  };
}

export function buildReportMarkdown(notes: CaseNote[], t: ReportLabels, meta?: CaseReportMeta, generatedAt = new Date().toISOString()) {
  const metaRows = meta ? caseReportMetaRows(meta) : [];
  const riskCounts = notes.reduce<Record<CaseRiskLevel, number>>((counts, note) => {
    counts[caseNoteRiskLevel(note)] += 1;
    return counts;
  }, { critical: 0, review: 0, normal: 0 });
  return [
    "# Forensics++ Evidence Report",
    "",
    `- Generated: ${generatedAt}`,
    `- Project: ${projectLinks.repo}`,
    `- Notes: ${notes.length}`,
    `- Unique Tools: ${caseReportToolCount(notes)}`,
    `- Source Files: ${caseReportSourceFiles(notes).length}`,
    `- Source Bytes: ${formatBytes(caseReportSourceBytes(notes))}`,
    `- Parsed Timeline Events: ${caseReportTimelineEventCount(notes)}`,
    `- Notes: ${riskCounts.review}`,
    `- Evidence Set SHA256: ${caseReportEvidenceSetDigest(notes)}`,
    ...metaRows.map(([label, value]) => `- ${label}: ${value}`),
    "",
    ...(meta?.remarks.trim() ? ["## Examiner Remarks", "", meta.remarks.trim(), ""] : []),
    "## Report Summary",
    "",
    `- ${t.evidenceItems}: ${notes.length}`,
    `- ${t.uniqueTools}: ${caseReportToolCount(notes)}`,
    `- ${t.riskReview}: ${riskCounts.review}`,
    `- ${t.riskNormal}: ${riskCounts.normal}`,
    `- ${t.duplicateDigests}: ${caseReportDuplicateDigestCount(notes)}`,
    "",
    "## Evidence Item Index",
    "",
    notes.length
      ? [
          "| # | Check | Tool | Title | Added | Content SHA256 |",
          "| --- | --- | --- | --- | --- | --- |",
          ...notes.map((note, index) => {
            const digest = caseNoteDigest(note);
            return `| ${index + 1} | ${caseRiskLabel(caseNoteRiskLevel(note), t)} | ${markdownEscapeCell(note.tool)} | ${markdownEscapeCell(note.title)} | ${note.createdAt} | ${digest} |`;
          })
        ].join("\n")
      : "_No evidence items added._",
    "",
    "## Capture Timeline",
    "",
    notes.length
      ? [
          "| Added | Tool | Title | Check |",
          "| --- | --- | --- | --- |",
          ...caseReportNoteTimelineRows(notes).map((row) => `| ${row.at} | ${markdownEscapeCell(row.tool)} | ${markdownEscapeCell(row.title)} | ${caseRiskLabel(row.risk, t)} |`)
        ].join("\n")
      : "_No timeline items._",
    "",
    "## Parsed Timeline Events",
    "",
    caseReportTimelineEventCount(notes)
      ? [
          "| Time | Tool | Format | Source | Line | Context |",
          "| --- | --- | --- | --- | --- | --- |",
          ...notes.flatMap((note) => (note.timelineEvents ?? []).map((event) => {
            const fields = timelineReportFields(event, t);
            return `| ${event.iso} | ${markdownEscapeCell(note.tool)} | ${markdownEscapeCell(fields.format)} | ${markdownEscapeCell(fields.source)} | ${fields.location} | ${markdownEscapeCell(fields.context)} |`;
          }))
        ].join("\n")
      : "_No parsed timeline events were registered._",
    "",
    "## Evidence Register",
    "",
    caseReportSourceFiles(notes).length
      ? [
          "| File | Size | Type | SHA256 | Recorded by |",
          "| --- | --- | --- | --- | --- |",
          ...caseReportSourceFiles(notes).map(({ file, note }) => `| ${markdownEscapeCell(file.name)} | ${formatBytes(file.size)} | ${markdownEscapeCell(file.type || "--")} | ${file.sha256 || "--"} | ${markdownEscapeCell(note.tool)} |`)
        ].join("\n")
      : "_No source file was attached to a report item._",
    "",
    ...notes.flatMap((note, index) => [
      `## ${index + 1}. ${note.title}`,
      "",
      `- Tool: ${note.tool}`,
      `- Check: ${caseRiskLabel(caseNoteRiskLevel(note), t)}`,
      `- Added: ${note.createdAt}`,
      ...(note.route ? [`- Route: ${note.route}`] : []),
      ...(note.sourceUrl ? [`- Source URL: ${note.sourceUrl}`] : []),
      `- Content SHA256: ${caseNoteDigest(note)}`,
      ...(note.description ? [`- Tool Description: ${note.description}`] : []),
      ...(note.summary ? ["", "### Snapshot Summary", "", note.summary, ""] : []),
      "",
      note.markdown || ["```text", note.content, "```"].join("\n"),
      ""
    ]),
    "",
    ...reportIndicatorsAppendix(notes, t)
  ].join("\n");
}

function reportIndicatorsAppendix(notes: CaseNote[], t: ReportLabels): string[] {
  const seen = new Set<string>();
  const rows = notes
    .flatMap((note) => note.indicators ?? [])
    .filter((indicator) => {
      const key = `${indicator.type}|${indicator.normalized ?? indicator.value}`;
      if (seen.has(key)) return false;
      seen.add(key);
      return true;
    })
    .sort((a, b) => a.type.localeCompare(b.type) || a.value.localeCompare(b.value));
  return [
    `## ${t.indicatorsSection}`,
    "",
    rows.length
      ? [
          "| Type | Indicator | Source |",
          "| --- | --- | --- |",
          ...rows.map((indicator) => `| ${markdownEscapeCell(indicator.type)} | ${markdownEscapeCell(indicator.value)} | ${markdownEscapeCell(indicator.source ?? "--")} |`)
        ].join("\n")
      : `_${t.reportNoIndicators}_`,
    ""
  ];
}

function reportHtmlEscape(value: unknown) {
  return String(value ?? "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

function reportHtmlCell(value: unknown) {
  return `<td>${reportHtmlEscape(value == null || value === "" ? "--" : value)}</td>`;
}

export function buildReportHtml(notes: CaseNote[], t: ReportLabels, meta?: CaseReportMeta, language = "en", generatedAt = new Date().toISOString()) {
  const markdown = buildReportMarkdown(notes, t, meta, generatedAt);
  const reportSha256 = sha256Bytes(new TextEncoder().encode(markdown));
  const summaryCards = caseReportSummaryCards(notes, t);
  const integrityRows = caseReportIntegrityRows(notes, meta ?? {
    caseName: "",
    examiner: "",
    organization: "",
    evidenceId: "",
    timezone: "",
    classification: "",
    remarks: ""
  }, reportSha256, t);
  const metaRows = meta ? caseReportMetaRows(meta) : [];
  const timelineEvents = notes.flatMap((note) => (note.timelineEvents ?? []).map((event) => ({ note, event })));
  const sourceFiles = caseReportSourceFiles(notes);
  const noteSections = notes.map((note, index) => {
    const content = limitReportText(note.markdown || note.content, 100000);
    return `
      <article class="note">
        <div class="note-heading"><span class="note-index">${index + 1}</span><div><h3>${reportHtmlEscape(note.title)}</h3><p>${reportHtmlEscape(note.tool)} · ${reportHtmlEscape(note.createdAt)} · ${reportHtmlEscape(caseRiskLabel(caseNoteRiskLevel(note), t))}</p></div></div>
        <dl class="detail-list">
          <div><dt>${reportHtmlEscape(t.noteContentHash)}</dt><dd><code>${reportHtmlEscape(caseNoteDigest(note))}</code></dd></div>
          ${note.route ? `<div><dt>Route</dt><dd>${reportHtmlEscape(note.route)}</dd></div>` : ""}
          ${note.sourceUrl ? `<div><dt>Source URL</dt><dd>${reportHtmlEscape(note.sourceUrl)}</dd></div>` : ""}
        </dl>
        ${note.summary ? `<p class="summary">${reportHtmlEscape(note.summary)}</p>` : ""}
        <pre>${reportHtmlEscape(content)}</pre>
      </article>`;
  }).join("\n");
  const html = `<!doctype html>
<html lang="${language}">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>${reportHtmlEscape(meta?.caseName || t.caseReporter)} - Forensics++</title>
  <style>
    :root { color-scheme: light; font-family: Inter, -apple-system, BlinkMacSystemFont, "Segoe UI", sans-serif; color: #172033; background: #f4f6fa; }
    * { box-sizing: border-box; }
    body { margin: 0; padding: 32px 20px 64px; }
    main { width: min(1180px, 100%); margin: 0 auto; }
    header, section, article { background: #fff; border: 1px solid #d9e0eb; border-radius: 10px; box-shadow: 0 6px 24px rgba(28, 42, 66, .06); }
    header { padding: 28px 32px; border-top: 4px solid #4457a6; }
    h1 { margin: 0; font-size: 30px; letter-spacing: -.02em; }
    h2 { margin: 0 0 16px; font-size: 19px; }
    h3 { margin: 0; font-size: 16px; }
    p { color: #58677e; line-height: 1.6; }
    .eyebrow { color: #4457a6; font-size: 12px; font-weight: 700; letter-spacing: .08em; text-transform: uppercase; }
    .generated { margin: 8px 0 0; font-size: 13px; }
    section { margin-top: 18px; padding: 24px 28px; }
    .meta-grid, .metric-grid { display: grid; gap: 10px; }
    .meta-grid { grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); }
    .metric-grid { grid-template-columns: repeat(auto-fit, minmax(145px, 1fr)); }
    .meta-item, .metric { min-width: 0; padding: 12px 14px; background: #f7f9fc; border: 1px solid #e3e8f0; border-radius: 7px; }
    .meta-item span, .metric span { display: block; color: #6a7890; font-size: 12px; }
    .meta-item strong, .metric strong { display: block; margin-top: 5px; overflow-wrap: anywhere; }
    .metric strong { font-size: 21px; }
    .metric.review { border-color: #e0bd78; background: #fffaf0; }
    .table-wrap { overflow-x: auto; }
    table { width: 100%; border-collapse: collapse; font-size: 13px; }
    th, td { padding: 10px 12px; border-bottom: 1px solid #e6eaf1; text-align: left; vertical-align: top; overflow-wrap: anywhere; }
    th { color: #52627a; background: #f7f9fc; font-weight: 650; white-space: nowrap; }
    code { font-family: "SFMono-Regular", Consolas, monospace; font-size: 12px; overflow-wrap: anywhere; }
    .note { margin-top: 14px; padding: 22px 24px; box-shadow: none; }
    .note-heading { display: flex; gap: 12px; align-items: flex-start; }
    .note-heading p { margin: 4px 0 0; font-size: 12px; }
    .note-index { display: grid; width: 28px; height: 28px; place-items: center; flex: 0 0 auto; color: #fff; background: #4457a6; border-radius: 50%; font-weight: 700; }
    .detail-list { display: grid; gap: 6px; margin: 18px 0; }
    .detail-list div { display: grid; grid-template-columns: 130px 1fr; gap: 12px; }
    dt { color: #6a7890; font-size: 12px; }
    dd { margin: 0; overflow-wrap: anywhere; }
    .summary { margin: 12px 0; padding: 10px 12px; background: #f7f9fc; border-left: 3px solid #4457a6; }
    pre { margin: 14px 0 0; padding: 14px; overflow: auto; color: #26344a; background: #f7f9fc; border: 1px solid #e3e8f0; border-radius: 6px; font: 12px/1.6 "SFMono-Regular", Consolas, monospace; white-space: pre-wrap; overflow-wrap: anywhere; }
    .muted { color: #6a7890; }
    footer { padding: 20px 4px; color: #6a7890; font-size: 12px; text-align: center; }
    @media screen { .note { content-visibility: auto; contain-intrinsic-size: auto 320px; } }
    @media (max-width: 640px) { body { padding: 16px 10px 36px; } header, section { padding: 20px 16px; } h1 { font-size: 24px; } .detail-list div { grid-template-columns: 1fr; gap: 3px; } }
    @media print { body { padding: 0; background: #fff; } header, section, article { box-shadow: none; break-inside: avoid; } section { margin-top: 12px; } }
  </style>
</head>
<body>
  <main>
    <header><div class="eyebrow">Forensics++</div><h1>${reportHtmlEscape(meta?.caseName || t.caseReporter)}</h1><p class="generated">${reportHtmlEscape(t.lastUpdated)}: ${reportHtmlEscape(generatedAt)} · ${reportHtmlEscape(projectLinks.repo)}</p></header>
    ${metaRows.length ? `<section><h2>${reportHtmlEscape(t.reportMeta)}</h2><div class="meta-grid">${metaRows.map(([label, value]) => `<div class="meta-item"><span>${reportHtmlEscape(label)}</span><strong>${reportHtmlEscape(value)}</strong></div>`).join("")}</div>${meta?.remarks.trim() ? `<p>${reportHtmlEscape(meta.remarks)}</p>` : ""}</section>` : ""}
    <section><h2>${reportHtmlEscape(t.reportSummary)}</h2><div class="metric-grid">${summaryCards.map((card) => `<div class="metric ${card.tone === "review" ? "review" : ""}"><span>${reportHtmlEscape(card.label)}</span><strong>${reportHtmlEscape(card.value)}</strong><span>${reportHtmlEscape(card.detail)}</span></div>`).join("")}</div></section>
    <section><h2>${reportHtmlEscape(t.reportIntegrity)}</h2><div class="table-wrap"><table><tbody>${integrityRows.map(([label, value]) => `<tr><th>${reportHtmlEscape(label)}</th>${reportHtmlCell(value)}</tr>`).join("")}</tbody></table></div></section>
    <section><h2>${reportHtmlEscape(t.reportItems)}</h2>${notes.length ? `<div class="table-wrap"><table><thead><tr><th>#</th><th>${reportHtmlEscape(t.sourceRole)}</th><th>${reportHtmlEscape(t.noteTitle)}</th><th>${reportHtmlEscape(t.lastUpdated)}</th><th>${reportHtmlEscape(t.noteContentHash)}</th></tr></thead><tbody>${notes.map((note, index) => `<tr>${reportHtmlCell(index + 1)}${reportHtmlCell(note.tool)}${reportHtmlCell(note.title)}${reportHtmlCell(note.createdAt)}${reportHtmlCell(caseNoteDigest(note))}</tr>`).join("")}</tbody></table></div>` : `<p class="muted">${reportHtmlEscape(t.noNotes)}</p>`}</section>
    ${timelineEvents.length ? `<section><h2>${reportHtmlEscape(t.parsedTimelineEvents)}</h2><div class="table-wrap"><table><thead><tr><th>${reportHtmlEscape(t.timestamp)}</th><th>${reportHtmlEscape(t.sourceRole)}</th><th>Format</th><th>Source</th><th>Line</th><th>Context</th></tr></thead><tbody>${timelineEvents.map(({ note, event }) => {
      const fields = timelineReportFields(event, t);
      return `<tr>${reportHtmlCell(event.iso)}${reportHtmlCell(note.tool)}${reportHtmlCell(fields.format)}${reportHtmlCell(fields.source)}${reportHtmlCell(fields.location)}${reportHtmlCell(fields.context)}</tr>`;
    }).join("")}</tbody></table></div></section>` : ""}
    ${sourceFiles.length ? `<section><h2>${reportHtmlEscape(t.evidenceRegister)}</h2><div class="table-wrap"><table><thead><tr><th>${reportHtmlEscape(t.sourceFile)}</th><th>${reportHtmlEscape(t.sourceBytes)}</th><th>Type</th><th>SHA256</th><th>${reportHtmlEscape(t.sourceRole)}</th></tr></thead><tbody>${sourceFiles.map(({ file, note }) => `<tr>${reportHtmlCell(file.name)}${reportHtmlCell(formatBytes(file.size))}${reportHtmlCell(file.type)}${reportHtmlCell(file.sha256)}${reportHtmlCell(note.tool)}</tr>`).join("")}</tbody></table></div></section>` : ""}
    <section><h2>${reportHtmlEscape(t.reportItems)}</h2>${noteSections || `<p class="muted">${reportHtmlEscape(t.noNotes)}</p>`}</section>
    <footer>${reportHtmlEscape(projectLinks.repo)} · ${reportHtmlEscape(t.reportSha256)}: ${reportHtmlEscape(reportSha256)}</footer>
  </main>
</body>
</html>`;
  return html;
}
