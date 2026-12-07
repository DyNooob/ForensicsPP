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

import React from "react";
import { AButton, ASelect, InfoTable, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { YaraRuleDef, YaraRuleResult, YaraScanResult } from "../../models";
import { downloadJsonFile, downloadTextFile } from "../../utils/files";
import { YARA_OFFSET_LIMIT, yaraHitsToCsv } from "./analyzer";

const RULES_PER_PAGE = 20;
const OFFSETS_PER_PAGE = 25;
const hex = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
type RuleStatus = "all" | "matched" | "unmatched";
type RuleSourceRange = NonNullable<YaraRuleDef["sourceRange"]>;

function RuleMatches({ result, t, onSelect, onOpenSource }: {
  result: YaraRuleResult;
  t: Translation;
  onSelect?: (offset: number) => void;
  onOpenSource: (range: RuleSourceRange) => void;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [patternIndex, setPatternIndex] = React.useState(0);
  const [page, setPage] = React.useState(0);
  const patterns = result.hits.filter(hit => hit.count > 0);
  const hit = patterns[patternIndex];
  const first = page * OFFSETS_PER_PAGE;
  const total = patterns.reduce((sum, match) => sum + match.count, 0);
  const lowerBound = patterns.some(match => match.countIsLowerBound);
  const { rule } = result;
  const flags = [rule.isGlobal && t.yara_global_rule, rule.isPrivate && t.yara_private_rule].filter(Boolean);

  return <details className={`finding-item ${result.matched ? "warn" : "info"} binary-yara-rule`} onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>
      <strong>{result.rule.name}</strong>
      {patterns.length ? <span> · {t.yara_reported_hits} {total.toLocaleString()}{lowerBound && "+"}</span>
        : <span> · {result.matched ? t.rule_matched : t.yara_unmatched_rules}</span>}
    </summary>
    {expanded && <div className="binary-yara-detail">
      <InfoTable rows={[
        [t.tags, [...rule.tags, ...flags].join(" · ") || "—"],
        [t.yara_declared_patterns, String(rule.strings.length)]
      ]} />
      {rule.sourceRange && <AButton variant="outlined" onClick={() => {
        if (rule.sourceRange) onOpenSource(rule.sourceRange);
      }}>{t.yara_open_rule_source}</AButton>}
      {rule.condition && <div className="binary-yara-condition">
        <strong>{t.condition}</strong>
        <pre className="mono-block">{rule.condition}</pre>
      </div>}
      {rule.meta.length > 0 && <details>
        <summary>{t.yara_metadata} ({rule.meta.length})</summary>
        <ResponsiveDataTable headings={[t.name, t.httpHeaderValue]} rows={rule.meta.map(([name, value], index) => ({
          key: index, cells: [name, <code className="binary-yara-source-text">{value}</code>]
        }))} />
      </details>}
      {hit && <>
        {patterns.length > 1 && <ASelect aria-label={t.yara_pattern} value={patternIndex}
          options={patterns.map((item, value) => ({ value, label: `${item.id} · ${item.count}${item.countIsLowerBound ? "+" : ""}` }))}
          onChange={value => { setPatternIndex(Number(value)); setPage(0); }} />}
        <InfoTable rows={[
          [t.yara_pattern, hit.id],
          [t.yara_pattern_source, hit.id === "$" && hit.pattern === "$" ? t.yara_anonymous_source_ambiguous : hit.pattern],
          [t.yara_reported_hits, `${hit.count.toLocaleString()}${hit.countIsLowerBound ? "+" : ""}`],
          [t.yara_retained_offsets, String(hit.offsets.length)]
        ]} />
        <ResponsiveDataTable headings={[t.stringOffset, t.yara_match_bytes, t.regexContext]}
          rows={hit.matches.slice(first, first + OFFSETS_PER_PAGE).map(match => ({
            key: match.offset,
            cells: [
              onSelect
                ? <AButton variant="text" aria-label={`${t.hex_viewer} · ${hex(match.offset)}`} onClick={() => onSelect(match.offset)}>{hex(match.offset)}</AButton>
                : <code>{hex(match.offset)}</code>,
              String(match.length),
              match.context || "—"
            ]
          }))} />
        {hit.matches.length > OFFSETS_PER_PAGE && <div className="button-row compact-buttons binary-yara-pagination">
          <AButton variant="outlined" disabled={!page} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
          <span role="status">{first + 1}–{Math.min(hit.matches.length, first + OFFSETS_PER_PAGE)} / {hit.matches.length}</span>
          <AButton variant="outlined" disabled={first + OFFSETS_PER_PAGE >= hit.matches.length} onClick={() => setPage(page + 1)}>{t.next}</AButton>
        </div>}
      </>}
    </div>}
  </details>;
}

export function YaraResults({ result, t, onSelect, onOpenSource }: {
  result: YaraScanResult;
  t: Translation;
  onSelect?: (offset: number) => void;
  onOpenSource: (range: RuleSourceRange) => void;
}) {
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const [status, setStatus] = React.useState<RuleStatus>("matched");
  const matched = result.results.filter(item => item.matched);
  const needle = query.trim().toLowerCase();
  const visible = status === "all" ? result.results
    : status === "matched" ? matched : result.results.filter(item => !item.matched);
  const filtered = needle ? visible.filter(item =>
    [item.rule.name, ...item.rule.tags, ...item.rule.strings.map(pattern => pattern.id), ...item.hits.map(hit => hit.id)]
      .some(value => value.toLowerCase().includes(needle))
  ) : visible;
  const first = page * RULES_PER_PAGE;
  const coverage = result.coverage;
  const matchedHits = matched.flatMap(item => item.hits);
  const hitCount = matchedHits.reduce((sum, hit) => sum + hit.count, 0);
  const offsets = matchedHits.reduce((sum, hit) => sum + hit.offsets.length, 0);
  const lowerBound = matchedHits.some(hit => hit.countIsLowerBound);

  return <div className="binary-yara-results">
    <InfoTable rows={[
      [t.scope, `${coverage.scannedBytes.toLocaleString()} / ${coverage.sourceBytes.toLocaleString()} B`],
      [t.yara_scanned_range, coverage.scannedBytes ? `${hex(coverage.sampleOffset)}–${hex(coverage.sampleOffset + coverage.scannedBytes - 1)}` : "—"],
      [t.yaraRules, String(result.results.length)],
      [t.matched, String(matched.length)],
      [t.yara_reported_hits, `${hitCount.toLocaleString()}${lowerBound ? "+" : ""}`],
      [t.yara_retained_offsets, offsets.toLocaleString()]
    ]} />
    {coverage.countConditionsMayBeLimited && <p className="tool-storage-note">
      {t.yara_engine_match_budget.replace("{count}", coverage.engineMatchLimit.toLocaleString())}
    </p>}
    {offsets < hitCount && <p className="tool-storage-note">
      {t.yara_offset_budget.replace("{count}", String(YARA_OFFSET_LIMIT))}
    </p>}
    {result.warnings.length > 0 && <details>
      <summary>{t.yara_warnings} ({result.warnings.length})</summary>
      <ul>{result.warnings.map(warning => <li key={warning}>{warning}</li>)}</ul>
    </details>}
    <div className="button-row compact-buttons">
      {result.results.length > 0 && <>
        <ASelect aria-label={t.yara_rule_status} className="binary-yara-status-filter" value={status}
          options={[
            { value: "matched", label: t.all_matched_rules },
            { value: "unmatched", label: t.yara_unmatched_rules },
            { value: "all", label: t.yara_all_rules }
          ]} onChange={value => { setStatus(value as RuleStatus); setPage(0); }} />
        <input className="text-input" value={query} aria-label={t.yara_filter_rules} placeholder={t.yara_filter_rules}
          onChange={event => { setQuery(event.currentTarget.value); setPage(0); }} />
      </>}
      <AButton variant="outlined" onClick={() => downloadJsonFile("binary-yara.json", result)}>{t.exportJson}</AButton>
      {matchedHits.length > 0 && <AButton variant="outlined"
        onClick={() => downloadTextFile("binary-yara-hits.csv", yaraHitsToCsv(matched), "text/csv;charset=utf-8")}>{t.hits_csv}</AButton>}
    </div>
    {filtered.length ? <div className="finding-list">
      {filtered.slice(first, first + RULES_PER_PAGE).map(item => (
        <RuleMatches key={item.rule.namespace + ":" + item.rule.name} result={item} t={t} onSelect={onSelect} onOpenSource={onOpenSource} />
      ))}
    </div> : <div className="empty-state">{status === "matched" && !matched.length ? t.yara_no_rule_in_range : t.no_matching_entries}</div>}
    {filtered.length > RULES_PER_PAGE && <div className="button-row compact-buttons binary-yara-pagination">
      <AButton variant="outlined" disabled={!page} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
      <span role="status">{first + 1}–{Math.min(filtered.length, first + RULES_PER_PAGE)} / {filtered.length}</span>
      <AButton variant="outlined" disabled={first + RULES_PER_PAGE >= filtered.length} onClick={() => setPage(page + 1)}>{t.next}</AButton>
    </div>}
  </div>;
}
