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

import type { TimelineEvent } from "../../models";
import { TIMELINE_EVENT_LIMIT, type TimelineEventOrder, type TimestampBatchRange } from "../timestamp/analyzer";
import type { AssumedTimeZone } from "../timestamp/civilTime";
import type { TimestampWorkerRequest, TimestampWorkerResult } from "../timestamp/timestamp.worker";

export const MAX_TIMELINE_TEXT_BYTES = 32 * 1024 * 1024;
export const TIMELINE_PASTED_SOURCE = "timeline-pasted-text";

export type TimelineSource = {
  id?: string;
  name: string;
  content: string | File;
  size: number;
  lastModified: number;
  assumedZone?: AssumedTimeZone;
  syslogYear?: number;
};

export type TimelineFilters = { query?: string; format?: string; source?: string };

type SourceMetadata = Omit<TimelineSource, "content">;
type SourceOutcome = { source: SourceMetadata; matches: number; matchedInRange: number; matchedFilters: number;
  unresolvedSyslog: TimestampWorkerResult["unresolvedSyslog"] }
  | { source: SourceMetadata; error: string };

const compareTime = (first: TimelineEvent, second: TimelineEvent) => (first.epochMs ?? 0) - (second.epochMs ?? 0);

export function timelineUtcDayRange(epochMs: number): TimestampBatchRange | null {
  const day = 24 * 60 * 60 * 1_000;
  const from = Math.floor(epochMs / day) * day;
  const until = from + day;
  return Number.isFinite(new Date(from).getTime()) && Number.isFinite(new Date(until).getTime()) ? { from, until } : null;
}

export async function analyzeTimelineSources(
  sources: TimelineSource[],
  parse: (request: TimestampWorkerRequest) => Promise<TimestampWorkerResult>,
  signal: AbortSignal,
  range?: TimestampBatchRange,
  filters?: TimelineFilters,
  order: TimelineEventOrder = "time",
) {
  const outcomes: SourceOutcome[] = [];
  const events: TimelineEvent[] = [];
  const formats = new Set<string>();
  const filtered = Boolean(filters?.query?.trim() || filters?.format || filters?.source);
  let total = 0;
  let inRangeTotal = 0;
  let matchingTotal = 0;
  let first = Infinity;
  let last = -Infinity;
  for (const { content, ...source } of sources) {
    signal.throwIfAborted();
    try {
      if (typeof content === "string" && source.size > MAX_TIMELINE_TEXT_BYTES) {
        throw new RangeError("TIMELINE_TEXT_TOO_LARGE");
      }
      const includeMatches = !filters?.source || filters.source === (source.id ?? TIMELINE_PASTED_SOURCE);
      const limit = order === "line" ? TIMELINE_EVENT_LIMIT - events.length : TIMELINE_EVENT_LIMIT;
      const result = await parse({ source: content, name: source.name, sourceId: source.id, limit,
        options: { assumedZone: source.assumedZone, syslogYear: source.syslogYear, range, query: filters?.query, format: filters?.format, includeMatches, order } });
      signal.throwIfAborted();
      const matchedInRange = range ? result.inRangeTotal : result.total;
      const matchedFilters = range || filtered ? result.matchingTotal : result.total;
      outcomes.push({ source, matches: result.total, matchedInRange, matchedFilters, unresolvedSyslog: result.unresolvedSyslog });
      total += result.total;
      inRangeTotal += matchedInRange;
      matchingTotal += matchedFilters;
      for (const format of result.formats) formats.add(format);
      if (result.bounds) {
        first = Math.min(first, result.bounds.first);
        last = Math.max(last, result.bounds.last);
      }
      events.push(...result.events);
      if (events.length > TIMELINE_EVENT_LIMIT) {
        events.sort(compareTime);
        events.length = TIMELINE_EVENT_LIMIT;
      }
    } catch (error) {
      signal.throwIfAborted();
      outcomes.push({ source, error: error instanceof Error ? error.message : String(error) });
    }
  }
  if (order === "time") events.sort(compareTime);
  return { outcomes, events, total, inRangeTotal, matchingTotal, range, filters, filtered, order,
    formats: Array.from(formats).sort(), bounds: first <= last ? { first, last } : null };
}

export type TimelineAnalysis = Awaited<ReturnType<typeof analyzeTimelineSources>>;

export function timelineJson(source: string, events: TimelineEvent[], analysis: TimelineAnalysis) {
  const { range, filters, filtered } = analysis;
  const truncated = analysis.matchingTotal > analysis.events.length;
  return JSON.stringify({
    source,
    sources: analysis.outcomes.map((outcome) => {
      const { id, name, size, lastModified, assumedZone, syslogYear } = outcome.source;
      return { ...(id ? { id } : {}), name, size, lastModified,
        ...(assumedZone ? { assumedZone } : {}),
        ...(syslogYear !== undefined ? { syslogYear } : {}),
        ...("error" in outcome ? { error: outcome.error } : { matches: outcome.matches,
          ...(range ? { matchedInRange: outcome.matchedInRange } : {}),
          ...(filtered ? { matchedFilters: outcome.matchedFilters } : {}),
          ...(outcome.unresolvedSyslog.missingYear || outcome.unresolvedSyslog.invalidTime
            ? { unresolvedSyslog: outcome.unresolvedSyslog } : {}) }) };
    }),
    exportedAt: new Date().toISOString(),
    truncated,
    ...(truncated ? { retentionOrder: analysis.order } : {}),
    totalMatches: analysis.total,
    ...(range ? {
      utcRange: { fromInclusive: range.from == null ? null : new Date(range.from).toISOString(),
        untilExclusive: range.until == null ? null : new Date(range.until).toISOString() },
      matchedInRange: analysis.inRangeTotal,
    } : {}),
    ...(filtered ? { filters, matchedFilters: analysis.matchingTotal } : {}),
    retainedEvents: analysis.events.length,
    events
  }, null, 2);
}
