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
import { TIMELINE_EVENT_LIMIT } from "../timestamp/analyzer";
import type { TimestampWorkerRequest, TimestampWorkerResult } from "../timestamp/timestamp.worker";

export const MAX_TIMELINE_TEXT_BYTES = 32 * 1024 * 1024;

export type TimelineSource = {
  id?: string;
  name: string;
  content: string | File;
  size: number;
  lastModified: number;
};

type SourceOutcome = { source: TimelineSource; matches: number } | { source: TimelineSource; error: string };

const compareTime = (first: TimelineEvent, second: TimelineEvent) => (first.epochMs ?? 0) - (second.epochMs ?? 0);

export async function analyzeTimelineSources(
  sources: TimelineSource[],
  parse: (request: TimestampWorkerRequest) => Promise<TimestampWorkerResult>,
  signal: AbortSignal
) {
  const outcomes: SourceOutcome[] = [];
  const events: TimelineEvent[] = [];
  let total = 0;
  for (const source of sources) {
    signal.throwIfAborted();
    try {
      if (typeof source.content === "string" && source.size > MAX_TIMELINE_TEXT_BYTES) {
        throw new RangeError("TIMELINE_TEXT_TOO_LARGE");
      }
      const result = await parse({ source: source.content, name: source.name, sourceId: source.id, limit: TIMELINE_EVENT_LIMIT });
      signal.throwIfAborted();
      outcomes.push({ source, matches: result.total });
      total += result.total;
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
  return { outcomes, events: events.sort(compareTime), total };
}

export type TimelineAnalysis = Awaited<ReturnType<typeof analyzeTimelineSources>>;

export function timelineJson(source: string, events: TimelineEvent[], analysis: TimelineAnalysis) {
  return JSON.stringify({
    source,
    sources: analysis.outcomes.map((outcome) => {
      const { id, name, size, lastModified } = outcome.source;
      return { ...(id ? { id } : {}), name, size, lastModified,
        ...("error" in outcome ? { error: outcome.error } : { matches: outcome.matches }) };
    }),
    exportedAt: new Date().toISOString(),
    truncated: analysis.total > analysis.events.length,
    totalMatches: analysis.total,
    retainedEvents: analysis.events.length,
    events
  }, null, 2);
}
