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

import type { CaseTimelineEvent, TimelineEvent } from "../../models";

const timelineRegistry = new WeakMap<object, CaseTimelineEvent[]>();

export function timelineBounds(events: TimelineEvent[]) {
  let first: TimelineEvent | undefined;
  let last: TimelineEvent | undefined;
  let earliest = Infinity;
  let latest = -Infinity;
  for (const event of events) {
    const time = event.epochMs;
    if (time == null || !Number.isFinite(time)) continue;
    if (time < earliest) {
      earliest = time;
      first = event;
    }
    if (time >= latest) {
      latest = time;
      last = event;
    }
  }
  return {
    first: first ?? events[0],
    last: last ?? events[events.length - 1]
  };
}

export function rememberTimelineEvents(target: object | null | undefined, events: TimelineEvent[]) {
  if (!target) return;
  timelineRegistry.set(target, events.map(({ iso, local, raw, format, line, column, source, sourceId, context, contextTruncated, epochMs }) => ({
    iso,
    local,
    raw,
    format,
    line,
    ...(column == null ? {} : { column }),
    source,
    ...(sourceId ? { sourceId } : {}),
    context,
    ...(contextTruncated ? { contextTruncated } : {}),
    ...(epochMs == null ? {} : { epochMs })
  })));
}

export function rememberedTimelineEvents(target: object | null | undefined) {
  return target ? timelineRegistry.get(target) ?? [] : [];
}
