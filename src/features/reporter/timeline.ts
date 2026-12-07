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

import type { Translation } from "../../i18n";
import type { CaseTimelineEvent, TimelineEvent, TimelineTimeBasis } from "../../models";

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

export function timelineTimeBasisLabel(basis: TimelineTimeBasis, t: Pick<Translation,
  "timeline_basis_inferred" | "timeline_basis_assumed_year" | "timeline_basis_explicit" |
  "timeline_basis_assumed" | "timeline_basis_date_only">) {
  if (basis.kind === "inferred") {
    return t.timeline_basis_inferred.replace("{count}", String(basis.alternatives));
  }
  const { zone, offsetMinutes } = basis;
  const absolute = Math.abs(offsetMinutes);
  const hours = String(Math.floor(absolute / 60)).padStart(2, "0");
  const minutes = String(absolute % 60).padStart(2, "0");
  const offset = `UTC${offsetMinutes < 0 ? "-" : "+"}${hours}:${minutes}`;
  const label = zone === "UTC" ? zone : /^[+-]/.test(zone) ? `UTC${zone}` : `${zone} (${offset})`;
  if (basis.kind === "assumed" && basis.assumedYear !== undefined) {
    return t.timeline_basis_assumed_year.replace("{year}", String(basis.assumedYear)).replace("{zone}", label);
  }
  const template = basis.kind === "explicit" ? t.timeline_basis_explicit
    : basis.kind === "assumed" ? t.timeline_basis_assumed : t.timeline_basis_date_only;
  return template.replace("{zone}", label);
}

export function rememberTimelineEvents(target: object | null | undefined, events: TimelineEvent[]) {
  if (!target) return;
  timelineRegistry.set(target, events.map(({ iso, local, raw, format, line, column, source, sourceId, context, contextTruncated, matchingContext, epochMs, timeBasis }) => ({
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
    ...(matchingContext ? { matchingContext } : {}),
    ...(timeBasis ? { timeBasis } : {}),
    ...(epochMs == null ? {} : { epochMs })
  })));
}

export function rememberedTimelineEvents(target: object | null | undefined) {
  return target ? timelineRegistry.get(target) ?? [] : [];
}
