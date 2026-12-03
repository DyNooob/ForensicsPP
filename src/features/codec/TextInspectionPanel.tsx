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
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { readCharacterLocations, type CharacterKind, type CharacterOccurrence, type CodecTextInspection } from "./textInspection";

const LOCATIONS_PER_PAGE = 8;

export function TextInspectionPanel({ t, input, result, onSelect, onMark, onClose }: {
  t: Translation;
  input: string;
  result: CodecTextInspection;
  onSelect: (occurrence: CharacterOccurrence) => void;
  onMark: () => void;
  onClose: () => void;
}) {
  const [page, setPage] = React.useState(0);
  const [filter, setFilter] = React.useState<CharacterKind>();
  const [jump, setJump] = React.useState("");
  const [selectedOffset, setSelectedOffset] = React.useState<number>();
  const total = filter ? result.counts[filter] : result.total;
  const first = page * LOCATIONS_PER_PAGE;
  const rows = React.useMemo(() => readCharacterLocations(input, result, first, LOCATIONS_PER_PAGE, filter), [input, result, first, filter]);
  const last = React.useMemo(() => total > LOCATIONS_PER_PAGE ? readCharacterLocations(input, result, total - 1, 1, filter)[0] : undefined, [input, result, total, filter]);
  const ordinal = Number(jump);
  const canJump = /^\d+$/.test(jump) && Number.isSafeInteger(ordinal) && ordinal >= 1 && ordinal <= total;

  const chooseFilter = (next?: CharacterKind) => {
    setFilter(next);
    setPage(0);
    setJump("");
    setSelectedOffset(undefined);
  };
  const locate = (index: number, occurrence: CharacterOccurrence) => {
    setPage(Math.floor(index / LOCATIONS_PER_PAGE));
    setSelectedOffset(occurrence.offset);
    onSelect(occurrence);
  };
  const labels: Record<CharacterKind, string> = {
    zeroWidth: t.codecZeroWidth,
    bidi: t.codecInspectBidi,
    spaces: t.codecInspectSpaces,
    controls: t.codecInspectControls,
    formatting: t.codecInspectFormatting,
  };
  const stats = t.codecInspectStats.replace("{points}", String(result.points)).replace("{bytes}", String(result.bytes)).replace("{lines}", String(result.lines));
  return (
    <section className="codec-inspection" aria-label={t.codecInspect}>
      <div className="codec-inspection-header">
        <div><strong>{t.codecInspect}</strong><p>{stats}</p></div>
        <div className="codec-candidate-actions">
          {result.total > 0 && <AButton variant="outlined" size="small" onClick={onMark}>{t.codecMarkCharacters}</AButton>}
          <AButton variant="text" size="small" onClick={onClose}>{t.close}</AButton>
        </div>
      </div>
      {result.total ? <>
        <div className="codec-inspection-filters" role="group" aria-label={t.codecInspectFilter}>
          <AButton size="small" variant={filter === undefined ? "filled" : "outlined"} aria-pressed={filter === undefined}
            onClick={() => chooseFilter()}>{t.all} {result.total}</AButton>
          {(Object.keys(labels) as CharacterKind[]).filter(kind => result.counts[kind] > 0).map(kind => (
            <AButton key={kind} size="small" variant={filter === kind ? "filled" : "outlined"} aria-pressed={filter === kind}
              onClick={() => chooseFilter(kind)}>{labels[kind]} {result.counts[kind]}</AButton>
          ))}
        </div>
        <div className="codec-inspection-status" role="status">
          {t.codecInspectRange.replace("{start}", String(first + 1)).replace("{end}", String(first + rows.length)).replace("{total}", String(total))}
        </div>
        {last && <div className="codec-candidate-actions">
          <AButton className="codec-inspection-last" variant="outlined" size="small" onClick={() => locate(total - 1, last)}>
            {t.codecInspectLast} · {last.code} · {t.codecInspectPosition.replace("{line}", String(last.line)).replace("{column}", String(last.column))}
          </AButton>
        </div>}
        <ul className="codec-inspection-locations" role="list">
          {rows.map((occurrence, index) => (
            <li key={occurrence.offset}>
              <AButton variant="outlined" aria-current={occurrence.offset === selectedOffset ? "location" : undefined}
                onClick={() => locate(first + index, occurrence)}>
                <span className="codec-location-number">#{first + index + 1}</span>
                <code>{occurrence.code}</code>
                <span>{occurrence.name ?? labels[occurrence.kind]}</span>
                <small>{t.codecInspectPosition.replace("{line}", String(occurrence.line)).replace("{column}", String(occurrence.column))}</small>
              </AButton>
            </li>
          ))}
        </ul>
        {total > LOCATIONS_PER_PAGE && (
          <div className="codec-inspection-navigation">
            <form onSubmit={event => {
              event.preventDefault();
              if (!canJump) return;
              const row = readCharacterLocations(input, result, ordinal - 1, 1, filter)[0];
              if (row) locate(ordinal - 1, row);
            }}>
              <label>{t.codecInspectOrdinal}
                <input className="text-input" type="text" inputMode="numeric" value={jump}
                  placeholder={`1–${total}`} onChange={event => setJump(event.currentTarget.value)} />
              </label>
              <AButton variant="outlined" size="small" htmlType="submit" disabled={!canJump}>{t.codecInspectGo}</AButton>
            </form>
            <div className="codec-candidate-actions">
              <AButton variant="outlined" size="small" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
              <AButton variant="outlined" size="small" disabled={first + LOCATIONS_PER_PAGE >= total} onClick={() => setPage(page + 1)}>{t.next}</AButton>
            </div>
          </div>
        )}
      </> : <div className="empty-state" role="status">{t.codecInspectNone}</div>}
      {result.frequency.length > 0 && (
        <details className="codec-extra-controls">
          <summary>{t.codecInspectFrequency}</summary>
          <ul className="codec-inspection-counts">
            {result.frequency.map(({ character, code, count }) => (
              <li key={code}><code><bdi>{character}</bdi></code> <small>{code}</small> <strong>{count}</strong></li>
            ))}
          </ul>
        </details>
      )}
    </section>
  );
}
