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
import { ResultPositionJump } from "../../components/PageJump";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { IocRecord } from "../../models";
import { copyText } from "../../utils/clipboard";
import { beforeSurrogatePair } from "../../utils/textEncoding";
import { runWorkerTask } from "../../utils/workerTask";
import type { IocOccurrenceRequest } from "../../workers/ioc.worker";

const PREVIEW_CHARS = 4_000;

function readSourceLine(text: string, ranges: Uint32Array, line: number) {
  let first = 0;
  let last = ranges.length / 3;
  while (first < last) {
    const middle = Math.floor((first + last) / 2) * 3;
    const number = ranges[middle];
    if (number === line) return text.slice(ranges[middle + 1], ranges[middle + 2]);
    if (number < line) first = middle / 3 + 1;
    else last = middle / 3;
  }
  return "";
}

export function IocSourceOccurrences({ record, text, source, ranges, active, t }: {
  record: IocRecord;
  text: string;
  source: string;
  ranges: Uint32Array;
  active: boolean;
  t: Translation;
}) {
  const [lineIndex, setLineIndex] = React.useState(0);
  const [matchIndex, setMatchIndex] = React.useState(0);
  const [result, setResult] = React.useState<{ line: string; offsets: Uint32Array | null }>();
  const viewport = React.useRef<HTMLPreElement>(null);
  const number = record.lines[lineIndex];
  const line = React.useMemo(() => readSourceLine(text, ranges, number), [text, ranges, number]);
  const current = result?.line === line ? result : undefined;
  const offsets = current?.offsets;
  const count = (offsets?.length ?? 0) / 2;
  const start = offsets?.[matchIndex * 2] ?? 0;
  const end = offsets?.[matchIndex * 2 + 1] ?? 0;
  const excerptStart = beforeSurrogatePair(line, Math.min(Math.max(0, start - 120), Math.max(0, line.length - PREVIEW_CHARS)));
  const excerptEnd = beforeSurrogatePair(line, Math.min(line.length, excerptStart + PREVIEW_CHARS));
  const markEnd = Math.min(end, excerptEnd);

  React.useEffect(() => {
    if (!active || !line || current) return;
    const controller = new AbortController();
    void runWorkerTask<IocOccurrenceRequest, Uint32Array>({
      createWorker: () => new Worker(new URL("../../workers/ioc.worker.ts", import.meta.url), { type: "module" }),
      request: { action: "occurrences", line, indicatorType: record.type, normalized: record.normalized },
      signal: controller.signal, timeoutMs: 30_000,
    }).then(offsets => {
      if (!controller.signal.aborted) setResult({ line, offsets });
    }, () => {
      if (!controller.signal.aborted) setResult({ line, offsets: null });
    });
    return () => controller.abort();
  }, [active, current, line, record.normalized, record.type]);

  React.useLayoutEffect(() => {
    const scroller = viewport.current;
    const mark = scroller?.querySelector("mark");
    if (active && scroller && mark) scroller.scrollTop += mark.getBoundingClientRect().top - scroller.getBoundingClientRect().top - scroller.clientHeight / 3;
  }, [active, current, number, matchIndex]);

  const changeLine = (position: number) => {
    setLineIndex(position);
    setMatchIndex(0);
  };
  return <div className="ioc-source-occurrences">
    {record.lines.length > 1 && <div className="ioc-source-navigation" role="group" aria-label={t.iocMatchingLines}>
      <div className="button-row compact-buttons">
        <AButton variant="text" disabled={lineIndex === 0} onClick={() => changeLine(lineIndex - 1)}>{t.iocPreviousLine}</AButton>
        <AButton variant="text" disabled={lineIndex + 1 === record.lines.length} onClick={() => changeLine(lineIndex + 1)}>{t.iocNextLine}</AButton>
      </div>
      <ResultPositionJump className="ioc-source-line-jump" position={lineIndex} count={record.lines.length} scope={record}
        label={t.iocMatchingLineNumber} action={t.iocJumpPosition} range={t.iocPositionRange} onJump={changeLine} />
    </div>}
    {count > 1 && <div className="ioc-source-navigation" role="group" aria-label={t.iocMatchesInLine}>
      <div className="button-row compact-buttons">
        <AButton variant="text" disabled={matchIndex === 0} onClick={() => setMatchIndex(matchIndex - 1)}>{t.previous_match}</AButton>
        <AButton variant="text" disabled={matchIndex + 1 === count} onClick={() => setMatchIndex(matchIndex + 1)}>{t.next_match}</AButton>
      </div>
      <ResultPositionJump className="ioc-source-match-jump" position={matchIndex} count={count} scope={offsets}
        label={t.iocMatchNumber} action={t.iocJumpPosition} range={t.iocPositionRange} onJump={setMatchIndex} />
    </div>}
    {line && !current ? <p className="status-note" role="status">{t.iocReadingSourceLine}</p>
      : count === 0 ? <div>
        <p className="analysis-text-warn" role="alert">{t.iocSourceLineUnavailable}</p>
        {current?.offsets === null && <AButton variant="text" onClick={() => setResult(undefined)}>{t.retryLocalFile}</AButton>}
      </div>
        : <>
          <p className="status-note ioc-source-location" role="status">{source} · {t.timestampSourcePosition
            .replace("{line}", String(number)).replace("{column}", String(start + 1))}</p>
          {(excerptStart > 0 || excerptEnd < line.length) && <p className="status-note">{t.originalLineRange
            .replace("{from}", (excerptStart + 1).toLocaleString()).replace("{until}", excerptEnd.toLocaleString())
            .replace("{total}", line.length.toLocaleString())}</p>}
          <div className="button-row compact-buttons">
            <AButton variant="outlined" onClick={() => void copyText(line.slice(start, end))}>{t.iocCopyOriginalOccurrence}</AButton>
            <AButton variant="text" onClick={() => void copyText(line)}>{t.copyOriginalLine}</AButton>
          </div>
          <pre ref={viewport} className="structured-full-value ioc-original-line" tabIndex={0} aria-label={t.iocOriginalLine}>
            {line.slice(excerptStart, start)}<mark>{line.slice(start, markEnd)}</mark>{line.slice(markEnd, excerptEnd)}
          </pre>
        </>}
  </div>;
}
