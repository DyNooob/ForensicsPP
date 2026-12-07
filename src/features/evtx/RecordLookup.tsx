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
import { PagedResults } from "../../components/PageJump";
import { AButton, ATextField, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import { findEvtxRecordIndices, parseEvtxRecordNumber, type EvtxEvent } from "./analyzer";

const PAGE_SIZE = 50;

export function EvtxRecordLookup({ events, sourceLabel, onOpen, t }: {
  events: readonly EvtxEvent[];
  sourceLabel: (event: EvtxEvent) => string;
  onOpen: (index: number, trigger: HTMLButtonElement) => void;
  t: Translation;
}) {
  const [draft, setDraft] = React.useState("");
  const [invalid, setInvalid] = React.useState(false);
  const [lookup, setLookup] = React.useState<{ events: readonly EvtxEvent[]; matches: number[] }>();
  const [page, setPage] = React.useState(0);
  const hintId = React.useId();
  const errorId = React.useId();
  const matches = lookup?.events === events ? lookup.matches : undefined;
  const from = page * PAGE_SIZE;

  return <details className="evtx-record-lookup">
    <summary>{t.evtxFindRecord}</summary>
    <p className="status-note" id={hintId}>{t.evtxRecordLookupHint}</p>
    <form onSubmit={event => {
      event.preventDefault();
      const number = parseEvtxRecordNumber(draft);
      setInvalid(number === null);
      setLookup(number === null ? undefined : { events, matches: findEvtxRecordIndices(events, number) });
      setPage(0);
    }}>
      <ATextField value={draft} aria-label={t.evtxRecordNumber} placeholder={t.evtxRecordNumber} inputMode="numeric" maxLength={32}
        autoComplete="off" spellCheck={false} aria-invalid={invalid} aria-describedby={invalid ? `${hintId} ${errorId}` : hintId}
        onChange={event => { setDraft(event.currentTarget.value); setInvalid(false); setLookup(undefined); }} />
      <AButton variant="outlined" htmlType="submit">{t.evtxFindRecord}</AButton>
    </form>
    {invalid && <p className="analysis-text-warn" role="alert" id={errorId}>{t.evtxRecordNumberInvalid}</p>}
    {matches && (matches.length ? <>
      <p className="status-note" role="status">{t.evtxRecordMatches.replace("{count}", matches.length.toLocaleString())}</p>
      <PagedResults page={page} pageSize={PAGE_SIZE} total={matches.length} scope={matches} onPageChange={setPage} label={t.evtxRecordNumber} t={t}>
        <ResponsiveDataTable label={t.evtxRecordMatchesLabel} className="evtx-record-lookup-table"
          headings={[t.sourceFile, t.time, "Event ID", t.evtxRecordNumber]} pagination={{ first: from, total: matches.length }}
          rows={matches.slice(from, from + PAGE_SIZE).map(index => {
            const event = events[index];
            const source = sourceLabel(event);
            return { key: index, cells: [source, event.timestamp || "--", event.eventId ?? "--",
              <button type="button" className="forensic-record-link" data-evtx-record-match={index}
                aria-label={`#${event.recordId} · ${source}${event.timestamp ? ` · ${event.timestamp}` : ""}`}
                onClick={click => onOpen(index, click.currentTarget)}>#{event.recordId}</button>] };
          })} />
      </PagedResults>
    </> : <p className="status-note" role="status">{t.evtxRecordNotFound}</p>)}
  </details>;
}
