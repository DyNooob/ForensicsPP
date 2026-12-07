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
import type { TimestampBatchRange } from "../timestamp/analyzer";
import { normalizeTimeOffset, parseCivilTimestamp, type AssumedTimeZone } from "../timestamp/civilTime";

const BEIJING_OFFSET = "+08:00";

export type TimelineZoneControls = { focusYear: (sourceId?: string) => void; resetDrafts: () => void };

type ZoneOptionsProps = {
  t: Translation;
  defaultZone: AssumedTimeZone;
  sourceZones: Readonly<Record<string, AssumedTimeZone | undefined>>;
  defaultSyslogYear?: number;
  sourceSyslogYears: Readonly<Record<string, number | undefined>>;
  sources: { id: string; label: string }[];
  onChange: (id: string, zone: AssumedTimeZone | undefined) => void;
  onYearChange: (id: string, year: number | undefined) => void;
  controlsRef: React.Ref<TimelineZoneControls>;
};

export function TimelineZoneOptions({ t, defaultZone, sourceZones, defaultSyslogYear, sourceSyslogYears,
  sources, onChange, onYearChange, controlsRef }: ZoneOptionsProps) {
  const settings = React.useRef<HTMLDetailsElement>(null);
  const yearInput = React.useRef<HTMLInputElement>(null);
  const yearHelp = React.useId();
  const [target, setTarget] = React.useState("");
  const [draft, setDraft] = React.useState<string | null>(null);
  const [invalid, setInvalid] = React.useState(false);
  const [yearDraft, setYearDraft] = React.useState<string | null>(null);
  const [invalidYear, setInvalidYear] = React.useState(false);
  const systemZone = React.useMemo(() => Intl.DateTimeFormat().resolvedOptions().timeZone, []);
  const id = sources.some((source) => source.id === target) ? target : "";
  const configuredZone = id ? sourceZones[id] : defaultZone;
  const effectiveZone = configuredZone ?? defaultZone;
  const editingOffset = id === target ? draft : null;
  const mode = editingOffset !== null ? "custom"
    : !configuredZone ? "inherit"
    : ["system", "Z", BEIJING_OFFSET].includes(configuredZone) ? configuredZone : "custom";
  const selectedLabel = effectiveZone === "system" ? systemZone : effectiveZone === "Z" ? "UTC" : `UTC${effectiveZone}`;
  const offset = mode === "custom" ? (editingOffset ?? configuredZone ?? "") : "";
  const configuredYear = id ? sourceSyslogYears[id] : defaultSyslogYear;
  const effectiveYear = configuredYear ?? defaultSyslogYear;
  const yearText = (id === target ? yearDraft : null) ?? (configuredYear?.toString().padStart(4, "0") ?? "");

  const selectTarget = React.useCallback((sourceId: string) => {
    setTarget(sourceId);
    setDraft(null);
    setInvalid(false);
    setYearDraft(null);
    setInvalidYear(false);
  }, []);

  React.useImperativeHandle(controlsRef, () => ({
    focusYear(sourceId = "") {
      selectTarget(sourceId);
      if (settings.current) settings.current.open = true;
      yearInput.current?.focus();
    },
    resetDrafts: () => selectTarget(""),
  }), [selectTarget]);

  const applyOffset = () => {
    const value = normalizeTimeOffset(offset);
    setInvalid(!value);
    if (!value) return;
    onChange(id, value);
    setDraft(null);
  };

  return (
    <details ref={settings} className="timeline-settings timeline-zone-options">
      <summary>{t.timeline_zone_options} <span>{selectedLabel}{effectiveYear !== undefined && ` · ${effectiveYear}`}</span></summary>
      <p className="inline-note">{t.timeline_zone_hint}</p>
      <div className="timeline-settings-fields">
        {sources.length > 0 && <label className="stack-label">
          {t.timeline_zone_target}
          <select className="text-input" value={id} onChange={(event) => selectTarget(event.currentTarget.value)}>
            <option value="">{t.timeline_zone_default}</option>
            {sources.map((source) => <option key={source.id} value={source.id}>{source.label}</option>)}
          </select>
        </label>}
        <label className="stack-label">
          {t.timeline_zone}
          <select className="text-input" value={mode} onChange={(event) => {
            const value = event.currentTarget.value;
            setInvalid(false);
            if (value === "custom") {
              setDraft(effectiveZone.startsWith("+") || effectiveZone.startsWith("-") ? effectiveZone : "");
            } else {
              setDraft(null);
              const zone = value === "system" || value === "Z" || value === BEIJING_OFFSET ? value : undefined;
              onChange(id, zone);
            }
          }}>
            {id && <option value="inherit">{t.timeline_zone_inherit}</option>}
            <option value="system">{t.timeline_zone_system}</option>
            <option value="Z">UTC</option>
            <option value={BEIJING_OFFSET}>UTC+08:00</option>
            <option value="custom">{t.timeline_zone_custom}</option>
          </select>
        </label>
      </div>
      {mode === "custom" && <form className="timeline-settings-fields" onSubmit={(event) => { event.preventDefault(); applyOffset(); }}>
        <label className="stack-label">
          {t.timeline_zone_custom}
          <input className="text-input" value={offset} autoComplete="off" placeholder="+05:30" aria-invalid={invalid && id === target}
            onChange={(event) => { setDraft(event.currentTarget.value); setInvalid(false); }} />
        </label>
        <AButton variant="outlined" htmlType="submit">{t.timeline_apply}</AButton>
      </form>}
      {invalid && id === target && mode === "custom" && <p className="inline-note" role="alert">{t.timeline_zone_invalid}</p>}
      <form className="timeline-settings-fields timeline-syslog-year" onSubmit={(event) => {
        event.preventDefault();
        const year = Number(yearText);
        const valid = !yearText || (/^\d{4}$/.test(yearText) && year > 0);
        setInvalidYear(!valid);
        if (!valid) return;
        onYearChange(id, yearText ? year : undefined);
        setYearDraft(null);
      }}>
        <label className="stack-label">
          {t.timeline_syslog_year}
          <input ref={yearInput} className="text-input" value={yearText} inputMode="numeric" maxLength={4} autoComplete="off"
            aria-describedby={yearHelp} aria-invalid={invalidYear && id === target}
            placeholder={id && defaultSyslogYear !== undefined ? String(defaultSyslogYear) : "2025"}
            onChange={(event) => { setYearDraft(event.currentTarget.value); setInvalidYear(false); }} />
        </label>
        <AButton variant="outlined" htmlType="submit">{t.timeline_apply}</AButton>
      </form>
      <p className="inline-note" id={yearHelp}>{t.timeline_syslog_year_hint}</p>
      {invalidYear && id === target && <p className="inline-note" role="alert">{t.timeline_syslog_year_invalid}</p>}
    </details>
  );
}

export function TimelineRangeOptions({ t, range, onChange, summaryRef }: {
  t: Translation;
  range: TimestampBatchRange | undefined;
  onChange: (value: TimestampBatchRange | undefined) => void;
  summaryRef: React.Ref<HTMLElement>;
}) {
  const [draft, setDraft] = React.useState<{ range?: TimestampBatchRange; fromText: string; untilText: string; invalid: boolean } | null>(null);
  const dateField = (bound?: number) => bound === undefined ? "" : new Date(bound).toISOString().slice(0, -1);
  const current = draft && draft.range === range ? draft : {
    range, fromText: dateField(range?.from), untilText: dateField(range?.until), invalid: false,
  };
  const { fromText, untilText, invalid } = current;

  const apply = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const from = fromText ? parseCivilTimestamp(fromText + "Z")?.ms : undefined;
    const until = untilText ? parseCivilTimestamp(untilText + "Z")?.ms : undefined;
    const invalidRange = Boolean((fromText && from == null) || (untilText && until == null)
      || (from != null && until != null && until <= from));
    if (invalidRange) setDraft({ ...current, invalid: true });
    else {
      setDraft(null);
      onChange(from == null && until == null ? undefined : { from, until });
    }
  };

  const clear = () => {
    setDraft(null);
    onChange(undefined);
  };

  return (
    <details className="timeline-settings timeline-range-options">
      <summary ref={summaryRef}>{t.timeline_utc_range} {range && <span>{t.timeline_utc_range_applied}</span>}</summary>
      <form className="timeline-settings-fields" onSubmit={apply}>
        <label className="stack-label">
          {t.timeline_utc_from}
          <input className="text-input" type="datetime-local" step={0.001} value={fromText} aria-invalid={invalid}
            onChange={(event) => setDraft({ ...current, fromText: event.currentTarget.value, invalid: false })} />
        </label>
        <label className="stack-label">
          {t.timeline_utc_until}
          <input className="text-input" type="datetime-local" step={0.001} value={untilText} aria-invalid={invalid}
            onChange={(event) => setDraft({ ...current, untilText: event.currentTarget.value, invalid: false })} />
        </label>
        <div className="button-row timeline-range-actions">
          <AButton variant="outlined" htmlType="submit">{t.timeline_apply}</AButton>
          <AButton variant="text" disabled={!range && !fromText && !untilText} onClick={clear}>{t.clear}</AButton>
        </div>
      </form>
      {invalid && <p className="inline-note" role="alert">{t.timeline_utc_range_invalid}</p>}
    </details>
  );
}
