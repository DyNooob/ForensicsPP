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
import type { Translation } from "../i18n";

type Block = {
  offset: number;
  endOffset: number;
  entropy: number;
  classification: string;
};

const maxBars = 80;

const classificationKeys = {
  sparse: "entropyChartSparse",
  structured: "entropyChartStructured",
  "text-heavy": "entropyChartText",
  "repeated-byte": "entropyChartRepeated",
  "small-tail": "entropyChartTail",
  high: "entropyChartHigh",
  "very-high": "entropyChartVeryHigh",
} as const;

function chartClass(classification: string): keyof typeof classificationKeys {
  switch (classification) {
    case "padding / sparse":
    case "sparse": return "sparse";
    case "high entropy":
    case "high": return "high";
    case "very-high entropy":
    case "very-high": return "very-high";
    case "text-heavy":
    case "repeated-byte":
    case "small-tail": return classification;
    default: return "structured";
  }
}

export function entropyClassificationLabel(classification: string, t: Translation) {
  return t[classificationKeys[chartClass(classification)]];
}

function hexOffset(offset: number) {
  return `0x${offset.toString(16).toUpperCase()}`;
}

export function EntropyChart({ blocks, label, t, selectedOffset, onSelect }: {
  blocks: readonly Block[];
  label: string;
  t: Translation;
  selectedOffset?: number;
  onSelect: (offset: number, trigger: HTMLButtonElement) => void;
}) {
  const [focusedOffset, setFocusedOffset] = React.useState<number>();
  const bars = React.useMemo(() => {
    const count = Math.min(maxBars, blocks.length);
    return Array.from({ length: count }, (_, index) => {
      const first = Math.floor(index * blocks.length / count);
      const next = Math.floor((index + 1) * blocks.length / count);
      let peak = blocks[first];
      for (let block = first + 1; block < next; block += 1) {
        if (blocks[block].entropy > peak.entropy) peak = blocks[block];
      }
      return {
        start: blocks[first].offset,
        end: blocks[next - 1].endOffset,
        numberOfBlocks: next - first,
        peak,
        kind: chartClass(peak.classification),
      };
    });
  }, [blocks]);
  if (!bars.length) return null;
  const kinds = [...new Set(bars.map((bar) => bar.kind))];
  const active = bars.findIndex(bar => bar.start === focusedOffset);
  const selected = bars.findIndex(bar => bar.peak.offset === selectedOffset);
  const tabStop = active < 0 ? Math.max(0, selected) : active;

  return <>
    <div className="firmware-entropy-chart" role="group" aria-label={label}>
      {bars.map(({ start, end, numberOfBlocks, peak, kind }, index) => {
        const value = `${hexOffset(peak.offset)} · ${peak.entropy.toFixed(4)} ${t.entropyBitsPerByte} · ${t[classificationKeys[kind]]}`;
        const details = numberOfBlocks > 1 ? `${hexOffset(start)}–${hexOffset(end - 1)} · ${t.entropyChartPeak}: ${value}` : value;
        return <button key={start} type="button" className="firmware-entropy-bar" data-entropy-kind={kind}
          style={{ flexGrow: end - start, "--entropy-height": `${Math.max(3, Math.min(100, peak.entropy / 8 * 100))}%` } as React.CSSProperties}
          aria-label={details} title={details}
          aria-pressed={selectedOffset === undefined ? undefined : selectedOffset === peak.offset}
          tabIndex={index === tabStop ? 0 : -1} onFocus={() => setFocusedOffset(start)}
          onKeyDown={event => {
            if (event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
            let next = index;
            switch (event.key) {
              case "ArrowLeft": next = Math.max(0, index - 1); break;
              case "ArrowRight": next = Math.min(bars.length - 1, index + 1); break;
              case "Home": next = 0; break;
              case "End": next = bars.length - 1; break;
              default: return;
            }
            event.preventDefault();
            (event.currentTarget.parentElement?.children[next] as HTMLButtonElement | undefined)?.focus();
          }}
          onClick={event => onSelect(peak.offset, event.currentTarget)} />;
      })}
    </div>
    <div className="firmware-entropy-legend">
      <span>0–8 {t.entropyBitsPerByte}</span>
      {kinds.map((kind) => <span key={kind} data-entropy-kind={kind}>{t[classificationKeys[kind]]}</span>)}
    </div>
    {blocks.length > maxBars && <p className="firmware-entropy-caption">{t.entropyChartGrouped}</p>}
  </>;
}
