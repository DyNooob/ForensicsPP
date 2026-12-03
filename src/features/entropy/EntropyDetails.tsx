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
import { entropyClassificationLabel } from "../../components/EntropyChart";
import { AButton, ASelect, ASegmentedButton, ASegmentedGroup, ResponsiveDataTable } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { EntropyAnalysis } from "../../models";
import { downloadTextFile, formatBytes } from "../../utils/files";
import { entropyBlocksToCsv, entropyDistributionToCsv, entropyRangesToCsv } from "./analyzer";

type View = "blocks" | "ranges" | "distribution";
const PAGE_SIZE = 50;
const hexOffset = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;
const percent = (ratio: number) => `${(ratio * 100).toFixed(2)}%`;

export function EntropyDetails({ analysis, t, onSelect }: {
  analysis: EntropyAnalysis;
  t: Translation;
  onSelect: (offset: number) => void;
}) {
  const [expanded, setExpanded] = React.useState(false);
  const [view, setView] = React.useState<View>("blocks");
  const [classification, setClassification] = React.useState("");
  const [page, setPage] = React.useState(0);
  const blocks = React.useMemo(() => classification
    ? analysis.blocks.filter(block => block.classification === classification)
    : analysis.blocks, [analysis.blocks, classification]);
  const ranges = React.useMemo(() => classification
    ? analysis.ranges.filter(range => range.classification === classification)
    : analysis.ranges, [analysis.ranges, classification]);
  const itemCount = view === "blocks" ? blocks.length : view === "ranges" ? ranges.length : analysis.distribution.length;
  const pageCount = Math.max(1, Math.ceil(itemCount / PAGE_SIZE));
  const firstItem = page * PAGE_SIZE;

  const changeView = (next: View) => {
    setView(next);
    setPage(0);
  };

  const jumpTo = (offset: number) => (
    <AButton variant="text" aria-label={`${t.hex_viewer} · ${hexOffset(offset)}`} onClick={() => onSelect(offset)}>{hexOffset(offset)}</AButton>
  );

  const exportCsv = () => {
    const csv = view === "blocks" ? entropyBlocksToCsv(blocks)
      : view === "ranges" ? entropyRangesToCsv(ranges)
      : entropyDistributionToCsv(analysis.distribution);
    downloadTextFile(`binary-entropy-${view}.csv`, csv, "text/csv;charset=utf-8");
  };

  const renderTable = () => {
    if (itemCount === 0) return <p className="empty-state">{t.no_matching_entries}</p>;
    if (view === "distribution") {
      return <ResponsiveDataTable headings={[t.entropy_byte_value, t.iocCount, t.entropy_byte_share]}
        rows={analysis.distribution.map(({ byte, count, ratio }) => ({
          key: byte,
          cells: [`0x${byte.toString(16).padStart(2, "0").toUpperCase()}`, count.toLocaleString(), percent(ratio)]
        }))} />;
    }
    if (view === "ranges") {
      return <ResponsiveDataTable headings={[t.range, t.fileSize, t.entropyBlocks, t.average_entropy, t.entropyClass]}
        rows={ranges.slice(firstItem, firstItem + PAGE_SIZE).map(range => ({
          key: range.start,
          cells: [
            <>{jumpTo(range.start)}–{hexOffset(range.end - 1)}</>,
            formatBytes(range.size), range.blockCount, range.avgEntropy.toFixed(4), entropyClassificationLabel(range.classification, t)
          ]
        }))} />;
    }
    return <ResponsiveDataTable headings={[t.stringOffset, t.fileSize, t.entropyValue, t.asciiRatio, t.zeroRatio, t.entropyClass]}
      rows={blocks.slice(firstItem, firstItem + PAGE_SIZE).map(block => ({
        key: block.offset,
        cells: [
          jumpTo(block.offset), formatBytes(block.size), block.entropy.toFixed(4),
          percent(block.asciiRatio), percent(block.zeroRatio), entropyClassificationLabel(block.classification, t)
        ]
      }))} />;
  };

  return <details className="binary-entropy-details" onToggle={event => setExpanded(event.currentTarget.open)}>
    <summary>{t.detailed_data}</summary>
    {expanded && <div className="binary-entropy-detail-content">
      <div className="binary-entropy-detail-toolbar">
        <ASegmentedGroup value={view} selects="single" aria-label={t.detailed_data}>
          <ASegmentedButton value="blocks" onClick={() => changeView("blocks")}>{t.entropyBlocks}</ASegmentedButton>
          <ASegmentedButton value="ranges" onClick={() => changeView("ranges")}>{t.entropyRanges}</ASegmentedButton>
          <ASegmentedButton value="distribution" onClick={() => changeView("distribution")}>{t.byteDistribution}</ASegmentedButton>
        </ASegmentedGroup>
        <div className="button-row compact-buttons binary-entropy-detail-actions">
          {view !== "distribution" && <ASelect aria-label={t.entropy_class} value={classification}
            onChange={(value) => { setClassification(String(value)); setPage(0); }}
            options={[{ value: "", label: t.all_classifications }, ...analysis.classRows.map(([value]) => ({
              value, label: entropyClassificationLabel(value, t)
            }))]} />}
          <AButton variant="outlined" disabled={itemCount === 0} onClick={exportCsv}>{t.exportCsv}</AButton>
        </div>
      </div>
      {view === "distribution" && <p className="tool-storage-note">{t.entropy_distribution_scope}</p>}
      {renderTable()}
      {pageCount > 1 && <div className="button-row compact-buttons binary-entropy-detail-pagination">
        <AButton variant="outlined" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previous}</AButton>
        <span role="status">{firstItem + 1}–{Math.min(itemCount, firstItem + PAGE_SIZE)} / {itemCount}</span>
        <AButton variant="outlined" disabled={page + 1 >= pageCount} onClick={() => setPage(page + 1)}>{t.next}</AButton>
      </div>}
    </div>}
  </details>;
}
