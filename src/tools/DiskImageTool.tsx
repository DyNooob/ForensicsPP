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

import { FileOpenFeedback, WarningNotice } from "../components/AnalysisNotice";
import React from "react";
import { Modal } from "antd";
import { AButton, ALinearProgress, ASelect, ATextField, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { PagedResults, pagedRowShortcuts, usePagedRowNavigation } from "../components/PageJump";
import { ReaderBytePreview } from "../components/ReaderBytePreview";
import { evidenceReaderFromBlob } from "../core/evidence/reader";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { analyzeDiskImage, diskWarningLevel, type DiskAnalysis, type DiskFileEntry, type DiskPartition } from "../features/disk/analyzer";
import { FAT_DIRECTORY_SLOT_BYTES } from "../features/disk/fatDirectory";
import { useToolRuntime } from "../core/runtime";
import { useWorkspaceSessionData } from "../core/runtime/workspaceActivity";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildDiskImageEnvelope } from "../features/disk/envelope";
import { copy } from "../i18n";
import { parseByteOffset } from "../utils/binary";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";
import { takeToolDropFiles } from "../utils/droppedFiles";

const ROOT_PAGE_SIZE = 50;
const hexAddress = (offset: number) => `0x${offset.toString(16).toUpperCase()}`;

function DiskRootDirectory({ partition, onInspect, t }: {
  partition: DiskPartition;
  onInspect: (trigger: HTMLButtonElement, entry: DiskFileEntry, address: number | null) => void;
  t: (typeof copy)["zh"];
}) {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const search = query.trim().toLowerCase();
  const address = parseByteOffset(search, Number.MAX_SAFE_INTEGER);
  const filteredEntries = React.useMemo(() => {
    if (!search) return partition.entries;
    return partition.entries.filter((entry) => entry.name.toLowerCase().includes(search) ||
      entry.cluster === address || entry.directoryEntryOffset === address || (address !== null && entry.longNameOffsets?.includes(address)));
  }, [partition.entries, search, address]);
  const currentPage = Math.min(page, Math.max(0, Math.ceil(filteredEntries.length / ROOT_PAGE_SIZE) - 1));
  const { viewport: table, moveRowFocus } = usePagedRowNavigation<HTMLDivElement>({
    page: currentPage, pageSize: ROOT_PAGE_SIZE, rows: filteredEntries, selector: "[data-disk-root-entry]", onPageChange: setPage,
  });
  const start = currentPage * ROOT_PAGE_SIZE;
  const end = Math.min(start + ROOT_PAGE_SIZE, filteredEntries.length);
  const partial = partition.fatRoot?.status === "partial";
  return <details className="disk-root-directory" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>
      #{partition.index} · {t.diskRootEntries.replace("{count}", String(partition.entries.length))}
      {partial && <span className="disk-root-coverage"> · {t.diskRootPartial}</span>}
    </summary>
    {open && <>
      {partition.entries.length > 0 && <ATextField className="disk-root-filter" clearable
        aria-label={t.diskRootFilter} aria-keyshortcuts="ArrowDown Enter" placeholder={t.diskRootFilter} value={query} onChange={(event) => {
          setQuery(event.target.value);
          setPage(0);
        }} onKeyDown={event => {
          if ((event.key !== "Enter" && event.key !== "ArrowDown") || event.repeat || event.nativeEvent.isComposing
            || event.nativeEvent.keyCode === 229 || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
          const button = table.current?.querySelector<HTMLButtonElement>("button[data-disk-root-entry]");
          if (!button) return;
          event.preventDefault();
          button.focus();
          if (event.key === "Enter" && filteredEntries.length === 1) onInspect(button, filteredEntries[0], address);
        }} />}
      {filteredEntries.length ? <PagedResults t={t} label={t.diskRootEntries.replace("{count}", String(partition.entries.length))}
        page={currentPage} pageSize={ROOT_PAGE_SIZE} total={filteredEntries.length} scope={filteredEntries} onPageChange={setPage}>
        <ResponsiveDataTable scrollRef={table} scrollClassName="disk-root-scroll" headings={[t.name, t.kind, t.fileSize, t.diskCluster, t.state]}
          pagination={{ first: start, total: filteredEntries.length }}
          rows={filteredEntries.slice(start, end).map((entry, index) => ({
            key: entry.directoryEntryOffset,
            cells: [<div className="disk-source-position">
              <button type="button" className="forensic-record-link" aria-haspopup="dialog" title={entry.name}
                data-disk-root-entry={entry.directoryEntryOffset}
                aria-label={t.diskInspectDirectoryRecord.replace("{name}", () => entry.name)}
                aria-keyshortcuts={pagedRowShortcuts} onKeyDown={event => moveRowFocus(event, start + index)}
                onClick={event => onInspect(event.currentTarget, entry, address)}>{entry.name}</button>
              <small>{hexAddress(entry.directoryEntryOffset)}</small>
            </div>, entry.kind === "directory" ? t.directory : t.diskFile, formatBytes(entry.size),
              entry.cluster, entry.deleted ? t.deleted : t.live],
          }))} />
      </PagedResults> : <p className="status-note">{query.trim() ? t.no_matching_entries : partial ? t.diskRootNoEntriesRead : t.diskRootEmpty}</p>}
    </>}
  </details>;
}

type DiskByteView = { base: number; length: number; label: string; name: string; slots?: number[]; closing?: boolean };
type DiskImageContext = { offset: number; trigger: HTMLElement; modalBody: HTMLElement | null; scrollTop: number };

function DiskImageResults({ analysis, file, active, t }: { analysis: DiskAnalysis; file: File; active: boolean; t: (typeof copy)["zh"] }) {
  const [inspection, setInspection] = React.useState<DiskByteView | null>(null);
  const [imageContext, setImageContext] = React.useState<DiskImageContext | null>(null);
  const origin = React.useRef<HTMLElement | null>(null);
  const backControls = React.useRef<HTMLDivElement>(null);
  const returnContext = React.useRef<DiskImageContext | null>(null);
  const reader = React.useMemo(() => evidenceReaderFromBlob(file), [file]);
  const read = React.useCallback((offset: number, length: number, signal: AbortSignal) => reader.read(offset, length, { signal }), [reader]);
  const english = t.waiting === "Waiting";
  const { sectorSize } = analysis;

  React.useEffect(() => {
    if (!active) {
      origin.current = null;
      returnContext.current = null;
      setInspection(null);
      setImageContext(null);
    }
  }, [active]);

  const openBytes = (trigger: HTMLElement, target: DiskByteView) => {
    origin.current = trigger;
    returnContext.current = null;
    setImageContext(null);
    setInspection(target);
  };
  const openDirectoryRecord = (trigger: HTMLButtonElement, entry: DiskFileEntry, address: number | null) => {
    const slots = [entry.directoryEntryOffset, ...(entry.longNameOffsets ?? [])];
    const base = address !== null && slots.includes(address) ? address : entry.directoryEntryOffset;
    openBytes(trigger, { base, length: FAT_DIRECTORY_SLOT_BYTES, slots,
      label: t.diskDirectoryRecordTitle.replace("{name}", () => entry.name), name: `${file.name}-directory` });
  };
  const parseImageOffset = (value: string, max: number) => {
    const lba = /^LBA\s+(.+)$/i.exec(value.normalize("NFKC").trim());
    if (!lba) return parseByteOffset(value, max);
    const sector = parseByteOffset(lba[1], Math.floor(max / sectorSize));
    return sector === null ? null : sector * sectorSize;
  };
  const openImageContext = (offset: number, trigger: HTMLElement) => {
    const modalBody = trigger.closest<HTMLElement>(".ant-modal-body");
    setImageContext({ offset, trigger, modalBody, scrollTop: modalBody?.scrollTop ?? 0 });
  };
  const returnToInspection = () => {
    if (!imageContext) return;
    returnContext.current = imageContext;
    setImageContext(null);
  };
  React.useLayoutEffect(() => {
    if (imageContext) {
      imageContext.modalBody?.scrollTo({ top: 0, behavior: "instant" });
      backControls.current?.querySelector("button")?.focus({ preventScroll: true });
      return;
    }
    const previous = returnContext.current;
    if (!previous) return;
    returnContext.current = null;
    previous.modalBody?.scrollTo({ top: previous.scrollTop, behavior: "instant" });
    if (previous.trigger.isConnected) previous.trigger.focus({ preventScroll: true });
  }, [imageContext]);
  const hasRestrictedBytes = inspection && (inspection.base !== 0 || inspection.length < file.size);

  return <div className="tool-panel wide-panel disk-results-panel" onKeyDown={event => {
    if (!imageContext || inspection?.closing || event.key !== "Escape" || event.defaultPrevented || event.nativeEvent.isComposing
      || event.nativeEvent.keyCode === 229 || !(event.target instanceof HTMLElement) || !event.target.closest(".disk-byte-modal")) return;
    event.preventDefault();
    event.stopPropagation();
    returnToInspection();
  }}>
    <ToolPanelHeader title={t.partition_map} subtitle={`${analysis.scheme} · ${t.diskPartitionCount.replace("{count}", String(analysis.partitions.length))}`}
      actions={<>
        <AButton variant="text" aria-haspopup="dialog"
          onClick={event => openBytes(event.currentTarget, { base: 0, length: file.size, label: file.name, name: file.name })}>{t.diskViewImageBytes}</AButton>
        <AButton variant="outlined" onClick={() => downloadJsonFile("disk-partitions.json", analysis)}>{t.exportJson}</AButton>
      </>} />
    <InfoTable rows={[[t.diskSectorSize, `${sectorSize} B`]]} />
    {analysis.warnings.map((warning, index) => <WarningNotice text={warning} level={diskWarningLevel(warning)} key={index} english={english} />)}
    <ResponsiveDataTable headings={["#", t.scheme, t.componentType, t.name, t.start, t.fileSize, t.filesystem]}
      rows={analysis.partitions.map(partition => {
        const base = partition.startOffset;
        const length = Number.isSafeInteger(base) && base >= 0 && Number.isSafeInteger(partition.size)
          ? Math.max(0, Math.min(partition.size, file.size - base)) : 0;
        const label = t.diskPartitionBytes.replace("{partition}", String(partition.index));
        const name = `${file.name}-partition-${partition.index}`;
        const lba = `LBA ${partition.startLba}`;
        return {
          key: `${partition.scheme}-${partition.index}`,
          cells: [
            partition.index, partition.scheme,
            <>{partition.type}<br /><small>{partition.typeCode}</small></>,
            partition.name || "--",
            <div className="disk-source-position">
              {length > 0 ? <button type="button" className="forensic-record-link" aria-haspopup="dialog" aria-label={t.diskInspectPartitionLba
                .replace("{partition}", String(partition.index)).replace("{lba}", String(partition.startLba))}
                onClick={event => openBytes(event.currentTarget, { base, length, label, name })}>{lba}</button> : lba}
              <small>{hexAddress(base)}</small>
            </div>,
            formatBytes(partition.size),
            <div className="disk-partition-filesystem">
              <span>{partition.filesystem}</span>
              {length >= sectorSize && <AButton variant="text" onClick={() => {
                downloadBlob(`partition-${partition.index}-lba-${partition.startLba}.bin`, file.slice(base, base + sectorSize, "application/octet-stream"));
              }}>{t.diskExportFirstSector}</AButton>}
              {partition.rows.length > 0 && <details><summary>{t.metadata}</summary><InfoTable rows={partition.rows} /></details>}
            </div>,
          ],
        };
      })} />
    {analysis.partitions.filter(partition => partition.fatRoot).map(partition =>
      <DiskRootDirectory key={`${partition.scheme}-${partition.index}`} partition={partition} onInspect={openDirectoryRecord} t={t} />)}
    <Modal centered width={720} open={active && Boolean(inspection && !inspection.closing)} destroyOnHidden keyboard={!imageContext}
      className="structured-value-modal disk-byte-modal" title={imageContext ? file.name : inspection?.label} footer={null} focusTriggerAfterClose={false}
      onCancel={() => setInspection(current => current && { ...current, closing: true })} afterClose={() => {
        const trigger = origin.current;
        origin.current = null;
        returnContext.current = null;
        setImageContext(null);
        setInspection(null);
        if (active && trigger?.isConnected) {
          trigger.focus({ preventScroll: true });
          trigger.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
        }
      }}>
      {inspection && <div className="disk-byte-scope" hidden={Boolean(imageContext)}>
        {inspection.slots && inspection.slots.length > 1 && <label className="stack-label disk-byte-slot-picker">
          <span>{t.diskDirectorySlot}</span>
          <ASelect aria-label={t.diskDirectorySlot} value={inspection.base} popupMatchSelectWidth
            options={inspection.slots.map((offset, index) => ({ value: offset,
              label: `${index ? t.diskLongNameSlot.replace("{slot}", String(index)) : t.diskShortDirectorySlot} · ${hexAddress(offset)}`,
            }))}
            onChange={(base: number) => setInspection(current => current?.slots?.includes(base) ? { ...current, base } : current)} />
        </label>}
        <ReaderBytePreview key={`${inspection.name}:${inspection.base}`} base={inspection.base} length={inspection.length} pageSize={sectorSize}
          name={inspection.name} offsetLabel={t.diskImageOffset} offsetHint={inspection.slots ? undefined : t.diskImageOffsetHint}
          parseOffset={inspection.slots ? undefined : parseImageOffset} active={active && !inspection.closing} read={read} t={t}
          sourceAction={hasRestrictedBytes ? { label: t.diskViewInImage, onOpen: openImageContext } : undefined} />
      </div>}
      {imageContext && inspection && <div className="disk-byte-scope">
        <div ref={backControls} className="button-row compact-buttons disk-image-context-actions">
          <AButton variant="text" aria-keyshortcuts="Escape" onClick={returnToInspection}>
            {inspection.slots ? t.diskBackToDirectoryRecord : t.diskBackToPartitionBytes}
          </AButton>
        </div>
        <ReaderBytePreview base={0} length={file.size} initialOffset={imageContext.offset} pageSize={sectorSize}
          name={file.name} offsetLabel={t.diskImageOffset} offsetHint={t.diskImageOffsetHint}
          parseOffset={parseImageOffset} active={active && !inspection.closing} read={read} t={t} />
      </div>}
    </Modal>
  </div>;
}

export function DiskImageTool({ t, active = true }: { t: (typeof copy)["zh"]; active?: boolean }) {
  const [opened, setOpened] = React.useState<{ analysis: DiskAnalysis; file: File; revision: number } | null>(null);
  const [openingFile, setOpeningFile] = React.useState("");
  const [progress, setProgress] = React.useState<{ checked: number; total: number } | null>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const rt = useToolRuntime("disk", active, { background: true });
  const analysis = opened?.analysis;
  useWorkspaceSessionData(Boolean(opened || rt.retry));

  const load = async (file?: File) => {
    if (!file || !active) return;
    rt.cancel();
    setOpeningFile(file.name);
    setProgress(null);
    const startedAt = new Date().toISOString();
    let reqId = 0;
    try {
      const result = await rt.run(
        ({ signal, requestId }) => {
          reqId = requestId;
          return analyzeDiskImage(evidenceReaderFromBlob(file), file.name, signal, (checked, total) => {
            rt.commit(requestId, () => setProgress({ checked, total }));
          });
        },
        { stage: "disk image analysis", retry: () => void load(file) }
      );
      rt.commit(reqId, () => {
        setOpened({ analysis: result, file, revision: reqId });
        publishAnalysisResult("disk", buildDiskImageEnvelope(result, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
    } catch {
      // The runtime supplies the error message.
    }
  };
  const loadRef = React.useRef(load);
  loadRef.current = load;
  React.useEffect(() => {
    if (!active) return;
    const consume = () => {
      const handoff = takeToolHandoff("disk");
      if (handoff) void loadRef.current(handoff.file);
    };
    consume();
    return subscribeToolHandoff("disk", consume);
  }, [active]);

  const loading = rt.status === "running";
  const cancelled = rt.status === "cancelled";
  const error = rt.error?.error ?? "";
  const progressLabel = progress && t.diskInspectingPartitions.replace("{done}", String(progress.checked)).replace("{total}", String(progress.total));

  return (
    <div className="tool-grid disk-image-workbench">
      <div className="tool-panel wide-panel">
        <PanelTitle title={t.disk_image} />
        <input ref={input} type="file" aria-hidden="true" tabIndex={-1} accept=".dd,.raw,.img,.iso,*/*" onChange={(event) => {
          const file = event.currentTarget.files?.[0];
          event.currentTarget.value = "";
          void load(file);
        }} />
        <button type="button" className="desktop-drop-zone" onClick={() => input.current?.click()}
          onDragOver={(event) => event.preventDefault()} onDrop={(event) => {
            const file = takeToolDropFiles(event)?.[0];
            if (file) void load(file);
          }}>
          <strong>{analysis?.name ?? t.open_dd_raw_img_iso}</strong>
          <span>{analysis ? `${analysis.scheme} · ${formatBytes(analysis.size)}` : t.random_access_analysis_the_whole_image_is_not_loaded_into_memory}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" data-file-open-picker onClick={() => input.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading && !cancelled} onClick={() => {
            rt.reset();
            setOpened(null);
            setOpeningFile("");
            clearAnalysisResult("disk");
          }}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress percent={progress ? progress.checked / progress.total * 100 : undefined} label={progressLabel ?? t.disk_image} />}
        <FileOpenFeedback fileName={openingFile} currentName={analysis?.name} loading={loading} cancelled={cancelled} error={error}
          progress={progressLabel ?? undefined} onCancel={rt.cancel} onRetry={rt.retry} t={t} />
      </div>
      {opened && <DiskImageResults key={opened.revision} analysis={opened.analysis} file={opened.file} active={active} t={t} />}
    </div>
  );
}
