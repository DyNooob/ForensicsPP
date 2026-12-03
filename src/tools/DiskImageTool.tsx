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

import { WarningNotice, ErrorNotice } from "../components/AnalysisNotice";
import React from "react";
import { AButton, ALinearProgress, ATextField, InfoTable, PanelTitle, ResponsiveDataTable, ToolPanelHeader } from "../components/ui";
import { evidenceReaderFromBlob } from "../core/evidence/reader";
import { subscribeToolHandoff, takeToolHandoff } from "../core/toolHandoff";
import { analyzeDiskImage, diskWarningLevel, type DiskAnalysis, type DiskPartition } from "../features/disk/analyzer";
import { useToolRuntime } from "../core/runtime";
import { clearAnalysisResult, publishAnalysisResult } from "../features/analysis/resultStore";
import { buildDiskImageEnvelope } from "../features/disk/envelope";
import { copy } from "../i18n";
import { downloadBlob, downloadJsonFile, formatBytes } from "../utils/files";

const ROOT_PAGE_SIZE = 50;

function DiskRootDirectory({ partition, t }: { partition: DiskPartition; t: (typeof copy)["zh"] }) {
  const [open, setOpen] = React.useState(false);
  const [query, setQuery] = React.useState("");
  const [page, setPage] = React.useState(0);
  const filteredEntries = React.useMemo(() => {
    const search = query.trim().toLowerCase();
    if (!search) return partition.entries;
    return partition.entries.filter((entry) => entry.name.toLowerCase().includes(search) ||
      String(entry.cluster) === search || `0x${entry.cluster.toString(16)}` === search);
  }, [partition.entries, query]);
  const start = page * ROOT_PAGE_SIZE;
  const end = Math.min(start + ROOT_PAGE_SIZE, filteredEntries.length);
  const partial = partition.fatRoot?.status === "partial";
  return <details className="disk-root-directory" onToggle={(event) => setOpen(event.currentTarget.open)}>
    <summary>
      #{partition.index} · {t.diskRootEntries.replace("{count}", String(partition.entries.length))}
      {partial && <span className="disk-root-coverage"> · {t.diskRootPartial}</span>}
    </summary>
    {open && <>
      {partition.entries.length > 0 && <ATextField className="disk-root-filter" clearable
        aria-label={t.diskRootFilter} placeholder={t.diskRootFilter} value={query} onChange={(event) => {
          setQuery(event.target.value);
          setPage(0);
        }} />}
      {filteredEntries.length ? <ResponsiveDataTable headings={[t.name, t.kind, t.fileSize, t.diskCluster, t.state]}
        rows={filteredEntries.slice(start, end).map((entry, index) => ({
          key: start + index,
          cells: [entry.name, entry.kind === "directory" ? t.directory : t.diskFile, formatBytes(entry.size),
            entry.cluster, entry.deleted ? t.deleted : t.live],
        }))} /> : <p className="status-note">{query.trim() ? t.no_matching_entries : partial ? t.diskRootNoEntriesRead : t.diskRootEmpty}</p>}
      {filteredEntries.length > ROOT_PAGE_SIZE && <div className="action-row disk-root-pagination">
        <AButton variant="text" disabled={page === 0} onClick={() => setPage(page - 1)}>{t.previousPage}</AButton>
        <span role="status">{start + 1}–{end} / {filteredEntries.length}</span>
        <AButton variant="text" disabled={end === filteredEntries.length} onClick={() => setPage(page + 1)}>{t.nextPage}</AButton>
      </div>}
    </>}
  </details>;
}

export function DiskImageTool({ t, active=true }:{t:(typeof copy)["zh"];active?:boolean}){
  const english=t.waiting==="Waiting";
  const [analysis,setAnalysis]=React.useState<DiskAnalysis|null>(null);
  const sourceFile = React.useRef<File | null>(null);
  const input=React.useRef<HTMLInputElement|null>(null);
  const rt=useToolRuntime("disk",active);

  const load=async(file?:File)=>{
    if(!file||!active)return;
    rt.cancel();
    const startedAt=new Date().toISOString();
    setAnalysis(null);
    sourceFile.current = null;
    clearAnalysisResult("disk");
    let reqId=0;
    try{
      const result=await rt.run(
        ({signal,requestId})=>{reqId=requestId;return analyzeDiskImage(evidenceReaderFromBlob(file),file.name,signal);},
        {stage:"disk image analysis",recovery:"reset"}
      );
      rt.commit(reqId,()=>{
        sourceFile.current = file;
        setAnalysis(result);
        publishAnalysisResult("disk", buildDiskImageEnvelope(result, { startedAt, completedAt: new Date().toISOString() }), [file]);
      });
    }catch{
      // rt.error already carries ToolErrorInfo; UI renders rt.error?.error
    }
  };
  const loadRef=React.useRef(load); loadRef.current=load;
  React.useEffect(()=>{if(!active)return;const consume=()=>{const handoff=takeToolHandoff("disk");if(handoff)void loadRef.current(handoff.file)};consume();return subscribeToolHandoff("disk",consume)},[active]);

  const loading=rt.status==="running";
  const error=rt.error?.error??"";

  const exportFirstSector = (index: number, lba: number, start: number, sectorSize: number) => {
    const file = sourceFile.current;
    if (file) downloadBlob(`partition-${index}-lba-${lba}.bin`, file.slice(start, start + sectorSize, "application/octet-stream"));
  };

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
          onDragOver={(event) => event.preventDefault()} onDrop={(event) => { event.preventDefault(); void load(event.dataTransfer.files?.[0]); }}>
          <strong>{analysis?.name ?? t.open_dd_raw_img_iso}</strong>
          <span>{analysis ? `${analysis.scheme} · ${formatBytes(analysis.size)}` : t.random_access_analysis_the_whole_image_is_not_loaded_into_memory}</span>
        </button>
        <div className="action-row">
          <AButton variant="filled" onClick={() => input.current?.click()}>{t.selectFile}</AButton>
          <AButton variant="text" disabled={!analysis && !error && !loading} onClick={() => {
            rt.reset();
            sourceFile.current = null;
            setAnalysis(null);
            clearAnalysisResult("disk");
          }}>{t.clear}</AButton>
        </div>
        {loading && <ALinearProgress />}
        {error && <ErrorNotice message={error} />}
      </div>
      {analysis && <div className="tool-panel wide-panel">
        <ToolPanelHeader title={t.partition_map} subtitle={`${analysis.scheme} · ${t.diskPartitionCount.replace("{count}", String(analysis.partitions.length))}`}
          actions={<AButton variant="outlined" onClick={() => downloadJsonFile("disk-partitions.json", analysis)}>{t.exportJson}</AButton>} />
        <InfoTable rows={[[t.diskSectorSize, `${analysis.sectorSize} B`]]} />
        {analysis.warnings.map((warning, index) => <WarningNotice text={warning} level={diskWarningLevel(warning)} key={index} english={english} />)}
        <ResponsiveDataTable headings={["#", t.scheme, t.componentType, t.name, t.start, t.fileSize, t.filesystem]}
          rows={analysis.partitions.map((partition) => ({
            key: `${partition.scheme}-${partition.index}`,
            cells: [
              partition.index, partition.scheme,
              <>{partition.type}<br /><small>{partition.typeCode}</small></>,
              partition.name || "--",
              <>LBA {partition.startLba}<br /><small>0x{partition.startOffset.toString(16).toUpperCase()}</small></>,
              formatBytes(partition.size),
              <div className="disk-partition-filesystem">
                <span>{partition.filesystem}</span>
                {sourceFile.current && partition.startOffset + analysis.sectorSize <= sourceFile.current.size && partition.size >= analysis.sectorSize && (
                  <AButton variant="text" onClick={() => exportFirstSector(partition.index, partition.startLba, partition.startOffset, analysis.sectorSize)}>{t.diskExportFirstSector}</AButton>
                )}
                {partition.rows.length > 0 && <details><summary>{t.metadata}</summary><InfoTable rows={partition.rows} /></details>}
              </div>,
            ],
          }))} />
        {analysis.partitions.filter((partition) => partition.fatRoot).map((partition) =>
          <DiskRootDirectory key={`${partition.scheme}-${partition.index}`} partition={partition} t={t} />)}
      </div>}
    </div>
  );
}
