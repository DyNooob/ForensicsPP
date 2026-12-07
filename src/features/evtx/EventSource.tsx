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
import { AutoTextarea } from "../../components/AutoTextarea";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { copyText } from "../../utils/clipboard";
import { downloadBlob, downloadTextFile } from "../../utils/files";
import { runWorkerTask } from "../../utils/workerTask";
import { hashFileInWorker } from "../hash/task";
import type { EvtxEvent, EvtxFileAnalysis } from "./analyzer";
import type { EvtxWorkerRequest } from "./evtx.worker";

export function EvtxEventSource({ event, log, file, onAttach, t }: {
  event: EvtxEvent;
  log?: EvtxFileAnalysis;
  file?: File;
  onAttach: (file: File) => void;
  t: Translation;
}) {
  const [restoredXml, setRestoredXml] = React.useState("");
  const [status, setStatus] = React.useState<"verifying" | "reading" | null>(null);
  const [error, setError] = React.useState("");
  const input = React.useRef<HTMLInputElement>(null);
  const preview = React.useRef<HTMLDetailsElement>(null);
  const request = React.useRef<AbortController | null>(null);
  const location = event.location;
  const xml = event.xml || restoredXml;
  const canAttach = Boolean(!file && location && log?.sha256);
  const canDownload = Boolean(file && location && Number.isSafeInteger(location.offset) && Number.isSafeInteger(location.length)
    && location.offset >= 0 && location.length > 0 && location.offset + location.length <= file.size);
  const name = `event-${event.recordId || "record"}${location ? `-0x${location.offset.toString(16)}` : ""}`;

  React.useEffect(() => () => request.current?.abort(), []);
  React.useLayoutEffect(() => {
    if (restoredXml && preview.current) {
      preview.current.open = true;
      preview.current.querySelector("textarea")?.focus();
    }
  }, [restoredXml]);

  const openRecord = async (candidate: File, verify: boolean) => {
    if (!location || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    const { signal } = controller;
    setError("");
    setStatus(verify ? "verifying" : "reading");
    try {
      if (verify) {
        if (candidate.size !== log?.size || (await hashFileInWorker(candidate, ["sha256"], { signal })).sha256 !== log.sha256) {
          throw new Error(t.evtxOriginalMismatch);
        }
        signal.throwIfAborted();
        onAttach(candidate);
      }
      if (!xml) {
        setStatus("reading");
        const result = await runWorkerTask<EvtxWorkerRequest, string>({
          createWorker: () => new Worker(new URL("./evtx.worker.ts", import.meta.url), { type: "module" }),
          request: { action: "read-record", file: candidate, location },
          signal,
          timeoutMs: 30_000,
        });
        signal.throwIfAborted();
        setRestoredXml(result);
      }
    } catch (caught) {
      if (!signal.aborted) setError(caught instanceof Error && caught.message === t.evtxOriginalMismatch
        ? t.evtxOriginalMismatch : t.evtxOriginalReadError);
    } finally {
      if (request.current === controller) {
        request.current = null;
        setStatus(null);
      }
    }
  };

  return <div className="evtx-event-source">
    <input ref={input} type="file" className="hidden-file-input evtx-original-file" aria-hidden="true" tabIndex={-1}
      onChange={change => {
        const candidate = change.currentTarget.files?.[0];
        change.currentTarget.value = "";
        if (candidate) void openRecord(candidate, true);
      }} />
    {location && <p className="tool-storage-note evtx-record-range">{t.evtxOriginalRecordRange
      .replace("{offset}", `0x${location.offset.toString(16).toUpperCase()}`).replace("{length}", String(location.length))}</p>}
    <div className="button-row compact-buttons evtx-source-actions">
      {canAttach && <AButton variant="outlined" loading={status === "verifying"} onClick={() => input.current?.click()}>{t.evtxAttachOriginal}</AButton>}
      {!xml && file && location && <AButton variant="outlined" loading={status === "reading"}
        onClick={() => void openRecord(file, false)}>{t.evtxLoadXml}</AButton>}
      {status && <AButton variant="text" onClick={() => request.current?.abort()}>{t.cancelEdit}</AButton>}
      {xml && <>
        <AButton variant="text" onClick={() => void copyText(xml)}>{t.evtxCopyXml}</AButton>
        <AButton variant="outlined" onClick={() => downloadTextFile(`${name}.xml`, xml, "application/xml;charset=utf-8")}>{t.save_xml}</AButton>
      </>}
      {canDownload && file && location && <AButton variant="outlined" onClick={() => downloadBlob(`${name}.bin`,
        file.slice(location.offset, location.offset + location.length, "application/octet-stream"))}>{t.evtxSaveOriginalRecord}</AButton>}
    </div>
    {status && <p className="tool-storage-note" role="status">{status === "verifying" ? t.evtxVerifyingOriginal : t.evtxReadingOriginal}</p>}
    {error && <p className="analysis-text-warn" role="alert">{error}</p>}
    {xml ? <details className="evtx-xml-details" ref={preview}>
      <summary>{t.raw_xml}</summary>
      <AutoTextarea className="single-textarea mono-textarea evtx-xml" readOnly value={xml} aria-label="Event XML" />
    </details> : (!file || !location) && <p className="tool-storage-note">{canAttach ? t.evtxOriginalXmlHint
      : t.raw_xml_was_not_kept_in_the_workspace_snapshot_re_analyze_the_file_to_retrieve_it}</p>}
  </div>;
}
