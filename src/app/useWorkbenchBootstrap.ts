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
import { getToolTitle as resolveToolTitle, isToolId } from "../config/app";
import type { ToolDefinition, ToolId } from "../config/app";
import { copy } from "../i18n";
import { clearLegacyEvidenceStorage } from "../utils/storage";
import { rememberEvidenceFiles } from "../features/reporter/evidence";
import { captureEvidence } from "../core/evidence/inbox";
import type { Lang } from "../models";

function getToolTitle(tool: ToolDefinition, lang: Lang) {
  return resolveToolTitle(tool, lang, copy[lang]);
}

export function useWorkbenchBootstrap({
  active,
  activeTool,
  lang,
  detailsExpanded,
  setDetailsExpanded,
  toolLinkMessage,
  setToolLinkMessage,
}: {
  active: ToolDefinition;
  activeTool: ToolId;
  lang: Lang;
  detailsExpanded: boolean;
  setDetailsExpanded: React.Dispatch<React.SetStateAction<boolean>>;
  toolLinkMessage: string;
  setToolLinkMessage: React.Dispatch<React.SetStateAction<string>>;
}) {
  const t = copy[lang];
  React.useEffect(() => {
    clearLegacyEvidenceStorage();
  }, []);
  React.useEffect(() => {
    const record = (target: EventTarget | null, files: FileList, source: "upload" | "drop") => {
      const owner = target instanceof Element
        ? target.closest<HTMLElement>(".tool-retained-view:not([hidden])")?.dataset.toolId
        : undefined;
      // Home owns its batch import before routing to an analyzer.
      if (!owner || owner === "home" || !isToolId(owner)) return;
      rememberEvidenceFiles(target, files);
      captureEvidence(files, source, owner);
    };
    const rememberInputFiles = (event: Event) => {
      const target = event.target;
      if (target instanceof HTMLInputElement && target.type === "file" && target.files?.length) {
        record(target, target.files, "upload");
      }
    };
    const rememberDroppedFiles = (event: DragEvent) => {
      // Tool drop zones handle the event before it reaches document. The
      // workspace fallback runs later, at window, and records its own intake.
      const input = event.target instanceof HTMLInputElement && event.target.type === "file" && !event.target.disabled;
      if ((event.defaultPrevented || input) && event.dataTransfer?.files.length) {
        record(event.target, event.dataTransfer.files, "drop");
      }
    };
    document.addEventListener("change", rememberInputFiles, true);
    document.addEventListener("drop", rememberDroppedFiles);
    return () => {
      document.removeEventListener("change", rememberInputFiles, true);
      document.removeEventListener("drop", rememberDroppedFiles);
    };
  }, []);
  React.useEffect(() => {
    document.documentElement.lang = lang === "zh" ? "zh-CN" : "en";
    document.title = activeTool === "home" ? "Forensics++ Workbench | Open-source DFIR tools" : `${getToolTitle(active, lang)} - Forensics++`;
  }, [active.name, activeTool, lang, t]);

  React.useEffect(() => {
    setDetailsExpanded(false);
  }, [activeTool]);

  React.useEffect(() => {
    if (!toolLinkMessage) return undefined;
    const timer = window.setTimeout(() => setToolLinkMessage(""), 2200);
    return () => window.clearTimeout(timer);
  }, [toolLinkMessage]);
}
