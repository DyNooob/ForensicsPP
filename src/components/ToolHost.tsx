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
import { Spin } from "antd";
import { ToolWorkspaceFrame } from "./ui";
import { AnalysisScopePanel } from "./AnalysisScopePanel";
import { ToolErrorBoundary } from "./ToolErrorBoundary";
import { toolRuntimeRegistry } from "./toolRuntimeRegistry";
import type { ToolId } from "../config/app";
import type { Lang } from "../models";
import { copy } from "../i18n";
import { clearWorkspaceAnalysisResult } from "../features/analysis/resultStore";
import { WorkspaceActivityContext, WorkspaceRetentionContext, type WorkspaceActivity } from "../core/runtime/workspaceActivity";
import type { ToolNavigationOptions } from "../app/useToolNavigation";
import type { WorkbenchFilePicker } from "./ClipboardImport";

type ToolHostProps = {
  toolId: ToolId;
  active: boolean;
  t: (typeof copy)["zh"];
  lang: Lang;
  recentTools: ToolId[];
  setActiveTool: (tool: ToolId, options?: ToolNavigationOptions) => void;
  setToolDirty: (tool: ToolId, dirty: boolean) => void;
  setWorkspaceRetention: (tool: ToolId, retain: boolean) => void;
  setWorkspaceActivity: (tool: ToolId, activity: WorkspaceActivity | null, task?: symbol) => void;
  chooseFiles: WorkbenchFilePicker;
};

export function ToolHost({ toolId, active, t, lang, recentTools, setActiveTool, setToolDirty, setWorkspaceRetention, setWorkspaceActivity, chooseFiles }: ToolHostProps) {
  const view = React.useRef<HTMLDivElement>(null);
  const scrollPositions = React.useRef(new Map<HTMLElement, { top: number; left: number }>());
  const rememberScroll: React.UIEventHandler<HTMLDivElement> = (event) => {
    const scroller = event.target;
    if (!active || !(scroller instanceof HTMLElement) || scroller === event.currentTarget || !event.currentTarget.contains(scroller)) return;
    const positions = scrollPositions.current;
    for (const node of positions.keys()) {
      if (!event.currentTarget.contains(node)) positions.delete(node);
    }
    const { scrollTop: top, scrollLeft: left } = scroller;
    if (top || left) positions.set(scroller, { top, left });
    else positions.delete(scroller);
  };
  React.useLayoutEffect(() => {
    if (!active) return;
    const positions = scrollPositions.current;
    for (const [scroller, position] of positions) {
      if (!view.current?.contains(scroller)) positions.delete(scroller);
      else if (scroller.scrollTop !== position.top || scroller.scrollLeft !== position.left) {
        scroller.scrollTo({ ...position, behavior: "instant" });
      }
    }
  }, [active]);

  React.useEffect(() => () => clearWorkspaceAnalysisResult(toolId), [toolId]);
  const handleDirtyChange = React.useCallback((dirty: boolean) => setToolDirty(toolId, dirty), [setToolDirty, toolId]);
  const setRetention = React.useCallback((retain: boolean) => setWorkspaceRetention(toolId, retain), [setWorkspaceRetention, toolId]);
  const reportActivity = React.useCallback((activity: WorkspaceActivity | null, task?: symbol) =>
    setWorkspaceActivity(toolId, activity, task), [setWorkspaceActivity, toolId]);
  const renderTool = toolRuntimeRegistry[toolId];
  const content = renderTool({ t, lang, active, recentTools, setActiveTool, onDirtyChange: handleDirtyChange, chooseFiles });
  return (
    <WorkspaceActivityContext.Provider value={reportActivity}>
      <WorkspaceRetentionContext.Provider value={setRetention}>
        <div ref={view} className="tool-retained-view" data-tool-id={toolId} hidden={!active} onScrollCapture={rememberScroll}>
          <ToolErrorBoundary title={t.toolErrorTitle} detail={t.toolErrorDetail} retryLabel={t.retryTool}>
            {toolId === "home" ? (
              <React.Suspense fallback={<div className="tool-loading-state" role="status" aria-live="polite"><Spin size="small" /><span>{t.loadingTool}</span></div>}>
                {content}
              </React.Suspense>
            ) : (
              <ToolWorkspaceFrame>
                {active && <AnalysisScopePanel toolId={toolId} t={t} english={lang === "en"} />}
                <React.Suspense fallback={<div className="tool-loading-state" role="status" aria-live="polite"><Spin size="small" /><span>{t.loadingTool}</span></div>}>
                  {content}
                </React.Suspense>
              </ToolWorkspaceFrame>
            )}
          </ToolErrorBoundary>
        </div>
      </WorkspaceRetentionContext.Provider>
    </WorkspaceActivityContext.Provider>
  );
}
