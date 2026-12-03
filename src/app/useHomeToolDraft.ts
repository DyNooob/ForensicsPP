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
import type { TextLaunchAction, TextLaunchTool } from "../core/launchTarget";

export type HomeDraftTool = TextLaunchTool;
const draftPrefix = "forensicspp:home-draft:";
const keyFor = (tool: HomeDraftTool) => draftPrefix + tool;
type Draft = { serialized: string; input: string; action?: TextLaunchAction };
const drafts = new Map<HomeDraftTool, Draft>();
let sequence = 0;

function legacyStorage(): Storage | undefined {
  try { return typeof sessionStorage === "undefined" ? undefined : sessionStorage; }
  catch { return undefined; }
}

// Drafts are transient handoffs, including personal identifiers and JWTs.
// Keep new values in memory so browser-storage policy cannot break navigation.
export function saveHomeToolDraft(tool: HomeDraftTool, input: string, action?: Draft["action"]) {
  if (!input || (!input.trim() && action !== "inspectText")) return;
  const serialized = JSON.stringify({ input, sequence: ++sequence });
  drafts.set(tool, { serialized, input, action });
  try { legacyStorage()?.removeItem(keyFor(tool)); }
  catch { /* New input is still available in memory. */ }
}

export function readHomeToolDraft(tool: HomeDraftTool, storage?: Pick<Storage, "getItem">): Draft | null {
  const pending = drafts.get(tool);
  if (pending) return pending;
  let serialized: string | null | undefined;
  try { serialized = (storage ?? legacyStorage())?.getItem(keyFor(tool)); }
  catch { return null; }
  if (!serialized) return null;
  try {
    const draft = JSON.parse(serialized) as { input?: unknown } | null;
    return draft && typeof draft.input === "string" && draft.input.trim() ? { serialized, input: draft.input } : null;
  } catch {
    return serialized.trim() ? { serialized, input: serialized } : null;
  }
}

export function consumeHomeToolDraft(tool: HomeDraftTool, serialized: string) {
  if (drafts.get(tool)?.serialized === serialized) drafts.delete(tool);
  try {
    const storage = legacyStorage();
    if (storage?.getItem(keyFor(tool)) === serialized) storage.removeItem(keyFor(tool));
  } catch { /* Legacy storage is optional. */ }
}

export function clearHomeToolDrafts() {
  drafts.clear();
  try {
    const storage = legacyStorage();
    if (!storage) return;
    for (let index = storage.length - 1; index >= 0; index--) {
      const key = storage.key(index);
      if (key?.startsWith(draftPrefix)) storage.removeItem(key);
    }
  } catch { /* Browser policy may block access to old drafts. */ }
}

export function useHomeToolDraft(tool: HomeDraftTool, active: boolean, applyDraft: (input: string, action?: Draft["action"]) => void) {
  const applyDraftRef = React.useRef(applyDraft);
  applyDraftRef.current = applyDraft;
  React.useEffect(() => {
    if (!active) return;
    const draft = readHomeToolDraft(tool);
    if (!draft) return;
    // A discarded mount must not start a Worker or consume the pending command.
    const timer = window.setTimeout(() => {
      if (readHomeToolDraft(tool)?.serialized !== draft.serialized) return;
      consumeHomeToolDraft(tool, draft.serialized);
      applyDraftRef.current(draft.input, draft.action);
    }, 0);
    return () => window.clearTimeout(timer);
  }, [active, tool]);
}
