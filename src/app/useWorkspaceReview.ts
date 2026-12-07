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
import { storagePrefix, type ToolId } from "../config/app";
import { getToolSessionGeneration } from "../utils/toolSessions";

const reviewPrefix = `${storagePrefix}workspace-review.v1:`;
export const maxWorkspaceReviewChars = 16_384;

export function forgetWorkspaceReview(tool: ToolId) {
  try { window.sessionStorage.removeItem(reviewPrefix + tool); } catch { /* Optional browser storage. */ }
}

export function clearWorkspaceReviews() {
  try {
    const storage = window.sessionStorage;
    for (const key of Object.keys(storage)) if (key.startsWith(reviewPrefix)) storage.removeItem(key);
  } catch { /* Optional browser storage. */ }
}

export function readWorkspaceReview<T>(tool: ToolId, signature: string, validate: (value: unknown) => value is T): T | undefined {
  try {
    const text = window.sessionStorage.getItem(reviewPrefix + tool);
    if (!text || text.length > maxWorkspaceReviewChars) return;
    const stored = JSON.parse(text);
    if (stored?.signature === signature && validate(stored.view)) return stored.view;
  } catch { /* A damaged or unavailable view can start with the defaults. */ }
}

export function saveWorkspaceReview<T>(tool: ToolId, signature: string, view: T) {
  try {
    const text = JSON.stringify({ signature, view });
    if (text.length <= maxWorkspaceReviewChars) window.sessionStorage.setItem(reviewPrefix + tool, text);
    else forgetWorkspaceReview(tool);
  } catch { /* The current view remains available in memory. */ }
}

export function useWorkspaceReview<T>(tool: ToolId, signature: string | null, initial: T, validate: (value: unknown) => value is T) {
  const [state, setState] = React.useState<{ signature: string | null; view: T }>({ signature: null, view: initial });
  const [generation] = React.useState(getToolSessionGeneration);
  const edited = React.useRef(false);
  React.useLayoutEffect(() => {
    if (!signature || state.signature === signature || generation !== getToolSessionGeneration()) return;
    const restored = edited.current ? undefined : readWorkspaceReview(tool, signature, validate);
    setState(current => ({ signature, view: restored ?? current.view }));
  }, [generation, signature, state.signature, tool, validate]);
  React.useLayoutEffect(() => {
    if (!signature || state.signature !== signature || generation !== getToolSessionGeneration()) return;
    saveWorkspaceReview(tool, signature, state.view);
  }, [generation, signature, state, tool]);
  const patch = React.useCallback((changes: Partial<T>) => {
    edited.current = true;
    setState(current => ({ ...current, view: { ...current.view, ...changes } }));
  }, []);
  return [state.view, patch] as const;
}
