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
import { getToolSessionGeneration, readToolSessionResult, removeToolSession, writeToolSession } from "./toolSessions";

type WorkspaceEnvelope<T> = {
  version: number;
  value: T;
};

type PendingSave<T> = { sequence: number; storageGeneration: number; value: T };

type ToolWorkspaceOptions<T> = {
  id: string;
  version: number;
  isValid: (value: unknown) => value is T;
  onRestore: (value: T) => void;
};

export type ToolWorkspaceState = "idle" | "saving" | "saved" | "failed";

export function useToolWorkspace<T>({ id, version, isValid, onRestore }: ToolWorkspaceOptions<T>) {
  const [state, setState] = React.useState<ToolWorkspaceState>("idle");
  const saveTimerRef = React.useRef<number | null>(null);
  const intentRef = React.useRef(0);
  const pendingSaveRef = React.useRef<PendingSave<T> | null>(null);
  const removalTimerRef = React.useRef<number | null>(null);
  const removalGenerationRef = React.useRef(0);
  const mountedRef = React.useRef(true);
  const onRestoreRef = React.useRef(onRestore);
  const isValidRef = React.useRef(isValid);
  onRestoreRef.current = onRestore;
  isValidRef.current = isValid;

  const flushPendingRemoval = React.useCallback(() => {
    if (removalTimerRef.current === null) return;
    window.clearTimeout(removalTimerRef.current);
    removalTimerRef.current = null;
    const sequence = intentRef.current;
    const generation = removalGenerationRef.current;
    void removeToolSession(id, generation).catch(() => {
      if (mountedRef.current && sequence === intentRef.current && generation === getToolSessionGeneration()) setState("failed");
    });
  }, [id]);

  const flushPendingSave = React.useCallback(() => {
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = null;
    }
    const pending = pendingSaveRef.current;
    if (!pending) return;
    pendingSaveRef.current = null;
    const reportState = (next: ToolWorkspaceState) => {
      if (mountedRef.current && pending.sequence === intentRef.current) {
        setState(pending.storageGeneration === getToolSessionGeneration() ? next : "idle");
      }
    };
    void writeToolSession<WorkspaceEnvelope<T>>(id, { version, value: pending.value }, pending.storageGeneration)
      .then(saved => reportState(saved ? "saved" : "idle"), () => reportState("failed"));
  }, [id, version]);

  const clear = React.useCallback(() => {
    intentRef.current++;
    pendingSaveRef.current = null;
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = null;
    }
    if (mountedRef.current) setState("idle");
    removalGenerationRef.current = getToolSessionGeneration();
    if (removalTimerRef.current !== null) return;
    // Text tools can clear on every keystroke; coalesce those deletes into one I/O operation.
    removalTimerRef.current = window.setTimeout(flushPendingRemoval, 120);
  }, [flushPendingRemoval]);

  const save = React.useCallback((value: T) => {
    // Commit a pending clear before attempting the replacement, which can fail.
    flushPendingRemoval();
    const sequence = ++intentRef.current;
    pendingSaveRef.current = { storageGeneration: getToolSessionGeneration(), sequence, value };
    if (mountedRef.current) setState("saving");
    if (saveTimerRef.current !== null) window.clearTimeout(saveTimerRef.current);
    saveTimerRef.current = window.setTimeout(() => {
      saveTimerRef.current = null;
      flushPendingSave();
    }, 160);
  }, [flushPendingRemoval, flushPendingSave]);

  React.useEffect(() => {
    const flushWhenHidden = () => {
      if (document.visibilityState === "hidden") {
        flushPendingSave();
        flushPendingRemoval();
      }
    };
    const flushOnPageHide = () => {
      flushPendingSave();
      flushPendingRemoval();
    };
    document.addEventListener("visibilitychange", flushWhenHidden);
    window.addEventListener("pagehide", flushOnPageHide);
    return () => {
      // Route changes can unmount a tool before the debounce timer fires.
      // Flush the latest workspace so switching tools does not lose work.
      flushPendingSave();
      flushPendingRemoval();
      document.removeEventListener("visibilitychange", flushWhenHidden);
      window.removeEventListener("pagehide", flushOnPageHide);
    };
  }, [flushPendingRemoval, flushPendingSave]);

  React.useEffect(() => {
    mountedRef.current = true;
    let active = true;
    const generation = getToolSessionGeneration();
    void readToolSessionResult<WorkspaceEnvelope<unknown>>(id).then(({ value: session, error }) => {
      if (!active || intentRef.current !== 0 || generation !== getToolSessionGeneration()) return;
      if (error) {
        setState("failed");
        return;
      }
      if (!session) return;
      if (session.version !== version || !isValidRef.current(session.value)) {
        void removeToolSession(id, generation).catch(() => undefined);
        return;
      }
      onRestoreRef.current(session.value);
      setState("saved");
    });
    return () => {
      active = false;
      mountedRef.current = false;
    };
  }, [id, version]);

  return { clear, save, state };
}
