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
import { getToolSessionClearRevision, getToolSessionGeneration, markToolSessionCleared, readToolSessionResult, removeToolSession, writeToolSession } from "./toolSessions";

type WorkspaceEnvelope<T> = {
  version: number;
  value: T;
};

type StorageGeneration = ReturnType<typeof getToolSessionGeneration>;
type PendingSave<T> = { sequence: number; storageGeneration: StorageGeneration; clearRevision: string | null; value: T };

type ToolWorkspaceOptions<T> = {
  id: string;
  version: number;
  isValid: (value: unknown) => value is T;
  onRestore: (value: T, savedAt?: string) => void;
};

export type ToolWorkspaceState = "idle" | "saving" | "saved" | "failed";

export function useToolWorkspace<T>({ id, version, isValid, onRestore }: ToolWorkspaceOptions<T>) {
  const [state, setState] = React.useState<ToolWorkspaceState>("idle");
  const reportedStateRef = React.useRef<ToolWorkspaceState>("idle");
  const [hydrated, setHydrated] = React.useState(false);
  const [storageGeneration] = React.useState(getToolSessionGeneration);
  const saveTimerRef = React.useRef<number | null>(null);
  const intentRef = React.useRef(0);
  const pendingSaveRef = React.useRef<PendingSave<T> | null>(null);
  const removalTimerRef = React.useRef<number | null>(null);
  const pendingRemovalRef = React.useRef<{ generation: StorageGeneration; revision: string | null } | null>(null);
  const mountedRef = React.useRef(true);
  const onRestoreRef = React.useRef(onRestore);
  const isValidRef = React.useRef(isValid);
  onRestoreRef.current = onRestore;
  isValidRef.current = isValid;

  const updateState = React.useCallback((next: ToolWorkspaceState) => {
    // A burst of edits replaces the pending value without scheduling another React status update.
    if (reportedStateRef.current === next) return;
    reportedStateRef.current = next;
    setState(next);
  }, []);

  const flushPendingRemoval = React.useCallback(() => {
    const pending = pendingRemovalRef.current;
    if (!pending) return;
    if (removalTimerRef.current !== null) {
      window.clearTimeout(removalTimerRef.current);
      removalTimerRef.current = null;
    }
    pendingRemovalRef.current = null;
    const sequence = intentRef.current;
    void removeToolSession(id, pending.generation, pending.revision).catch(() => {
      if (mountedRef.current && sequence === intentRef.current && pending.generation === getToolSessionGeneration()) updateState("failed");
    });
  }, [id, updateState]);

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
        updateState(pending.storageGeneration === getToolSessionGeneration() ? next : "idle");
      }
    };
    void writeToolSession<WorkspaceEnvelope<T>>(id, { version, value: pending.value }, pending.storageGeneration, pending.clearRevision)
      .then(saved => reportState(saved ? "saved" : "idle"), () => reportState("failed"));
  }, [id, version, updateState]);

  const clear = React.useCallback(() => {
    intentRef.current++;
    pendingSaveRef.current = null;
    if (saveTimerRef.current !== null) {
      window.clearTimeout(saveTimerRef.current);
      saveTimerRef.current = null;
    }
    if (mountedRef.current) updateState("idle");
    if (storageGeneration !== getToolSessionGeneration()) return;
    const revision = markToolSessionCleared(id);
    pendingRemovalRef.current = { generation: storageGeneration, revision };
    if (revision === null) {
      flushPendingRemoval();
      return;
    }
    if (removalTimerRef.current !== null) return;
    // Text tools can clear on every keystroke; coalesce those deletes into one I/O operation.
    removalTimerRef.current = window.setTimeout(flushPendingRemoval, 120);
  }, [flushPendingRemoval, id, storageGeneration, updateState]);

  const save = React.useCallback((value: T) => {
    // Runs from a workspace opened before a clear can still finish in another tab.
    if (storageGeneration !== getToolSessionGeneration()) {
      if (mountedRef.current) updateState("failed");
      return;
    }
    // Commit a pending clear before attempting the replacement, which can fail.
    flushPendingRemoval();
    const sequence = ++intentRef.current;
    pendingSaveRef.current = { storageGeneration, clearRevision: getToolSessionClearRevision(id), sequence, value };
    if (mountedRef.current) updateState("saving");
    if (saveTimerRef.current !== null) window.clearTimeout(saveTimerRef.current);
    saveTimerRef.current = window.setTimeout(() => {
      saveTimerRef.current = null;
      flushPendingSave();
    }, 160);
  }, [flushPendingRemoval, flushPendingSave, id, storageGeneration, updateState]);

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
    void readToolSessionResult<WorkspaceEnvelope<unknown>>(id).then(({ value: session, error, savedAt }) => {
      if (!active) return;
      setHydrated(true);
      if (intentRef.current !== 0 || storageGeneration !== getToolSessionGeneration()) return;
      if (error) {
        updateState("failed");
        return;
      }
      if (!session) return;
      if (session.version !== version || !isValidRef.current(session.value)) {
        void removeToolSession(id, storageGeneration).catch(() => undefined);
        return;
      }
      onRestoreRef.current(session.value, savedAt);
      updateState("saved");
    });
    return () => {
      active = false;
      mountedRef.current = false;
    };
  }, [id, version, storageGeneration, updateState]);

  return { clear, save, state, hydrated };
}
