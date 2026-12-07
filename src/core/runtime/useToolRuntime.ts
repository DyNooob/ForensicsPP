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

import { useCallback, useContext, useEffect, useRef, useState } from "react";
import type { ToolId } from "../../config/app";
import { createManagedTask, type ManagedTask } from "./managedTask";
import { createRunGuard, type RunGuard } from "./runGuard";
import { describeToolError, type ToolErrorInfo, type ToolRuntimeStatus } from "./toolLifecycle";
import { WorkspaceActivityContext, type WorkspaceActivity } from "./workspaceActivity";

export type ToolRuntimeRunContext = { signal: AbortSignal; requestId: number };
export type ToolRuntimeRunOptions = {
  stage?: string;
  recovery?: "retry" | "reset";
  /** Restart the full operation, including the caller's result commit. */
  retry?: () => void;
};
export type ToolRuntimeRunTask<T> = (ctx: ToolRuntimeRunContext) => Promise<T>;

export type ToolRuntime = {
  status: ToolRuntimeStatus;
  error: ToolErrorInfo | null;
  run: <T>(task: ToolRuntimeRunTask<T>, options?: ToolRuntimeRunOptions) => Promise<T>;
  /**
   * Publish a result only if `requestId` still owns the current run and its host
   * permits committing. Mirrors the stale-run guard previously kept in each tool's
   * `reqRef` — now a single shared contract (beta.6 §11). Capture `requestId` from the
   * `run` task context, then call `rt.commit(requestId, () => publish(...))`.
   */
  commit: <T>(requestId: number, fn: () => T) => T | undefined;
  reset: () => void;
  cancel: () => void;
  retry?: () => void;
  warn: (message: string, stage?: string) => void;
  registerDispose: (fn: () => void) => () => void;
  managed: ManagedTask;
};

/**
 * Unified tool lifecycle hook (beta.6 P0-1).
 *
 * Encapsulates the request-id guard + AbortController pattern that `BinaryTool` /
 * `FirmwareAnalyzerTool` already implement by hand, and guarantees that every in-flight
 * task is aborted when the tool unmounts (so a Worker can never outlive its host). Tool
 * authors adopt this instead of hand-rolling `requestRef` + `abortRef` and introducing
 * new private lifecycle variants. The active-tool check is supplied by the host via
 * `active`. Tools that opt into background work may publish to their own retained workspace.
 */
export function useToolRuntime(toolId: ToolId, active: boolean, { background = false } = {}): ToolRuntime {
  const reportActivity = useContext(WorkspaceActivityContext);
  const [activityId] = useState(() => Symbol());
  const reportTask = useCallback((activity: WorkspaceActivity | null) => reportActivity(activity, activityId), [activityId, reportActivity]);
  const [managed] = useState(createManagedTask);
  const mounted = useRef(true);
  const activeRef = useRef(active);
  const [guard] = useState(() => createRunGuard(() => mounted.current && (background || activeRef.current)));
  const [disposeFns] = useState(() => new Set<() => void>());
  const [status, setStatus] = useState<ToolRuntimeStatus>("idle");
  const [error, setError] = useState<ToolErrorInfo | null>(null);
  const retryOperation = useRef<(() => void) | undefined>(undefined);

  activeRef.current = active;

  useEffect(() => {
    mounted.current = true;
    return () => {
      mounted.current = false;
      retryOperation.current = undefined;
      guard.next();
      managed.abortAll();
      if (background) reportTask(null);
      for (const fn of disposeFns) {
        try {
          fn();
        } catch {
          // Disposal hooks are best-effort.
        }
      }
      disposeFns.clear();
    };
  }, [background, disposeFns, guard, managed, reportTask]);

  const cancel = useCallback(() => {
    const wasRunning = managed.activeCount > 0;
    guard.next();
    managed.abortAll();
    if (background) reportTask(wasRunning ? { state: "cancelled" } : null);
    setStatus(current => current === "running" ? "cancelled" : current);
  }, [background, guard, managed, reportTask]);

  useEffect(() => {
    if (!active && !background) cancel();
  }, [active, background, cancel]);

  const run = useCallback(
    async <T,>(task: ToolRuntimeRunTask<T>, options?: ToolRuntimeRunOptions): Promise<T> => {
      if (!mounted.current || !activeRef.current) throw new DOMException("Task cancelled", "AbortError");
      const requestId = guard.next();
      const controller = managed.register();
      retryOperation.current = options?.retry;
      setStatus("running");
      setError(null);
      if (background) reportTask({ state: "running", cancel: () => {
        if (guard.isCurrent(requestId)) cancel();
      } });
      let completion: WorkspaceActivity | null = null;
      try {
        const result = await task({ signal: controller.signal, requestId });
        if (controller.signal.aborted || !guard.isCurrent(requestId)) throw new DOMException("Task cancelled", "AbortError");
        retryOperation.current = undefined;
        completion = { state: "ready" };
        setStatus("success");
        return result;
      } catch (caught) {
        const superseded = !guard.isCurrent(requestId);
        const aborted = caught instanceof DOMException && caught.name === "AbortError";
        if (!superseded) {
          if (aborted) {
            retryOperation.current = undefined;
            setStatus("idle");
          }
          else {
            if (options?.recovery === "reset") retryOperation.current = undefined;
            completion = { state: "failed" };
            setStatus("error");
            setError(describeToolError(toolId, options?.stage ?? "analysis", caught, options?.recovery ?? "retry"));
          }
        }
        throw caught;
      } finally {
        managed.release(controller);
        if (background && guard.isCurrent(requestId)) reportTask(completion);
      }
    },
    [background, cancel, guard, managed, reportTask, toolId]
  );

  const commit = useCallback(
    <T,>(requestId: number, fn: () => T): T | undefined => guard.commit(requestId, fn),
    [guard]
  );

  const reset = useCallback(() => {
    retryOperation.current = undefined;
    cancel();
    if (background) reportTask(null);
    setStatus("idle");
    setError(null);
  }, [background, cancel, reportTask]);

  const warn = useCallback(
    (message: string, stage = "analysis") => {
      setStatus("warning");
      setError(describeToolError(toolId, stage, message, "retry"));
    },
    [toolId]
  );

  const registerDispose = useCallback((fn: () => void) => {
    disposeFns.add(fn);
    return () => {
      disposeFns.delete(fn);
    };
  }, [disposeFns]);

  const retry = status === "cancelled" || status === "error" ? retryOperation.current : undefined;
  return { status, error, run, commit, reset, cancel, retry, warn, registerDispose, managed };
}

/**
 * Lightweight stale-run guard for tools that do not route their analysis through
 * `useToolRuntime.run` (e.g. they manage their own worker via a private AbortController).
 * Returns the same {@link RunGuard} contract: call `guard.next()` once per analysis, then
 * `guard.commit(id, () => publish(...))` to publish only the current run's result.
 */
export function useStaleRunGuard(active: boolean): RunGuard {
  const activeRef = useRef(active);
  activeRef.current = active;
  const [guard] = useState(() => createRunGuard(() => activeRef.current));
  return guard;
}
