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

import type { ToolId } from "../../config/app";
import { policyOf } from "./resourcePolicy";

/**
 * Keep the active and protected workspaces, along with Home once it has opened.
 * Release inactive dispose-on-switch tools before trimming the oldest eligible
 * workspaces. The limit can be exceeded if every workspace is protected.
 * The list is ordered from least to most recently active.
 */
export function resolveRetainedTools(
  activeTool: ToolId | null,
  mountedTools: readonly ToolId[],
  maxMounted: number,
  protectedTools: readonly ToolId[] = []
): ToolId[] {
  const protectedWorkspaces = new Set(protectedTools);
  const ordered = mountedTools.filter(
    (tool) => tool !== activeTool && (protectedWorkspaces.has(tool) || policyOf(tool) !== "dispose-on-switch")
  );
  if (activeTool) ordered.push(activeTool);

  if (ordered.length <= maxMounted) return ordered;

  const droppable = ordered.filter((tool) => tool !== activeTool && tool !== "home" && !protectedWorkspaces.has(tool));
  const remove = new Set(droppable.slice(0, ordered.length - maxMounted));
  return ordered.filter((tool) => !remove.has(tool));
}
