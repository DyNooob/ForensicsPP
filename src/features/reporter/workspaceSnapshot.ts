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

import { compactReportText } from "../../utils/appGuards";

const REPORT_LIMIT = 24_000;
const FIELD_LIMIT = 8_000;

function isVisible(element: HTMLElement) {
  return !element.closest("[hidden]") && element.getClientRects().length > 0 && getComputedStyle(element).visibility === "visible";
}

export function captureWorkspaceSnapshot(
  root: HTMLElement | undefined,
  labels: { input: string; output: string; truncated: string }
) {
  if (!root || !isVisible(root)) return "";
  const privateWorkspace = "[data-report-private-workspace]";
  if (root.matches(privateWorkspace) || root.querySelector(privateWorkspace)) return "";
  const marker = `[${labels.truncated}]`;
  const textFields = Array.from(root.querySelectorAll<HTMLTextAreaElement>("textarea:not([data-report-private])"))
    .filter((field) => isVisible(field) && field.value.trim())
    .sort((left, right) => Number(right.readOnly) - Number(left.readOnly));
  const hasFilledInput = Array.from(root.querySelectorAll<HTMLInputElement>(
    'input:is([type="text"], [type="search"], [type="number"], [type="url"], [type="email"], :not([type]))'
  )).some((field) => !field.closest("[data-report-private]") && isVisible(field) && field.value.trim());
  const hasLoadedFile = Array.from(root.querySelectorAll<HTMLInputElement>('input[type="file"]'))
    .some((field) => field.files?.length);
  const hasOutput = Array.from(root.querySelectorAll<HTMLElement>(
    "table tbody tr, pre, code, img, .tool-result, .result-panel, [data-report-output]"
  )).some((element) => isVisible(element) && (element.textContent?.trim() || element.tagName === "IMG"));
  if (!textFields.length && !hasFilledInput && !hasLoadedFile && !hasOutput) return "";

  const sections = textFields.map((field) => {
    const label = field.getAttribute("aria-label") || (field.readOnly ? labels.output : labels.input);
    const value = field.value.length > FIELD_LIMIT ? `${field.value.slice(0, FIELD_LIMIT)}\n${marker}` : field.value;
    return `${label}\n${value}`;
  });
  const workspace = compactReportText(root.innerText, REPORT_LIMIT, marker);
  if (!sections.length) return workspace;
  if (workspace) sections.push(workspace);
  const snapshot = sections.join("\n\n");
  return snapshot.length > REPORT_LIMIT ? `${snapshot.slice(0, REPORT_LIMIT)}\n\n${marker}` : snapshot;
}

export function workspaceSnapshotMarkdown(content: string) {
  let fenceLength = 3;
  for (const match of content.matchAll(/`{3,}/g)) {
    fenceLength = Math.max(fenceLength, match[0].length + 1);
  }
  const fence = "`".repeat(fenceLength);
  return `${fence}text\n${content}\n${fence}`;
}
