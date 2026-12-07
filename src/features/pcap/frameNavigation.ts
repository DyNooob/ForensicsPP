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

import type { KeyboardEvent } from "react";

export function pcapSearchAction(event: KeyboardEvent<HTMLInputElement>, count: number) {
  if (!count || event.repeat || event.nativeEvent.isComposing || event.nativeEvent.keyCode === 229
    || event.altKey || event.ctrlKey || event.metaKey || event.shiftKey) return;
  if (event.key === "ArrowDown") return "focus";
  if (event.key === "Enter" && count === 1) return "open";
}

export function revealPcapFrame(scroller: HTMLElement, button: HTMLElement, { focus = true, align = "start" }: {
  focus?: boolean;
  align?: "start" | "nearest";
} = {}) {
  const row = button.closest("tr");
  if (!row) return;
  if (align === "nearest") row.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
  else scroller.scrollIntoView({ block: "start", inline: "nearest" });
  const headerHeight = scroller.querySelector("thead")?.getBoundingClientRect().height ?? 0;
  const aboveHeader = row.getBoundingClientRect().top - scroller.getBoundingClientRect().top - headerHeight - scroller.clientTop;
  if (align === "start" || aboveHeader < 0) scroller.scrollTop += aboveHeader;
  if (focus) button.focus({ preventScroll: true });
}

export function revealPcapResultRow(scroller: HTMLElement, control: HTMLElement) {
  revealPcapFrame(scroller, control, { align: "nearest" });
}

export function revealPcapPage(pager: HTMLElement | null, scroller: HTMLElement, firstFrame: HTMLButtonElement | null) {
  scroller.scrollTop = 0;
  (pager ?? scroller).scrollIntoView({ block: "start", inline: "nearest" });
  const focused = scroller.ownerDocument.activeElement;
  if (!pager?.contains(focused) || (focused instanceof HTMLButtonElement && focused.disabled)) {
    firstFrame?.focus({ preventScroll: true });
  }
}

const sourceScrollRegions = ".table-scroll, .pcap-extracted-scroll, .pcap-stream-output, .pcap-http-groups, .pcap-http-modal-inner";
const sourceButtonLabel = (button: HTMLElement) => button.getAttribute("aria-label") || button.textContent?.trim();
const matchingButtons = (container: ParentNode, label: string | undefined) =>
  Array.from(container.querySelectorAll<HTMLButtonElement>("button")).filter((button) => sourceButtonLabel(button) === label);

export function capturePcapSource(root: HTMLElement, button: HTMLElement) {
  const modal = button.closest<HTMLElement>(".pcap-tls-modal");
  const label = sourceButtonLabel(button);
  return {
    tlsDialog: modal !== null,
    label,
    occurrence: matchingButtons(modal ?? root, label).findIndex((candidate) => candidate === button),
    outerTop: root.closest(".tool-body")?.scrollTop ?? 0,
    scroll: Array.from(root.querySelectorAll<HTMLElement>(sourceScrollRegions), (node) => ({ top: node.scrollTop, left: node.scrollLeft })),
    openDetails: Array.from(root.querySelectorAll("details"), (node) => node.open),
    dialogTop: modal?.closest(".ant-modal-wrap")?.scrollTop ?? 0,
    dialogBodyTop: modal?.querySelector(".ant-modal-body")?.scrollTop ?? 0,
  };
}

export type PcapSourcePosition = ReturnType<typeof capturePcapSource>;

export function restorePcapSource(root: HTMLElement, position: PcapSourcePosition) {
  root.querySelectorAll("details").forEach((node, index) => {
    node.open = position.openDetails[index] ?? false;
  });
  root.querySelectorAll<HTMLElement>(sourceScrollRegions).forEach((node, index) => {
    const saved = position.scroll[index];
    if (saved) node.scrollTo({ ...saved, behavior: "instant" });
  });
  root.closest(".tool-body")?.scrollTo({ top: position.outerTop, behavior: "instant" });
  if (position.tlsDialog) return;
  const button = matchingButtons(root, position.label)[position.occurrence];
  if (button?.getClientRects().length) button.focus({ preventScroll: true });
  else root.querySelector<HTMLButtonElement>(".pcap-simple-tabs button[data-selected='true']")?.focus();
}

export function restorePcapTlsSource(position: PcapSourcePosition) {
  const modal = document.querySelector<HTMLElement>(".pcap-tls-modal");
  if (!modal) return;
  modal.closest(".ant-modal-wrap")?.scrollTo({ top: position.dialogTop, behavior: "instant" });
  modal.querySelector(".ant-modal-body")?.scrollTo({ top: position.dialogBodyTop, behavior: "instant" });
  matchingButtons(modal, position.label)[position.occurrence]?.focus({ preventScroll: true });
}
