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

export function revealPcapFrame(scroller: HTMLElement, button: HTMLButtonElement) {
  const row = button.closest("tr");
  if (!row) return;
  scroller.scrollIntoView({ block: "start", inline: "nearest" });
  const headerHeight = scroller.querySelector("thead")?.getBoundingClientRect().height ?? 0;
  scroller.scrollTop += row.getBoundingClientRect().top - scroller.getBoundingClientRect().top - headerHeight - scroller.clientTop;
  button.focus({ preventScroll: true });
}

export function revealPcapPage(pager: HTMLElement | null, scroller: HTMLElement, firstFrame: HTMLButtonElement | null) {
  scroller.scrollTop = 0;
  (pager ?? scroller).scrollIntoView({ block: "start", inline: "nearest" });
  const focused = scroller.ownerDocument.activeElement;
  if (!pager?.contains(focused) || (focused instanceof HTMLButtonElement && focused.disabled)) {
    firstFrame?.focus({ preventScroll: true });
  }
}
