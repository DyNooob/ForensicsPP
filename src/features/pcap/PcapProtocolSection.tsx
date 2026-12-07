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
import { LeftOutlined, RightOutlined } from "@ant-design/icons";
import { ResultPositionJump } from "../../components/PageJump";
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import { revealPcapFrame } from "./frameNavigation";
import type { ProtocolKind, ProtocolPage } from "./protocolDirectory";

const primaryRecord: Record<ProtocolKind, string> = {
  http: ".pcap-http-message",
  dns: ".pcap-dns-meta .pcap-packet-toggle",
  tls: ".pcap-tls-details-button",
};

export function focusPcapProtocol(root: HTMLElement | null, kind: ProtocolKind, focusRecord = false) {
  const section = root?.querySelector<HTMLElement>(`[data-protocol="${kind}"]`);
  if (!section) return null;
  const button = focusRecord ? section.querySelector<HTMLButtonElement>(primaryRecord[kind]) : null;
  if (button) {
    const scroll = button.closest<HTMLElement>(".table-scroll");
    if (scroll) revealPcapFrame(scroll, button, { align: "nearest" });
    else {
      button.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
      button.focus({ preventScroll: true });
    }
  } else {
    section.scrollIntoView({ block: "start", inline: "nearest", behavior: "instant" });
    section.querySelector<HTMLElement>(".pcap-protocol-heading > strong")?.focus({ preventScroll: true });
  }
  return button;
}

export function PcapProtocolSection({ t, kind, page, onPageChange, children }: {
  t: Translation;
  kind: ProtocolKind;
  page: ProtocolPage<unknown>;
  onPageChange: (kind: ProtocolKind, index: number) => void;
  children: React.ReactNode;
}) {
  const content = React.useRef<HTMLDivElement>(null);
  const pager = React.useRef<HTMLElement>(null);
  const headingId = React.useId();
  const protocol = kind.toUpperCase();
  const { index, pageCount, total, first, rows } = page;
  const label = `${protocol} · ${t.page}`;

  React.useLayoutEffect(() => {
    const scrollable = content.current?.firstElementChild;
    if (scrollable) scrollable.scrollTop = 0;
  }, [index, rows]);

  const step = (direction: -1 | 1) => {
    const destination = index + direction;
    if (destination === 0 || destination === pageCount - 1) pager.current?.querySelector("input")?.focus({ preventScroll: true });
    onPageChange(kind, destination);
  };
  const displayedRange = pageCount > 1
    ? `${(first + 1).toLocaleString()}–${(first + rows.length).toLocaleString()} / ${total.toLocaleString()}`
    : total.toLocaleString();

  return (
    <section className="pcap-protocol-section" aria-labelledby={headingId} data-protocol={kind}>
      <div className="pcap-protocol-heading">
        <strong id={headingId} tabIndex={-1}>{protocol}</strong>
        <span role="status">{displayedRange}</span>
        {pageCount > 1 && (
          <nav ref={pager} className="pcap-protocol-pagination" aria-label={label}>
            <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous} title={t.previous}
              disabled={index === 0} onClick={() => step(-1)} />
            <ResultPositionJump className="pcap-protocol-page-jump" position={index} count={pageCount} scope={page}
              label={label} action={t.jump_to_result_page} range={t.pcapProtocolPageRange}
              onJump={pageIndex => onPageChange(kind, pageIndex)} />
            <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next} title={t.next}
              disabled={index === pageCount - 1} onClick={() => step(1)} />
          </nav>
        )}
      </div>
      <div className="pcap-protocol-results" ref={content}>{children}</div>
    </section>
  );
}
