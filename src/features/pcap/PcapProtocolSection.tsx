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
import { AButton } from "../../components/ui";
import type { Translation } from "../../i18n";
import type { ProtocolKind, ProtocolPage } from "./protocolDirectory";

export function PcapProtocolSection({ t, kind, page, onPageChange, children }: {
  t: Translation;
  kind: ProtocolKind;
  page: ProtocolPage<unknown>;
  onPageChange: (kind: ProtocolKind, index: number) => void;
  children: React.ReactNode;
}) {
  const content = React.useRef<HTMLDivElement>(null);
  const input = React.useRef<HTMLInputElement>(null);
  const [draft, setDraft] = React.useState<string | null>(null);
  const [invalid, setInvalid] = React.useState(false);
  const errorId = React.useId();
  const headingId = React.useId();
  const protocol = kind.toUpperCase();
  const { index, pageCount, total, first, rows } = page;
  const label = `${protocol} · ${t.page}`;

  React.useLayoutEffect(() => {
    const scrollable = content.current?.firstElementChild;
    if (scrollable) scrollable.scrollTop = 0;
    setDraft(null);
    setInvalid(false);
  }, [index, rows]);

  const select = (pageIndex: number) => {
    setDraft(null);
    setInvalid(false);
    onPageChange(kind, pageIndex);
  };
  const step = (direction: -1 | 1) => {
    const destination = index + direction;
    if (destination === 0 || destination === pageCount - 1) input.current?.focus();
    select(destination);
  };
  const jump = (event: React.FormEvent<HTMLFormElement>) => {
    event.preventDefault();
    const value = draft?.trim() ?? String(index + 1);
    const pageNumber = /^[0-9]+$/.test(value) ? Number(value) : NaN;
    if (!Number.isSafeInteger(pageNumber) || pageNumber < 1 || pageNumber > pageCount) {
      setInvalid(true);
      input.current?.focus();
      return;
    }
    select(pageNumber - 1);
  };
  const displayedRange = pageCount > 1
    ? `${(first + 1).toLocaleString()}–${(first + rows.length).toLocaleString()} / ${total.toLocaleString()}`
    : total.toLocaleString();

  return (
    <section className="pcap-protocol-section" aria-labelledby={headingId} data-protocol={kind}>
      <div className="pcap-protocol-heading">
        <strong id={headingId}>{protocol}</strong>
        <span role="status">{displayedRange}</span>
        {pageCount > 1 && (
          <nav className="pcap-protocol-pagination" aria-label={label}>
            <AButton variant="outlined" icon={<LeftOutlined aria-hidden="true" />} aria-label={t.previous} title={t.previous}
              disabled={index === 0} onClick={() => step(-1)} />
            <form onSubmit={jump}>
              <input ref={input} className="text-input" aria-label={label} aria-invalid={invalid}
                aria-describedby={invalid ? errorId : undefined} inputMode="numeric" value={draft ?? String(index + 1)}
                onChange={(event) => { setDraft(event.currentTarget.value); setInvalid(false); }} />
              <span>/ {pageCount.toLocaleString()}</span>
              <AButton variant="text" htmlType="submit">{t.pcapIndexJump}</AButton>
            </form>
            <AButton variant="outlined" icon={<RightOutlined aria-hidden="true" />} aria-label={t.next} title={t.next}
              disabled={index === pageCount - 1} onClick={() => step(1)} />
          </nav>
        )}
      </div>
      {invalid && <p id={errorId} className="analysis-text-warn pcap-protocol-page-error" role="alert">
        {t.pcapProtocolPageRange.replace("{count}", pageCount.toLocaleString())}
      </p>}
      <div className="pcap-protocol-results" ref={content}>{children}</div>
    </section>
  );
}
