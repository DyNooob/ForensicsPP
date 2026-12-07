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

import type { ReactNode } from "react";
import { Modal } from "antd";
import { CertificateDetailsList, CopyableValue, MetadataList } from "../../components/CertificateDetails";
import type { Translation } from "../../i18n";
import type { PcapTlsHandshake } from "../../models";

export function PcapTlsDetails({ item, t, onClose, onOpened, onClosed, frameLink }: {
  item: PcapTlsHandshake | null;
  t: Translation;
  onClose: () => void;
  onOpened: () => void;
  onClosed: () => void;
  frameLink: (number: number, label?: ReactNode) => ReactNode;
}) {
  const [fingerprintType, digest, input] = item?.type === "ServerHello"
    ? ["JA3S", item.ja3sHash, item.ja3s] as const
    : ["JA3", item?.ja3Hash, item?.ja3] as const;
  const frames = item?.frameNumbers;
  const firstFrame = frames?.[0] ?? item?.packetNo;
  const lastFrame = frames?.at(-1);
  return (
    <Modal open={item !== null} title={item ? `TLS · ${item.type}` : "TLS"} onCancel={onClose}
      afterOpenChange={(open) => { if (open) onOpened(); else onClosed(); }}
      footer={null} width={680} className="pcap-tls-modal" focusTriggerAfterClose destroyOnHidden>
      {item && <div className="pcap-tls-modal-content">
        {firstFrame != null && <div className="pcap-tls-modal-frames">
          <span>{t.packets}</span>
          {frameLink(firstFrame, `#${firstFrame}`)}
          {lastFrame !== undefined && lastFrame !== firstFrame && <>– {frameLink(lastFrame, `#${lastFrame}`)}</>}
        </div>}
        <MetadataList fields={[
          [t.pcapTlsRecordVersion, item.recordVersion],
          [item.type === "ClientHello" ? t.pcapTlsClientVersions : t.pcapTlsSelectedVersion, item.negotiatedVersion],
          ["SNI", item.sni],
          ["ALPN", item.alpn.join(", ")],
          [t.pcapTlsCipherSuites, item.cipherSuites.join(", ")],
          [t.pcapTlsExtensions, item.extensions.join(", ")],
        ]} />
        {(digest || input) && <section className="pcap-tls-details-section" aria-label={fingerprintType}>
          {digest && <CopyableValue label={fingerprintType} value={digest} copyLabel={`${t.copy} ${fingerprintType}`} t={t} />}
          {input && <CopyableValue label={t.pcapTlsFingerprintInput} value={input} copyLabel={`${t.copy} · ${t.pcapTlsFingerprintInput}`} t={t} />}
        </section>}
        {item.type === "Certificate" && <section className="pcap-tls-details-section pcap-tls-certificates">
          <h3>{t.certificates}</h3>
          {item.certificatesPartial && <p className="inline-note">{t.pcapTlsPartialCertificates}</p>}
          {item.certificates.length ? <CertificateDetailsList certificates={item.certificates} t={t} /> : <p className="inline-note">{t.pcapTlsEmptyCertificates}</p>}
        </section>}
      </div>}
    </Modal>
  );
}
