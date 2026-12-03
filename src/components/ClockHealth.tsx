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
import { Modal } from "antd";
import { AButton } from "./ui";
import { probeSiteClock, type SiteClockSample } from "../utils/clock";
import { copyText } from "../utils/clipboard";
import type { Lang } from "../models";

const REFRESH_INTERVAL = 10 * 60 * 1_000;
const MAX_SAMPLE_AGE = 12 * 60 * 1_000;
const offlineBuild = (import.meta.env as { VITE_OFFLINE?: boolean }).VITE_OFFLINE;
const readClock = () => ({ wall: Date.now(), tick: performance.now() });

export function ClockHealth({ lang }: { lang: Lang }) {
  const zh = lang === "zh";
  const locale = zh ? "zh-CN" : "en-GB";
  const siteClockAllowed = !offlineBuild && /^https?:$/.test(window.location.protocol);
  const [now, setNow] = React.useState(readClock);
  const [sample, setSample] = React.useState<SiteClockSample | null>(null);
  const [checking, setChecking] = React.useState(false);
  const [open, setOpen] = React.useState(false);
  const [copyFailed, setCopyFailed] = React.useState(false);
  const request = React.useRef<AbortController | null>(null);
  const lastAttempt = React.useRef(-Infinity);

  const check = React.useCallback(async () => {
    if (!siteClockAllowed || !navigator.onLine || request.current) return;
    const controller = new AbortController();
    request.current = controller;
    lastAttempt.current = performance.now();
    setChecking(true);
    try {
      const target = new URL(`${import.meta.env.BASE_URL}clock-probe.json`, window.location.href);
      const next = await probeSiteClock(target, controller.signal);
      if (!controller.signal.aborted) {
        setNow(readClock());
        setSample(next);
      }
    } catch {
      if (!controller.signal.aborted) setSample(null);
    } finally {
      if (request.current === controller) {
        request.current = null;
        setChecking(false);
      }
    }
  }, [siteClockAllowed]);

  React.useEffect(() => {
    const update = () => {
      if (!document.hidden) setNow(readClock());
    };
    const verify = () => {
      if (!document.hidden) void check();
    };
    const show = () => {
      update();
      if (performance.now() - lastAttempt.current >= REFRESH_INTERVAL) verify();
    };
    const goOffline = () => {
      request.current?.abort();
      request.current = null;
      setChecking(false);
      setSample(null);
    };
    const tick = window.setInterval(update, 1_000);
    const initial = siteClockAllowed ? window.setTimeout(verify, 1_600) : undefined;
    const refresh = siteClockAllowed ? window.setInterval(verify, REFRESH_INTERVAL) : undefined;
    document.addEventListener("visibilitychange", show);
    if (siteClockAllowed) {
      window.addEventListener("online", verify);
      window.addEventListener("offline", goOffline);
    }
    return () => {
      window.clearInterval(tick);
      window.clearTimeout(initial);
      window.clearInterval(refresh);
      document.removeEventListener("visibilitychange", show);
      window.removeEventListener("online", verify);
      window.removeEventListener("offline", goOffline);
      request.current?.abort();
      request.current = null;
    };
  }, [check, siteClockAllowed]);

  const wallAge = sample ? now.wall - sample.checkedAt : 0;
  const monotonicAge = sample ? now.tick - sample.checkedTick : 0;
  const reference = sample && wallAge >= 0 && monotonicAge >= 0 && monotonicAge < MAX_SAMPLE_AGE
    && Math.abs(wallAge - monotonicAge) <= 1_000 ? sample : null;
  const shownAt = now.wall + (reference?.offsetMs ?? 0);
  const warn = reference !== null && Math.abs(reference.offsetMs) > 2_000;
  const status = warn ? "warn" : reference ? "ok" : checking ? "checking" : "unavailable";
  const format = React.useMemo(() => ({
    time: new Intl.DateTimeFormat(locale, { hour: "2-digit", minute: "2-digit", second: "2-digit", hourCycle: "h23" }),
    date: new Intl.DateTimeFormat(locale, { month: "2-digit", day: "2-digit" }),
    local: new Intl.DateTimeFormat(locale, { dateStyle: "medium", timeStyle: "medium", hourCycle: "h23" }),
    seconds: new Intl.NumberFormat(locale, { maximumFractionDigits: 1, signDisplay: "exceptZero" }),
  }), [locale]);
  const utc = new Date(now.wall).toISOString().replace(/\.\d{3}Z$/, "Z");
  const title = zh ? "时间与校准" : "Clock details";
  const source = reference ? (zh ? "站点参考" : "SITE") : (zh ? "本机" : "LOCAL");
  const copyUtc = async () => setCopyFailed(!await copyText(utc));

  return <>
    <button
      type="button"
      className={`top-clock top-clock--${status}`}
      onClick={() => { setCopyFailed(false); setOpen(true); }}
      title={`${title} · ${source}`}
      aria-label={`${title} · ${source}`}
      aria-haspopup="dialog"
      aria-expanded={open}
    >
      <span className="top-clock__dot" aria-hidden="true" />
      <span className="top-clock__source">{source}</span>
      <span className="top-clock__date">{format.date.format(shownAt)}</span>
      <strong>{format.time.format(shownAt)}</strong>
      {warn && <span className="top-clock__warning">{zh ? "时间偏差" : "Clock skew"}</span>}
    </button>
    <Modal title={title} open={open} onCancel={() => setOpen(false)} footer={null} width={420} className="clock-details-modal">
      <dl className="clock-details">
        <div><dt>{zh ? "本机时间" : "Computer time"}</dt><dd>{format.local.format(now.wall)}</dd></div>
        <div><dt>{zh ? "本机 UTC" : "Computer time in UTC"}</dt><dd><code>{utc}</code></dd></div>
        {siteClockAllowed && <div><dt>{zh ? "站点参考时间" : "Site time estimate"}</dt><dd>
          {reference ? format.local.format(shownAt) : checking ? (zh ? "正在校验…" : "Checking…") : (zh ? "暂无可靠样本" : "No reliable sample")}
        </dd></div>}
        {reference && <div><dt>{zh ? "站点参考与本机的偏差" : "Site time minus computer time"}</dt>
          <dd>{format.seconds.format(reference.offsetMs / 1_000)} {zh ? "秒" : "s"}</dd></div>}
      </dl>
      <p className="clock-details-note">{siteClockAllowed
        ? (zh ? "站点参考来自托管响应的 HTTP Date，精度受缓存和网络延迟影响。" : "The site estimate uses the hosting response’s HTTP Date. Caches and latency affect its accuracy.")
        : (zh ? "离线版使用本机时间。" : "The offline edition uses the computer clock.")}</p>
      <div className="button-row clock-details-actions">
        <AButton variant="filled" onClick={() => void copyUtc()}>{zh ? "复制 UTC" : "Copy UTC"}</AButton>
        {siteClockAllowed && <AButton variant="outlined" loading={checking} onClick={() => void check()}>
          {zh ? "重新校验" : "Check again"}
        </AButton>}
      </div>
      {copyFailed && <p className="clock-details-note" role="status">{zh ? "请选中上方 UTC 时间手动复制。" : "Select the UTC value above to copy it."}</p>}
    </Modal>
  </>;
}
