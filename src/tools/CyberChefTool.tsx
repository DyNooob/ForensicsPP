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
import { ExportOutlined, FullscreenExitOutlined, FullscreenOutlined, ReloadOutlined } from "@ant-design/icons";
import { AButton, ASelect } from "../components/ui";
import type { Translation } from "../i18n";
import cyberChef from "../config/cyberchef.json";

const starterRecipes = {
  base64: "From_Base64('A-Za-z0-9%2B/%3D',true,false)",
  url: "URL_Decode(false)",
  hex: "To_Hex('Space',0)",
} as const;

type LoadState = "loading" | "slow" | "failed" | "ready";

export function CyberChefTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const resourceBase = (import.meta.env as { VITE_ASSET_CDN_URL?: string }).VITE_ASSET_CDN_URL;
  const frameUrl = new URL(resourceBase ? `${resourceBase}/${cyberChef.entry}` : `${import.meta.env.BASE_URL}${cyberChef.entry}`, window.location.href);
  const cyberChefUrl = frameUrl.href;
  const frameOrigin = frameUrl.origin;
  const isFileFrame = frameUrl.protocol === "file:";
  const panelRef = React.useRef<HTMLDivElement>(null);
  const frameRef = React.useRef<HTMLIFrameElement>(null);
  const [fullScreen, setFullScreen] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);
  const [loadState, setLoadState] = React.useState<LoadState>("loading");
  const [reloadPrompt, setReloadPrompt] = React.useState(false);
  const [frameKey, setFrameKey] = React.useState(0);
  const [recipe, setRecipe] = React.useState<keyof typeof starterRecipes | "">("");
  const [hasActivated, setHasActivated] = React.useState(active);
  const ready = loadState === "ready";
  const exitExpanded = React.useCallback(() => {
    setExpanded(false);
    panelRef.current?.querySelector<HTMLButtonElement>(".chef-expand-button")?.focus();
  }, []);

  React.useEffect(() => {
    const sync = () => setFullScreen(Boolean(panelRef.current && document.fullscreenElement === panelRef.current));
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);
  React.useEffect(() => {
    if (active) {
      setHasActivated(true);
      return;
    }
    setExpanded(false);
    setReloadPrompt(false);
    if (panelRef.current && document.fullscreenElement === panelRef.current) {
      void document.exitFullscreen().catch(() => {});
    }
  }, [active]);
  const toggleFullScreen = async () => {
    const panel = panelRef.current;
    if (!panel) return;
    if (expanded) {
      exitExpanded();
      return;
    }
    if (document.fullscreenElement === panel) {
      await document.exitFullscreen().catch(() => {});
      return;
    }
    try {
      if (document.fullscreenEnabled && panel.requestFullscreen) {
        await panel.requestFullscreen();
        return;
      }
    } catch {
      // Some embedded browsers restrict native fullscreen.
    }
    setExpanded(true);
  };
  const openWindow = () => {
    const width = Math.min(window.screen.availWidth, 1440);
    const height = Math.min(window.screen.availHeight, 900);
    window.open(cyberChefUrl, "_blank", `popup,noopener,noreferrer,width=${width},height=${height}`);
  };
  const recipeUrl = recipe ? new URL(cyberChefUrl) : null;
  if (recipeUrl && recipe) recipeUrl.hash = `recipe=${starterRecipes[recipe]}`;

  React.useLayoutEffect(() => {
    const onFrameMessage = (event: MessageEvent) => {
      const child = frameRef.current?.contentWindow;
      const originMatches = isFileFrame ? event.origin === "null" || event.origin === "file://" : event.origin === frameOrigin;
      if (!child || event.source !== child || !originMatches) return;
      if (event.data === "forensicspp:cyberchef-ready") setLoadState("ready");
      if (event.data === "forensicspp:cyberchef-failed") setLoadState("failed");
      if (event.data === "forensicspp:cyberchef-escape" && expanded) exitExpanded();
    };
    window.addEventListener("message", onFrameMessage);
    return () => window.removeEventListener("message", onFrameMessage);
  }, [frameOrigin, isFileFrame, expanded, exitExpanded]);

  React.useEffect(() => {
    if (!hasActivated || loadState !== "loading") return;
    const timeout = window.setTimeout(() => {
      setLoadState(state => state === "loading" ? "slow" : state);
    }, 8000);
    return () => window.clearTimeout(timeout);
  }, [hasActivated, loadState, frameKey]);

  React.useEffect(() => {
    if (!expanded) return;
    const exitOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) exitExpanded();
    };
    document.addEventListener("keydown", exitOnEscape);
    return () => document.removeEventListener("keydown", exitOnEscape);
  }, [expanded, exitExpanded]);

  const reload = () => {
    setReloadPrompt(false);
    setLoadState("loading");
    setFrameKey((value) => value + 1);
  };

  return (
    <div className={`cyberchef-panel${expanded && active ? " is-expanded" : ""}`} ref={panelRef}>
      <div className="chef-toolbar">
        <div className="chef-window-actions">
          <AButton className="chef-expand-button" variant="filled" aria-pressed={fullScreen || expanded}
            icon={fullScreen || expanded ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
            onClick={() => void toggleFullScreen()}>
            {fullScreen ? t.cyberChefExitFullScreen : expanded ? t.cyberChefExitExpanded : t.cyberChefFullScreen}
          </AButton>
          <AButton href={cyberChefUrl} target="_blank" rel="noopener noreferrer" variant="outlined" icon={<ExportOutlined />}>
            {t.openCyberChef}
          </AButton>
          <AButton variant="outlined" onClick={openWindow}>{t.cyberChefNewWindow}</AButton>
          <AButton className="chef-reload" variant="text" icon={<ReloadOutlined />} aria-label={t.cyberChefReload} title={t.cyberChefReload}
            aria-expanded={reloadPrompt} onClick={() => ready ? setReloadPrompt(current => !current) : reload()} />
        </div>
        <div className="chef-recipe-actions">
          <ASelect className="chef-recipe-picker" aria-label={t.cyberChefRecipe} placeholder={t.cyberChefRecipe}
            getPopupContainer={(trigger) => trigger.parentElement ?? trigger}
            value={recipe || undefined} onChange={(value) => setRecipe(value as typeof recipe)}
            options={[
              { value: "base64", label: t.cyberChefRecipeBase64 },
              { value: "url", label: t.cyberChefRecipeUrl },
              { value: "hex", label: t.cyberChefRecipeHex },
            ]} />
          <AButton variant="outlined" {...(recipeUrl ? { href: recipeUrl.href, target: "_blank", rel: "noopener noreferrer" } : { disabled: true })}>
            {t.cyberChefOpenRecipe}
          </AButton>
        </div>
        {reloadPrompt && <div className="chef-reload-confirm">
          <span role="status">{t.cyberChefReloadPrompt}</span>
          <AButton variant="outlined" onClick={reload}>{t.cyberChefReload}</AButton>
          <AButton variant="text" onClick={() => setReloadPrompt(false)}>{t.cyberChefKeepWorking}</AButton>
        </div>}
        {ready && <p className="chef-pan-hint">{t.cyberChefPan}</p>}
      </div>
      <div className="cyberchef-stage" data-load-state={loadState}>
        {hasActivated && (
          <iframe
            key={frameKey}
            ref={frameRef}
            className={ready ? "is-loaded" : ""}
            title="CyberChef"
            src={cyberChefUrl}
            aria-hidden={!ready}
            tabIndex={ready ? 0 : -1}
            onLoad={(event) => {
              // A host can serve its ordinary app shell for a missing iframe URL.
              if (isFileFrame || frameOrigin !== window.location.origin) return;
              const page = event.currentTarget.contentDocument;
              if (page && page.URL !== "about:blank" && (page.title !== "CyberChef" || !page.getElementById("input-text"))) {
                setLoadState("failed");
              }
            }}
          />
        )}
        {hasActivated && loadState === "loading" && (
          <div className="cyberchef-loader" role="status">
            <div className="chef-loader-orbit" aria-hidden="true">
              <span className="chef-loader-ring" />
              <span className="chef-loader-ring chef-loader-ring-2" />
              <svg className="chef-loader-glyph" viewBox="0 0 48 48" fill="none">
                <path
                  d="M24 5c-5.5 0-10 4.2-10.4 9.5C9.9 15.7 7 19 7 23.1 7 28 11.2 32 16.4 32h15.2C36.8 32 41 28 41 23.1c0-4.1-2.9-7.4-6.6-8.6C34 9.2 29.5 5 24 5Z"
                  fill="var(--app-primary)" opacity="0.18"
                />
                <path
                  d="M24 5c-5.5 0-10 4.2-10.4 9.5C9.9 15.7 7 19 7 23.1 7 28 11.2 32 16.4 32h15.2C36.8 32 41 28 41 23.1c0-4.1-2.9-7.4-6.6-8.6C34 9.2 29.5 5 24 5Z"
                  stroke="var(--app-primary)" strokeWidth="2.2" strokeLinejoin="round"
                />
                <path d="M16 32v5.5A3.5 3.5 0 0 0 19.5 41h9a3.5 3.5 0 0 0 3.5-3.5V32" stroke="var(--app-primary)" strokeWidth="2.2" strokeLinecap="round" />
                <circle className="chef-loader-spark" cx="24" cy="20" r="2.6" fill="var(--app-primary)" />
              </svg>
            </div>
            <div className="chef-loader-text">
              <strong>{t.cyberChefLoading}</strong>
              <span>{t.cyberChefLoadingHint}</span>
            </div>
            <div className="chef-loader-bar" aria-hidden="true"><span /></div>
          </div>
        )}
        {hasActivated && (loadState === "failed" || loadState === "slow") && (
          <div className="cyberchef-loader">
            <div className="chef-loader-text" role="status">
              <strong>{loadState === "failed" ? t.cyberChefFailed : t.cyberChefSlow}</strong>
              <span>{t.cyberChefHint}</span>
            </div>
            <AButton className="chef-retry" variant="filled" icon={<ReloadOutlined />} onClick={reload}>{t.cyberChefReload}</AButton>
          </div>
        )}
      </div>
    </div>
  );
}
