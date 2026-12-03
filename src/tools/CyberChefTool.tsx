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

export function CyberChefTool({ t, active = true }: { t: Translation; active?: boolean }) {
  const resourceBase = (import.meta.env as { VITE_ASSET_CDN_URL?: string }).VITE_ASSET_CDN_URL;
  const cyberChefUrl = resourceBase ? `${resourceBase}/${cyberChef.entry}` : new URL(`${import.meta.env.BASE_URL}${cyberChef.entry}`, window.location.href).href;
  const panelRef = React.useRef<HTMLDivElement>(null);
  const frameRef = React.useRef<HTMLIFrameElement>(null);
  const [fullScreen, setFullScreen] = React.useState(false);
  const [expanded, setExpanded] = React.useState(false);
  React.useEffect(() => {
    const sync = () => setFullScreen(Boolean(panelRef.current && document.fullscreenElement === panelRef.current));
    document.addEventListener("fullscreenchange", sync);
    return () => document.removeEventListener("fullscreenchange", sync);
  }, []);
  React.useEffect(() => {
    if (active) return;
    setExpanded(false);
    if (panelRef.current && document.fullscreenElement === panelRef.current) {
      void document.exitFullscreen().catch(() => {});
    }
  }, [active]);
  const toggleFullScreen = async () => {
    const panel = panelRef.current;
    if (!panel) return;
    if (expanded) {
      setExpanded(false);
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
  const [loaded, setLoaded] = React.useState(false);
  const [showFallback, setShowFallback] = React.useState(false);
  const [frameKey, setFrameKey] = React.useState(0);
  const [recipe, setRecipe] = React.useState<keyof typeof starterRecipes | "">("");
  const openWindow = () => {
    const width = Math.min(window.screen.availWidth, 1440);
    const height = Math.min(window.screen.availHeight, 900);
    window.open(cyberChefUrl, "_blank", `popup,noopener,noreferrer,width=${width},height=${height}`);
  };
  const launchRecipe = () => {
    if (!recipe) return;
    const target = new URL(cyberChefUrl);
    target.hash = `recipe=${starterRecipes[recipe]}`;
    window.open(target.href, "_blank", "noopener,noreferrer");
  };
  // Defer mounting the ~12MB CyberChef iframe until the tool is actually opened,
  // so it is only fetched when the user navigates to this page.
  const [hasActivated, setHasActivated] = React.useState(active);

  React.useEffect(() => {
    if (!resourceBase) return;
    const ready = (event: MessageEvent) => {
      const frame = frameRef.current;
      if (event.origin === new URL(cyberChefUrl).origin && event.source === frame?.contentWindow && event.data === "forensicspp:cyberchef-ready") {
        setLoaded(true);
        setShowFallback(false);
      }
    };
    window.addEventListener("message", ready);
    return () => window.removeEventListener("message", ready);
  }, [resourceBase, cyberChefUrl, frameKey]);

  React.useEffect(() => {
    if (active) setHasActivated(true);
  }, [active]);

  React.useEffect(() => {
    if (!hasActivated || loaded) return;
    const timeout = window.setTimeout(() => {
      if (!loaded) setShowFallback(true);
    }, 8000);
    return () => window.clearTimeout(timeout);
  }, [hasActivated, loaded, frameKey]);

  React.useEffect(() => {
    if (!expanded) return;
    const exitOnEscape = (event: KeyboardEvent) => {
      if (event.key === "Escape" && !event.defaultPrevented) setExpanded(false);
    };
    const frameDocument = frameRef.current?.contentDocument;
    document.addEventListener("keydown", exitOnEscape);
    frameDocument?.addEventListener("keydown", exitOnEscape);
    return () => {
      document.removeEventListener("keydown", exitOnEscape);
      frameDocument?.removeEventListener("keydown", exitOnEscape);
    };
  }, [expanded, loaded, frameKey]);

  const reload = () => {
    setLoaded(false);
    setShowFallback(false);
    setFrameKey((value) => value + 1);
  };

  return (
    <div className={`cyberchef-panel${expanded && active ? " is-expanded" : ""}`} ref={panelRef}>
      <div className="chef-toolbar">
        <div className="chef-window-actions">
          <AButton variant="filled" aria-pressed={fullScreen || expanded}
            icon={fullScreen || expanded ? <FullscreenExitOutlined /> : <FullscreenOutlined />}
            onClick={() => void toggleFullScreen()}>
            {fullScreen ? t.cyberChefExitFullScreen : expanded ? t.cyberChefExitExpanded : t.cyberChefFullScreen}
          </AButton>
          <AButton href={cyberChefUrl} target="_blank" rel="noopener noreferrer" variant="outlined" icon={<ExportOutlined />}>
            {t.openCyberChef}
          </AButton>
          <AButton variant="outlined" onClick={openWindow}>{t.cyberChefNewWindow}</AButton>
          <AButton className="chef-reload" variant="text" icon={<ReloadOutlined />} aria-label={t.cyberChefReload} title={t.cyberChefReload} onClick={reload} />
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
          <AButton variant="outlined" disabled={!recipe} onClick={launchRecipe}>
            {t.cyberChefOpenRecipe}
          </AButton>
        </div>
        {showFallback && <p className="chef-notice" role="status">{t.cyberChefHint}</p>}
        <p className="chef-pan-hint">{t.cyberChefPan}</p>
      </div>
      <div className="cyberchef-stage">
        {hasActivated && (
          <iframe
            key={frameKey}
            ref={frameRef}
            className={loaded ? "is-loaded" : ""}
            title="CyberChef"
            src={cyberChefUrl}
            onLoad={(event) => {
              if (resourceBase && new URL(cyberChefUrl).origin !== window.location.origin) return;
              // A missing asset can be rewritten to the app shell by a host.
              // Only dismiss the loader for the actual embedded application.
              try {
                const document = event.currentTarget.contentDocument;
                const valid = window.location.protocol === "file:" && !document || Boolean(document?.title.includes("CyberChef") && document.getElementById("input-text"));
                setLoaded(valid);
                setShowFallback(!valid);
              } catch {
                // file:// documents have opaque origins in some browsers.
                // Their exact bundled path cannot be rewritten by an SPA host.
                if (resourceBase) return; // Wait for the verified frame's ready message.
                if (window.location.protocol === "file:") setLoaded(true);
                else setShowFallback(true);
              }
            }}
          />
        )}
        {hasActivated && !loaded && (
          <div className="cyberchef-loader" role="status" aria-live="polite">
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
      </div>
    </div>
  );
}
