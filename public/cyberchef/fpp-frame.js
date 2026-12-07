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
 * Released under the MIT License.
 * Full source code: https://github.com/DyNooob/ForensicsPP
 */

(() => {
  if (window.parent === window) return;

  // An offline parent has an opaque file origin. Transmit only fixed signals.
  // The host checks the sending frame and its configured origin.
  const signal = (kind) => window.parent.postMessage(`forensicspp:cyberchef-${kind}`, "*");
  const isReady = () => document.body?.classList.contains("loaded");
  const mainScript = new URL("assets/main.js", window.location.href).href;
  const mainStyle = new URL("assets/main.css", window.location.href).href;
  let assetFailed = false;

  window.addEventListener("error", (event) => {
    const resource = event.target;
    if ((resource instanceof HTMLScriptElement && resource.src === mainScript) ||
        (resource instanceof HTMLLinkElement && resource.href === mainStyle)) {
      assetFailed = true;
      signal("failed");
    }
  }, true);

  document.addEventListener("DOMContentLoaded", () => {
    const errorBox = document.getElementById("preloader-error");
    const observe = new MutationObserver(check);
    function check() {
      if (assetFailed) {
        observe.disconnect();
      } else if (isReady()) {
        observe.disconnect();
        signal("ready");
      } else if (errorBox?.textContent.trim()) {
        signal("failed");
      }
    }
    observe.observe(document.body, { attributes: true, attributeFilter: ["class"] });
    if (errorBox) observe.observe(errorBox, { childList: true, subtree: true, characterData: true });
    check();
  }, { once: true });

  window.addEventListener("keydown", (event) => {
    if (event.key === "Escape" && !event.defaultPrevented && !assetFailed && isReady() && !document.body.classList.contains("modal-open")) {
      signal("escape");
    }
  });
})();
