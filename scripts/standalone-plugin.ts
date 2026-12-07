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

import type { Plugin } from "vite";
import { gzipSync } from "node:zlib";
import deferredWorkerNames from "./portable-workers.json";

/** Bundle analyzers as self-contained Blob workers, including nested PDF workers. */
export function offlineRuntimePlugin(): Plugin {
  return {
    name: "forensicspp-offline-runtime",
    enforce: "pre",
    transform(source, id) {
      if (!/\.[cm]?[jt]sx?$/.test(id) || id.includes("node_modules")) return;
      let code = source;
      const imports: string[] = [];
      code = code.replace(/(createWorker:\s*\(\)\s*=>\s*)?new Worker\(new URL\((['"])([^'"]+\.worker\.ts)\2, import\.meta\.url\),\s*\{\s*type:\s*['"]module['"]\s*\}\)/g,
        (_match, factory: string | undefined, _quote, path: string) => {
          const name = `OfflineWorker${imports.length}`;
          const deferred = factory && deferredWorkerNames.some((id) => path.endsWith(`/${id}.worker.ts`));
          if (deferred) {
            imports.push(
              `import ${name} from ${JSON.stringify(`${path}?worker&url`)};`,
              `import { createDeferredOfflineWorker as create${name} } from "/src/core/runtime/offlineWorker";`,
            );
            return `createWorker: (signal) => create${name}(${name}, signal)`;
          }
          imports.push(`import ${name} from ${JSON.stringify(`${path}?worker&inline`)};`);
          return `${factory ?? ""}new ${name}()`;
        });
      if (id.endsWith("/features/document/pdfjs.worker.ts")) {
        // With inlineDynamicImports the PDF engine initializes in a microtask
        // before the worker receives requests; classic workers cannot use TLA.
        code = code.replace('await import("pdfjs-dist/build/pdf.worker.mjs")', 'void import("pdfjs-dist/build/pdf.worker.mjs")');
      }
      return code === source ? undefined : { code: imports.join("\n") + "\n" + code, map: null };
    }
  };
}

/** Wrap the large workers as classic scripts so the browser can read them on demand under file://. */
export function deferredOfflineWorkersPlugin(): Plugin {
  return {
    name: "forensicspp-deferred-offline-workers",
    generateBundle: {
      order: "post",
      handler(_options, bundle) {
        const html = bundle["index.html"];
        if (!html || html.type !== "asset" || typeof html.source !== "string") throw new Error("Missing offline application entry");
        const files = deferredWorkerNames.map((name) => {
          const pattern = new RegExp(`^(?:assets/)?${name}\\.worker-[\\w-]+\\.js$`);
          const matches = Object.values(bundle).filter((output) => pattern.test(output.fileName));
          const worker = matches[0];
          if (matches.length !== 1 || worker.type !== "asset") throw new Error(`Expected one deferred offline worker for ${name}`);
          const compressed = gzipSync(worker.source, { level: 9 });
          worker.source = `document.currentScript.dataset.fppWorkerGzip = "${compressed.toString("base64")}";\n`;
          return worker.fileName;
        });
        html.source = html.source.replace("</head>", `<meta name="offline-workers" content="${files.join(",")}">\n</head>`);
      },
    },
  };
}

/** Inline only the scripts/styles actually referenced by the main HTML shell. */
export function standalonePlugin(): Plugin {
  return {
    name: "forensicspp-standalone",
    enforce: "post",
    config: () => ({
      base: "./",
      build: {
        // Workers run as Blobs. Larger engines load from sibling scripts.
        assetsDir: "",
        assetsInlineLimit: () => true,
        cssCodeSplit: false,
        chunkSizeWarningLimit: 20_000,
        rollupOptions: { output: { inlineDynamicImports: true } }
      }
    }),
    generateBundle(_options, bundle) {
      const html = bundle["index.html"];
      if (!html || html.type !== "asset" || typeof html.source !== "string") throw new Error("Missing standalone HTML");
      html.source = html.source.replace(/<script[^>]*\bsrc="([^"\s]+)"[^>]*><\/script>/g, (tag, url: string) => {
        const key = url.replace(/^\.\//, "");
        const chunk = bundle[key];
        if (!chunk || chunk.type !== "chunk") throw new Error(`Missing standalone entry: ${key}`);
        // Vite resolves this placeholder in a later hook. The referenced
        // chunk is removed here, so remove its now-unneeded preload list too.
        const code = chunk.code.replace(/"?__VITE_PRELOAD__"?/g, "void 0")
          .replace(/<(\/script|!--)/gi, "\\x3C$1");
        delete bundle[key];
        return `<script type="module">${code}</script>`;
      });
      html.source = html.source.replace(/<link[^>]*\brel="stylesheet"[^>]*>/g, (tag) => {
        const key = /\bhref="([^"\s]+)"/.exec(tag)?.[1]?.replace(/^\.\//, "");
        const css = key ? bundle[key] : undefined;
        if (!key || !css || css.type !== "asset" || typeof css.source !== "string") throw new Error("Missing standalone stylesheet");
        delete bundle[key];
        return `<style>${css.source.replace(/<\/style/gi, "\\3C /style")}</style>`;
      });
      html.source = html.source.replace(/<link[^>]*\brel="(?:modulepreload|manifest)"[^>]*>/g, "");
    }
  };
}
