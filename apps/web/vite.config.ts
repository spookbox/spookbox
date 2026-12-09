import { copyFileSync, mkdirSync, readFileSync } from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const require = createRequire(import.meta.url);
const webRootDir = process.cwd();
const configDir = path.dirname(fileURLToPath(import.meta.url));

function resolveStaticAssets(): Array<{
  route: string;
  outRel: string;
  source: string;
  mime: string;
}> {
  const ghosttyWasm = require.resolve("ghostty-web/ghostty-vt.wasm", {
    paths: [
      path.resolve(webRootDir, "..", "..", "packages", "terminal-adapter"),
      webRootDir,
      configDir,
    ],
  });
  const monoFont = require.resolve(
    "@fontsource/jetbrains-mono/files/jetbrains-mono-latin-400-normal.woff2",
    { paths: [webRootDir, configDir] },
  );
  return [
    {
      route: "/wasm/ghostty-vt.wasm",
      outRel: "wasm/ghostty-vt.wasm",
      source: ghosttyWasm,
      mime: "application/wasm",
    },
    {
      route: "/fonts/jetbrains-mono-400.woff2",
      outRel: "fonts/jetbrains-mono-400.woff2",
      source: monoFont,
      mime: "font/woff2",
    },
  ];
}

function spookboxStaticAssetsPlugin(): Plugin {
  const assets = resolveStaticAssets();
  let outDir = path.resolve(webRootDir, "dist");

  return {
    name: "spookbox-static-assets",
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir);
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const match = assets.find((asset) => asset.route === req.url);
        if (!match) {
          next();
          return;
        }
        res.setHeader("Content-Type", match.mime);
        res.end(readFileSync(match.source));
      });
    },
    closeBundle() {
      for (const asset of assets) {
        const target = path.join(outDir, asset.outRel);
        mkdirSync(path.dirname(target), { recursive: true });
        copyFileSync(asset.source, target);
      }
    },
  };
}

export default defineConfig({
  plugins: [react(), tailwindcss(), spookboxStaticAssetsPlugin()],
  build: {
    target: "es2024",
    outDir: "dist",
    assetsInlineLimit: 0,
  },
});
