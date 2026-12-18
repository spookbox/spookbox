import {
  copyFileSync,
  existsSync,
  mkdirSync,
  readdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { fileURLToPath } from "node:url";
import tailwindcss from "@tailwindcss/vite";
import react from "@vitejs/plugin-react";
import { defineConfig, type Plugin } from "vite";

const configDir = path.dirname(fileURLToPath(import.meta.url));
const require = createRequire(path.join(configDir, "package.json"));

const WASM_LITERAL_MARKER = "var WASM_BINARY = `";
const WASM_DECODE_CALL = "const bytes = decodeWasmBinary(WASM_BINARY);";

/**
 * Deterministically decodes a JS template literal containing Latin-1 binary bytes
 * (without eval or new Function) into raw Uint8Array bytes.
 */
function decodeJsTemplateLiteralToBytes(literalBody: string): Uint8Array {
  const out: number[] = [];
  let i = 0;
  while (i < literalBody.length) {
    const ch = literalBody.charCodeAt(i);
    if (ch === 92 /* '\\' */ && i + 1 < literalBody.length) {
      const next = literalBody.charAt(i + 1);
      if (next === "x" && i + 3 < literalBody.length) {
        const hex = literalBody.slice(i + 2, i + 4);
        out.push(Number.parseInt(hex, 16) & 0xff);
        i += 4;
        continue;
      }
      if (next === "u") {
        if (literalBody.charAt(i + 2) === "{") {
          const closeIdx = literalBody.indexOf("}", i + 3);
          if (closeIdx !== -1) {
            const hex = literalBody.slice(i + 3, closeIdx);
            out.push(Number.parseInt(hex, 16) & 0xff);
            i = closeIdx + 1;
            continue;
          }
        } else if (i + 5 < literalBody.length) {
          const hex = literalBody.slice(i + 2, i + 6);
          out.push(Number.parseInt(hex, 16) & 0xff);
          i += 6;
          continue;
        }
      }
      switch (next) {
        case "n":
          out.push(0x0a);
          i += 2;
          continue;
        case "r":
          out.push(0x0d);
          i += 2;
          continue;
        case "t":
          out.push(0x09);
          i += 2;
          continue;
        case "b":
          out.push(0x08);
          i += 2;
          continue;
        case "f":
          out.push(0x0c);
          i += 2;
          continue;
        case "v":
          out.push(0x0b);
          i += 2;
          continue;
        case "0":
          out.push(0x00);
          i += 2;
          continue;
        case "\\":
          out.push(0x5c);
          i += 2;
          continue;
        case "`":
          out.push(0x60);
          i += 2;
          continue;
        case "$":
          out.push(0x24);
          i += 2;
          continue;
        default:
          out.push(next.charCodeAt(0) & 0xff);
          i += 2;
          continue;
      }
    }
    out.push(ch & 0xff);
    i += 1;
  }
  return Uint8Array.from(out);
}

function findTemplateLiteralEnd(src: string, contentStart: number): number {
  let i = contentStart;
  while (i < src.length) {
    const ch = src.charCodeAt(i);
    if (ch === 92 /* '\\' */) {
      i += 2;
      continue;
    }
    if (ch === 96 /* '`' */) {
      return i;
    }
    i += 1;
  }
  return -1;
}

function extractResttyGhosttyWasm(): {
  chunkFilePath: string;
  wasmBytes: Uint8Array;
} {
  const resttyEntry = require.resolve("restty");
  const distDir = path.dirname(resttyEntry);
  for (const name of readdirSync(distDir)) {
    if (!name.endsWith(".js")) continue;
    const fullPath = path.join(distDir, name);
    const src = readFileSync(fullPath, "utf8");
    const markerIdx = src.indexOf(WASM_LITERAL_MARKER);
    if (markerIdx === -1) continue;
    if (!src.includes(WASM_DECODE_CALL)) {
      throw new Error(
        `restty WASM loader signature drifted in ${fullPath}; update vite.config.ts`,
      );
    }
    const contentStart = markerIdx + WASM_LITERAL_MARKER.length;
    const contentEnd = findTemplateLiteralEnd(src, contentStart);
    if (contentEnd === -1) {
      throw new Error(`unterminated WASM_BINARY literal in ${fullPath}`);
    }
    const literalBody = src.slice(contentStart, contentEnd);
    const wasmBytes = decodeJsTemplateLiteralToBytes(literalBody);
    if (!WebAssembly.validate(wasmBytes)) {
      throw new Error(
        `extracted ghostty-vt.wasm (${wasmBytes.byteLength} bytes) failed WebAssembly.validate()`,
      );
    }
    return { chunkFilePath: fullPath, wasmBytes };
  }
  throw new Error("could not locate restty embedded WASM_BINARY chunk");
}

function resolveSelfHostedFonts(): Array<{
  route: string;
  outRel: string;
  source: string;
  mime: string;
}> {
  const weights = ["400", "500", "600"] as const;
  return weights.map((weight) => ({
    route: `/fonts/jetbrains-mono-${weight}.woff2`,
    outRel: `fonts/jetbrains-mono-${weight}.woff2`,
    source: require.resolve(
      `@fontsource/jetbrains-mono/files/jetbrains-mono-latin-${weight}-normal.woff2`,
    ),
    mime: "font/woff2",
  }));
}

function spookboxStaticAssetsPlugin(): Plugin {
  const { chunkFilePath, wasmBytes } = extractResttyGhosttyWasm();
  const normalizedChunkPath = chunkFilePath.replaceAll("\\", "/");
  const fonts = resolveSelfHostedFonts();
  const protocolWasmPath = path.resolve(
    configDir,
    "public/wasm/spookbox-protocol.wasm",
  );
  const publicDir = path.resolve(configDir, "public");
  let outDir = path.resolve(configDir, "dist");

  const stagePublicFonts = () => {
    for (const font of fonts) {
      const staged = path.join(publicDir, font.outRel);
      mkdirSync(path.dirname(staged), { recursive: true });
      copyFileSync(font.source, staged);
    }
  };

  return {
    name: "spookbox-static-assets",
    enforce: "pre",
    configResolved(config) {
      outDir = path.resolve(config.root, config.build.outDir);
    },
    buildStart() {
      stagePublicFonts();
    },
    transform(code, id) {
      const cleanId = id.split("?")[0]?.replaceAll("\\", "/") ?? "";
      if (cleanId !== normalizedChunkPath && !code.includes(WASM_DECODE_CALL)) {
        return null;
      }
      const markerIdx = code.indexOf(WASM_LITERAL_MARKER);
      if (markerIdx === -1) return null;
      const contentStart = markerIdx + WASM_LITERAL_MARKER.length;
      const contentEnd = findTemplateLiteralEnd(code, contentStart);
      if (contentEnd === -1) return null;

      const stripped =
        code.slice(0, markerIdx) +
        'var WASM_BINARY = "";' +
        code.slice(contentEnd + 1);
      const replaced = stripped.replace(
        WASM_DECODE_CALL,
        'const bytes = await fetch("/wasm/ghostty-vt.wasm").then((res) => { if (!res.ok) { throw new Error("Failed to load /wasm/ghostty-vt.wasm: HTTP " + res.status); } return res.arrayBuffer(); });',
      );
      if (replaced === stripped) {
        throw new Error(
          `failed to rewrite restty WASM loader in ${id}; check restty version`,
        );
      }
      return { code: replaced, map: null };
    },
    configureServer(server) {
      server.middlewares.use((req, res, next) => {
        const reqPath = req.url?.split("?")[0];
        if (reqPath === "/wasm/ghostty-vt.wasm") {
          res.setHeader("Content-Type", "application/wasm");
          res.end(Buffer.from(wasmBytes));
          return;
        }
        if (reqPath === "/wasm/spookbox-protocol.wasm") {
          if (existsSync(protocolWasmPath)) {
            res.setHeader("Content-Type", "application/wasm");
            res.end(readFileSync(protocolWasmPath));
            return;
          }
        }
        const fontMatch = fonts.find((asset) => asset.route === reqPath);
        if (fontMatch) {
          res.setHeader("Content-Type", fontMatch.mime);
          res.end(readFileSync(fontMatch.source));
          return;
        }
        next();
      });
    },
    closeBundle() {
      const ghosttyOut = path.join(outDir, "wasm/ghostty-vt.wasm");
      mkdirSync(path.dirname(ghosttyOut), { recursive: true });
      writeFileSync(ghosttyOut, wasmBytes);

      const protocolOut = path.join(outDir, "wasm/spookbox-protocol.wasm");
      if (!existsSync(protocolOut)) {
        if (!existsSync(protocolWasmPath)) {
          throw new Error(
            `missing ${protocolWasmPath}; run spookbox-protocol-wasm build first`,
          );
        }
        mkdirSync(path.dirname(protocolOut), { recursive: true });
        copyFileSync(protocolWasmPath, protocolOut);
      }

      for (const font of fonts) {
        const target = path.join(outDir, font.outRel);
        if (!existsSync(target)) {
          mkdirSync(path.dirname(target), { recursive: true });
          copyFileSync(font.source, target);
        }
      }

      const assetsDir = path.join(outDir, "assets");
      if (existsSync(assetsDir)) {
        const unexpectedWasms = readdirSync(assetsDir).filter((name) =>
          name.endsWith(".wasm"),
        );
        if (unexpectedWasms.length > 0) {
          throw new Error(
            `unexpected duplicate WASM assets emitted under dist/assets/: ${unexpectedWasms.join(", ")}`,
          );
        }
      }
    },
  };
}

export default defineConfig({
  root: configDir,
  plugins: [spookboxStaticAssetsPlugin(), react(), tailwindcss()],
  build: {
    target: "es2024",
    outDir: "dist",
    emptyOutDir: true,
    assetsInlineLimit: 0,
    // restty is dynamically imported into its own lazy chunk and embeds
    // HarfBuzz/Unicode glyph tables (~1.35 MB raw / ~325 KB gzip), while the
    // initial entry + React vendor chunks stay small (~215 KB raw combined).
    chunkSizeWarningLimit: 1600,
    rolldownOptions: {
      output: {
        codeSplitting: {
          groups: [
            {
              name: "react-vendor",
              test: /node_modules[\\/](?:react|react-dom|scheduler)[\\/]/,
            },
          ],
        },
      },
    },
  },
});
