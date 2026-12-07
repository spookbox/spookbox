import { FitAddon, Ghostty, Terminal } from "ghostty-web";
import { Osc52Filter } from "./osc-filter.ts";
import {
  DEFAULT_TERMINAL_THEME,
  type TerminalDimensions,
  type TerminalMountOptions,
  type TerminalSurface,
  type TerminalTheme,
} from "./types.ts";

/**
 * Fallback Canvas 2D driver backed by ghostty-web.
 * Always loads its WASM module from an explicit same-origin URL (never data: URIs)
 * to comply with strict ANSSI HTTP Content-Security-Policy.
 */
export async function mountGhosttyWebSurface(
  options: TerminalMountOptions,
): Promise<TerminalSurface> {
  const wasmUrl = options.wasmUrl ?? "/wasm/ghostty-vt.wasm";
  if (wasmUrl.startsWith("data:")) {
    throw new Error("Refusing data: WASM URI under strict CSP policy");
  }

  const theme: TerminalTheme = {
    ...DEFAULT_TERMINAL_THEME,
    ...options.theme,
  };
  const ghostty = await Ghostty.load(wasmUrl);

  const terminal = new Terminal({
    ghostty,
    cols: options.initialCols ?? 80,
    rows: options.initialRows ?? 24,
    fontSize: options.fontSize ?? 14,
    fontFamily:
      '"Spookbox Mono", ui-monospace, SFMono-Regular, Menlo, monospace',
    cursorBlink: true,
    theme: {
      background: theme.background,
      foreground: theme.foreground,
      cursor: theme.cursor,
    },
  });

  const fitAddon = new FitAddon();
  terminal.loadAddon(fitAddon);
  terminal.open(options.container);
  fitAddon.fit();

  const inputListeners = new Set<(data: Uint8Array) => void>();
  const resizeListeners = new Set<(dims: TerminalDimensions) => void>();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const oscFilter = new Osc52Filter();

  let dims: TerminalDimensions = {
    cols: terminal.cols,
    rows: terminal.rows,
  };

  const dataDisposable = terminal.onData((text) => {
    const bytes = encoder.encode(text);
    for (const listener of inputListeners) {
      listener(bytes);
    }
  });

  const resizeDisposable = terminal.onResize((size) => {
    dims = { cols: size.cols, rows: size.rows };
    for (const listener of resizeListeners) {
      listener(dims);
    }
  });

  const observer = new ResizeObserver(() => {
    fitAddon.fit();
  });
  observer.observe(options.container);

  return {
    engine: "ghostty-web",
    backend: "canvas2d",
    write(data: Uint8Array) {
      const decoded = decoder.decode(data, { stream: true });
      const safe = oscFilter.filter(decoded);
      if (safe.length > 0) {
        terminal.write(safe);
      }
    },
    onInput(listener) {
      inputListeners.add(listener);
      return () => {
        inputListeners.delete(listener);
      };
    },
    onResize(listener) {
      resizeListeners.add(listener);
      return () => {
        resizeListeners.delete(listener);
      };
    },
    fit() {
      fitAddon.fit();
      dims = { cols: terminal.cols, rows: terminal.rows };
      return dims;
    },
    focus() {
      terminal.focus();
    },
    setTheme(nextTheme) {
      terminal.options.theme = {
        ...terminal.options.theme,
        ...nextTheme,
      };
    },
    getDimensions() {
      return dims;
    },
    dispose() {
      observer.disconnect();
      dataDisposable.dispose();
      resizeDisposable.dispose();
      inputListeners.clear();
      resizeListeners.clear();
      terminal.dispose();
    },
  };
}
