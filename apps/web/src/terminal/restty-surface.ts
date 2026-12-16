import {
  createRestty,
  type GhosttyTheme,
  type PtyCallbacks,
  type PtyTransport,
  parseGhosttyTheme,
  type Restty,
} from "restty";
import {
  DEFAULT_TERMINAL_THEME,
  type TerminalDimensions,
  type TerminalMountOptions,
  type TerminalSurface,
  type TerminalTheme,
} from "./types.ts";

const DEFAULT_FONT_URL = "/fonts/jetbrains-mono-400.woff2";

function toGhosttyTheme(theme: TerminalTheme): GhosttyTheme {
  return parseGhosttyTheme(
    [
      `background = ${theme.background}`,
      `foreground = ${theme.foreground}`,
      `cursor-color = ${theme.cursor}`,
      "selection-background = #26354d",
      "selection-foreground = #e6edf3",
      "palette = 0=#0b0e13",
      "palette = 1=#f85149",
      "palette = 2=#3fb950",
      "palette = 3=#e5a93c",
      "palette = 4=#58a6ff",
      "palette = 5=#d2a8ff",
      "palette = 6=#56d4dd",
      "palette = 7=#c9d1d9",
      "palette = 8=#6e7681",
      "palette = 9=#ff7b72",
      "palette = 10=#56d364",
      "palette = 11=#f0c674",
      "palette = 12=#79c0ff",
      "palette = 13=#e2c5ff",
      "palette = 14=#76e3ea",
      "palette = 15=#f0f6fc",
    ].join("\n"),
  );
}

/**
 * Ensures restty never attempts to append an inline <style> tag (blocked under ANSSI style-src 'self').
 */
function ensureExternalScrollbarMarker(): void {
  if (typeof document === "undefined" || !document.head) return;
  if (!document.head.querySelector("[data-restty-native-scrollbar]")) {
    const marker = document.createElement("meta");
    marker.setAttribute("data-restty-native-scrollbar", "true");
    document.head.appendChild(marker);
  }
}

export function mountResttySurface(
  options: TerminalMountOptions,
): TerminalSurface {
  ensureExternalScrollbarMarker();
  const theme: TerminalTheme = {
    ...DEFAULT_TERMINAL_THEME,
    ...options.theme,
  };
  const fontUrl = options.fontUrl ?? DEFAULT_FONT_URL;
  const inputListeners = new Set<(data: Uint8Array) => void>();
  const resizeListeners = new Set<(dims: TerminalDimensions) => void>();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });

  let dims: TerminalDimensions = {
    cols: options.initialCols ?? 80,
    rows: options.initialRows ?? 24,
  };
  let ptyCallbacks: PtyCallbacks | null = null;
  let connected = false;
  let disposed = false;
  const pendingOutput: string[] = [];

  const transport: PtyTransport = {
    connect(connectOptions) {
      ptyCallbacks = connectOptions.callbacks;
      connected = true;
      const nextCols =
        typeof connectOptions.cols === "number" && connectOptions.cols > 0
          ? connectOptions.cols
          : dims.cols;
      const nextRows =
        typeof connectOptions.rows === "number" && connectOptions.rows > 0
          ? connectOptions.rows
          : dims.rows;
      const dimsChanged = nextCols !== dims.cols || nextRows !== dims.rows;
      dims = { cols: nextCols, rows: nextRows };
      if (dimsChanged) {
        for (const listener of resizeListeners) {
          listener(dims);
        }
      }
      ptyCallbacks.onConnect?.();
      ptyCallbacks.onStatus?.("spookbox");
      while (pendingOutput.length > 0) {
        const next = pendingOutput.shift();
        if (next !== undefined) {
          ptyCallbacks.onData?.(next);
        }
      }
    },
    disconnect() {
      connected = false;
      ptyCallbacks?.onDisconnect?.();
      ptyCallbacks = null;
    },
    sendInput(data) {
      if (!connected || disposed) return false;
      const bytes = encoder.encode(data);
      for (const listener of inputListeners) {
        listener(bytes);
      }
      return true;
    },
    resize(cols, rows) {
      if (cols < 1 || rows < 1) return false;
      if (dims.cols === cols && dims.rows === rows) return true;
      dims = { cols, rows };
      for (const listener of resizeListeners) {
        listener(dims);
      }
      return true;
    },
    isConnected() {
      return connected;
    },
    destroy() {
      connected = false;
      ptyCallbacks = null;
    },
  };

  const restty: Restty = createRestty({
    root: options.container,
    surface: {
      // Strictly disable runtime <style> tag injection for ANSSI style-src 'self' CSP.
      paneStyles: false,
      searchUi: false,
      defaultContextMenu: false,
      createInitialPane: true,
    },
    terminal: {
      renderer: "auto",
      fontSize: options.fontSize ?? 14,
      ligatures: false,
      autoResize: true,
      showResizeOverlay: false,
      forwardTerminalReplies: true,
      // Explicitly self-hosted font prevents restty's default CDN font fetch.
      fonts: [{ url: fontUrl, name: "Spookbox Mono" }],
      theme: toGhosttyTheme(theme),
    },
    services: {
      ptyTransport: transport,
    },
  });

  restty.connectPty("spookbox://bridge");
  restty.activePane()?.updateSize(true);

  const resizeObserver =
    typeof ResizeObserver !== "undefined"
      ? new ResizeObserver(() => {
          if (!disposed) {
            restty.requestLayoutSync();
            restty.activePane()?.updateSize(true);
          }
        })
      : null;
  resizeObserver?.observe(options.container);

  return {
    engine: "restty",
    get backend() {
      return restty.activePane()?.getBackend() || "initializing";
    },
    write(data: Uint8Array) {
      if (disposed || data.byteLength === 0) return;
      const text = decoder.decode(data, { stream: true });
      if (text.length === 0) return;
      if (ptyCallbacks) {
        ptyCallbacks.onData?.(text);
      } else {
        pendingOutput.push(text);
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
      if (!disposed) {
        restty.activePane()?.updateSize(true);
      }
      return dims;
    },
    focus() {
      if (!disposed) {
        restty.focus();
      }
    },
    getDimensions() {
      return dims;
    },
    dispose() {
      if (disposed) return;
      disposed = true;
      resizeObserver?.disconnect();
      inputListeners.clear();
      resizeListeners.clear();
      restty.disconnectPty();
      restty.destroy();
    },
  };
}
