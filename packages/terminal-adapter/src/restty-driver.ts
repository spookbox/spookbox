import {
  createRestty,
  type GhosttyTheme,
  type PtyCallbacks,
  type PtyTransport,
  parseGhosttyTheme,
  type Restty,
} from "restty";
import { Osc52Filter } from "./osc-filter.ts";
import {
  DEFAULT_TERMINAL_THEME,
  type TerminalDimensions,
  type TerminalMountOptions,
  type TerminalSurface,
  type TerminalTheme,
} from "./types.ts";

function toGhosttyTheme(theme: TerminalTheme): GhosttyTheme {
  return parseGhosttyTheme(
    [
      `background = ${theme.background}`,
      `foreground = ${theme.foreground}`,
      `cursor-color = ${theme.cursor}`,
    ].join("\n"),
  );
}

/**
 * Prevents restty's ensureNativeScrollbarStyles() from appending an inline <style>
 * tag (blocked under ANSSI style-src 'self' CSP); the equivalent classes live in
 * the application's external CSS stylesheet.
 */
function markExternalScrollbarStyles(): void {
  if (typeof document === "undefined" || !document.head) return;
  if (!document.head.querySelector("[data-restty-native-scrollbar]")) {
    const marker = document.createElement("meta");
    marker.setAttribute("data-restty-native-scrollbar", "true");
    document.head.appendChild(marker);
  }
}

export async function mountResttySurface(
  options: TerminalMountOptions,
): Promise<TerminalSurface> {
  markExternalScrollbarStyles();
  const theme: TerminalTheme = {
    ...DEFAULT_TERMINAL_THEME,
    ...options.theme,
  };
  const fontUrl = options.fontUrl ?? "/fonts/DejaVuSansMono.ttf";
  const inputListeners = new Set<(data: Uint8Array) => void>();
  const resizeListeners = new Set<(dims: TerminalDimensions) => void>();
  const encoder = new TextEncoder();
  const decoder = new TextDecoder("utf-8", { fatal: false });
  const oscFilter = new Osc52Filter();

  let dims: TerminalDimensions = {
    cols: options.initialCols ?? 80,
    rows: options.initialRows ?? 24,
  };
  let ptyCallbacks: PtyCallbacks | null = null;
  let connected = false;
  const pendingOutput: string[] = [];

  const transport: PtyTransport = {
    connect(connectOptions) {
      ptyCallbacks = connectOptions.callbacks;
      connected = true;
      if (
        typeof connectOptions.cols === "number" &&
        typeof connectOptions.rows === "number" &&
        connectOptions.cols > 0 &&
        connectOptions.rows > 0
      ) {
        dims = { cols: connectOptions.cols, rows: connectOptions.rows };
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
      if (!connected) return false;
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
      // Disable runtime <style> tag injection to satisfy strict style-src 'self' CSP.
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
      // Explicitly self-hosted font list prevents restty's default jsDelivr CDN fetches.
      fonts: [{ url: fontUrl, name: "Spookbox Mono" }],
      theme: toGhosttyTheme(theme),
    },
    services: {
      ptyTransport: transport,
    },
  });

  restty.connectPty("spookbox://bridge");
  const activePane = restty.activePane();
  activePane?.updateSize(true);

  return {
    engine: "restty",
    get backend() {
      return restty.activePane()?.getBackend() || "initializing";
    },
    write(data: Uint8Array) {
      const decoded = decoder.decode(data, { stream: true });
      const safe = oscFilter.filter(decoded);
      if (safe.length === 0) return;
      if (ptyCallbacks) {
        ptyCallbacks.onData?.(safe);
      } else {
        pendingOutput.push(safe);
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
      restty.activePane()?.updateSize(true);
      return dims;
    },
    focus() {
      restty.focus();
    },
    setTheme(nextTheme) {
      const merged: TerminalTheme = { ...theme, ...nextTheme };
      restty.activePane()?.applyTheme(toGhosttyTheme(merged), "spookbox");
    },
    getDimensions() {
      return dims;
    },
    dispose() {
      inputListeners.clear();
      resizeListeners.clear();
      restty.disconnectPty();
      restty.destroy();
    },
  };
}
