export type TerminalEngine = "restty" | "ghostty-web";

export interface TerminalDimensions {
  cols: number;
  rows: number;
}

export interface TerminalTheme {
  background: string;
  foreground: string;
  cursor: string;
}

export const DEFAULT_TERMINAL_THEME: TerminalTheme = {
  background: "#0b1020",
  foreground: "#e2e8f0",
  cursor: "#38bdf8",
};

export interface TerminalMountOptions {
  container: HTMLElement;
  /** Same-origin font asset URL for restty (prevents external CDN requests under strict CSP). */
  fontUrl?: string;
  /** Same-origin static WASM asset URL for ghostty-web (avoids data: URI fetches under strict CSP). */
  wasmUrl?: string;
  fontSize?: number;
  theme?: Partial<TerminalTheme>;
  initialCols?: number;
  initialRows?: number;
}

export interface TerminalSurface {
  readonly engine: TerminalEngine;
  readonly backend: string;
  write(data: Uint8Array): void;
  onInput(listener: (data: Uint8Array) => void): () => void;
  onResize(listener: (dims: TerminalDimensions) => void): () => void;
  fit(): TerminalDimensions;
  focus(): void;
  setTheme(theme: Partial<TerminalTheme>): void;
  getDimensions(): TerminalDimensions;
  dispose(): void;
}
