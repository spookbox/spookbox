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
  background: "#0b0e13",
  foreground: "#e6edf3",
  cursor: "#e5a93c",
};

export interface TerminalMountOptions {
  container: HTMLElement;
  fontUrl?: string;
  fontSize?: number;
  initialCols?: number;
  initialRows?: number;
  theme?: Partial<TerminalTheme>;
}

/**
 * Minimal engine-agnostic terminal surface boundary implemented by `restty` in Phase 1.
 */
export interface TerminalSurface {
  readonly engine: "restty";
  readonly backend: string;
  write(data: Uint8Array): void;
  onInput(listener: (data: Uint8Array) => void): () => void;
  onResize(listener: (dims: TerminalDimensions) => void): () => void;
  fit(): TerminalDimensions;
  focus(): void;
  getDimensions(): TerminalDimensions;
  dispose(): void;
}
