import { mountGhosttyWebSurface } from "./ghostty-web-driver.ts";
import { mountResttySurface } from "./restty-driver.ts";
import type {
  TerminalEngine,
  TerminalMountOptions,
  TerminalSurface,
} from "./types.ts";

export { mountGhosttyWebSurface } from "./ghostty-web-driver.ts";
export { Osc52Filter } from "./osc-filter.ts";
export { mountResttySurface } from "./restty-driver.ts";
export {
  DEFAULT_TERMINAL_THEME,
  type TerminalDimensions,
  type TerminalEngine,
  type TerminalMountOptions,
  type TerminalSurface,
  type TerminalTheme,
} from "./types.ts";

export async function mountTerminal(
  engine: TerminalEngine,
  options: TerminalMountOptions,
): Promise<TerminalSurface> {
  if (engine === "ghostty-web") {
    return await mountGhosttyWebSurface(options);
  }
  return await mountResttySurface(options);
}
