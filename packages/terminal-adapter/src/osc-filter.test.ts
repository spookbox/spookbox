import { describe, expect, test } from "bun:test";
import { Osc52Filter } from "./osc-filter.ts";

describe("Osc52Filter", () => {
  test("strips BEL- and ST-terminated OSC 52 clipboard read queries", () => {
    const filter = new Osc52Filter();
    const bel = filter.filter("before\x1b]52;c;?\x07after");
    expect(bel).toBe("beforeafter");

    const st = filter.filter("left\x1b]52;p;?\x1b\\right");
    expect(st).toBe("leftright");
  });

  test("strips OSC 52 read queries split across chunk boundaries", () => {
    const filter = new Osc52Filter();
    expect(filter.filter("hello\x1b]5")).toBe("hello");
    expect(filter.filter("2;c;")).toBe("");
    expect(filter.filter("?\x1b\\world")).toBe("world");
    expect(filter.flush()).toBe("");
  });

  test("preserves ANSI SGR colors, UTF-8 graphemes, and non-read OSC sequences", () => {
    const filter = new Osc52Filter();
    const sample = "\x1b[38;2;56;189;248mhéllo 🦀\x1b[0m\x1b]0;title\x07";
    expect(filter.filter(sample)).toBe(sample);
  });
});
