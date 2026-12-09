import { describe, expect, test } from "bun:test";
import { extractAndStripBootstrapToken } from "./ws-client.ts";

describe("extractAndStripBootstrapToken", () => {
  test("extracts #token and immediately strips it via history.replaceState", () => {
    const state: { replacedUrl: string | null } = { replacedUrl: null };
    const fakeLocation = {
      pathname: "/",
      search: "?engine=restty",
      hash: "#token=abcdef0123456789&other=1",
    };
    const fakeHistory = {
      replaceState(_data: unknown, _unused: string, url?: string | URL | null) {
        state.replacedUrl =
          url === null || url === undefined ? null : String(url);
      },
    };

    const token = extractAndStripBootstrapToken(fakeLocation, fakeHistory);
    expect(token).toBe("abcdef0123456789");
    expect(state.replacedUrl).toBe("/?engine=restty#other=1");
  });

  test("returns null and leaves history untouched when no token is present", () => {
    let called = false;
    const fakeLocation = {
      pathname: "/",
      search: "",
      hash: "",
    };
    const fakeHistory = {
      replaceState() {
        called = true;
      },
    };

    expect(extractAndStripBootstrapToken(fakeLocation, fakeHistory)).toBeNull();
    expect(called).toBe(false);
  });
});
