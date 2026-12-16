#!/usr/bin/env python3
"""Headless Chromium E2E verification against live Rust spookbox-gateway with embedded apps/web."""

from __future__ import annotations

import argparse
import json
import os
import signal
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

from playwright.sync_api import sync_playwright

EXPECTED_CSP = (
    "default-src 'none'; script-src 'self' 'wasm-unsafe-eval'; "
    "style-src 'self'; font-src 'self'; img-src 'self'; connect-src 'self'; "
    "frame-ancestors 'none'; base-uri 'none'; form-action 'self'"
)


def start_gateway(repo_root: Path) -> tuple[subprocess.Popen[str], dict[str, object]]:
    """Builds and starts the Rust e2e_server example serving embedded apps/web/dist."""
    build = subprocess.run(
        ["cargo", "build", "-p", "spookbox-gateway", "--example", "e2e_server", "--locked"],
        cwd=repo_root,
        check=False,
        text=True,
    )
    if build.returncode != 0:
        raise RuntimeError(f"failed to build e2e_server (exit {build.returncode})")

    bin_path = repo_root / "target" / "debug" / "examples" / "e2e_server"
    proc = subprocess.Popen(
        [str(bin_path)],
        cwd=repo_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        bufsize=1,
    )
    assert proc.stdout is not None
    ready_line = proc.stdout.readline().strip()
    if not ready_line:
        stderr_out = proc.stderr.read() if proc.stderr else ""
        proc.terminate()
        raise RuntimeError(f"e2e_server produced no startup line; stderr: {stderr_out}")
    info = json.loads(ready_line)
    return proc, info


def run_e2e(repo_root: Path, screenshot_path: Path) -> None:
    proc, info = start_gateway(repo_root)
    try:
        base_url = str(info["url"])
        login_url = str(info["login_url"])
        expected_netloc = urlparse(base_url).netloc

        external_urls: list[str] = []
        console_errors: list[str] = []
        page_errors: list[str] = []
        responses: dict[str, tuple[int, str]] = {}
        doc_csp: str | None = None

        with sync_playwright() as p:
            browser = p.chromium.launch(
                headless=True,
                args=[
                    "--no-sandbox",
                    "--disable-setuid-sandbox",
                    "--enable-webgl",
                    "--use-gl=angle",
                    "--use-angle=swiftshader-webgl",
                    "--enable-unsafe-swiftshader",
                ],
            )
            context = browser.new_context(viewport={"width": 1280, "height": 800})

            # Install CSP violation recorder and clipboard read trap before any page script executes.
            context.add_init_script(
                """
                window.__cspViolations = [];
                window.__clipboardReadCalls = 0;
                document.addEventListener("securitypolicyviolation", (ev) => {
                  window.__cspViolations.push({
                    directive: ev.violatedDirective,
                    blockedURI: ev.blockedURI,
                    sourceFile: ev.sourceFile,
                  });
                });
                if (navigator.clipboard && navigator.clipboard.readText) {
                  const origRead = navigator.clipboard.readText.bind(navigator.clipboard);
                  navigator.clipboard.readText = (...args) => {
                    window.__clipboardReadCalls += 1;
                    return origRead(...args);
                  };
                }
                """
            )

            page = context.new_page()

            def on_request(req):
                parsed = urlparse(req.url)
                if parsed.scheme in ("http", "https", "ws", "wss") and parsed.netloc != expected_netloc:
                    external_urls.append(req.url)

            def on_response(res):
                nonlocal doc_csp
                parsed = urlparse(res.url)
                ctype = (res.headers.get("content-type") or "").split(";")[0].strip().lower()
                if parsed.path in (
                    "/wasm/ghostty-vt.wasm",
                    "/wasm/spookbox-protocol.wasm",
                    "/fonts/jetbrains-mono-400.woff2",
                ):
                    responses[parsed.path] = (res.status, ctype)
                if parsed.path == "/" and res.request.resource_type == "document":
                    doc_csp = res.headers.get("content-security-policy")

            page.on("request", on_request)
            page.on("response", on_response)
            page.on(
                "console",
                lambda msg: console_errors.append(msg.text) if msg.type == "error" else None,
            )
            page.on("pageerror", lambda err: page_errors.append(str(err)))

            # 1. Navigate to single-use #token= login URL.
            page.goto(login_url, wait_until="domcontentloaded")
            page.wait_for_selector("#sbx-active-session-name", timeout=15_000)
            page.wait_for_function(
                "() => document.querySelector('#sbx-ws-state')?.textContent?.trim() === 'connected'",
                timeout=15_000,
            )
            page.wait_for_selector("#sbx-terminal-root canvas", timeout=15_000)

            # Give restty a moment to finish font/WASM init and initial paint.
            page.wait_for_timeout(800)

            # 2. Assert strict CSP, #token= stripped, empty Web Storage, and 200 application/wasm assets.
            if doc_csp != EXPECTED_CSP:
                raise AssertionError(f"CSP mismatch:\nexpected: {EXPECTED_CSP}\nactual:   {doc_csp}")

            current_hash = page.evaluate("() => window.location.hash")
            if current_hash != "":
                raise AssertionError(f"#token= fragment was not stripped: {current_hash!r}")

            storage_counts = page.evaluate(
                "() => ({ ls: window.localStorage.length, ss: window.sessionStorage.length })"
            )
            if storage_counts["ls"] != 0 or storage_counts["ss"] != 0:
                raise AssertionError(f"Web Storage must stay empty, got: {storage_counts}")

            for wasm_path in ("/wasm/ghostty-vt.wasm", "/wasm/spookbox-protocol.wasm"):
                if wasm_path not in responses:
                    raise AssertionError(f"expected network fetch for {wasm_path}; saw: {responses}")
                status, ctype = responses[wasm_path]
                if status != 200 or ctype != "application/wasm":
                    raise AssertionError(f"{wasm_path} expected (200, application/wasm), got {(status, ctype)}")

            if responses.get("/fonts/jetbrains-mono-400.woff2") != (200, "font/woff2"):
                raise AssertionError(
                    f"expected self-hosted jetbrains-mono font, got {responses.get('/fonts/jetbrains-mono-400.woff2')}"
                )

            # 3. Verify restty canvas rendered with non-zero dimensions.
            canvas_box = page.evaluate(
                """() => {
                  const c = document.querySelector('#sbx-terminal-root canvas');
                  if (!c) return null;
                  const r = c.getBoundingClientRect();
                  return { width: c.width, height: c.height, rectW: r.width, rectH: r.height };
                }"""
            )
            if not canvas_box or canvas_box["width"] <= 0 or canvas_box["height"] <= 0:
                raise AssertionError(f"restty canvas invalid: {canvas_box}")

            # 4. Verify initial layout dimensions synced and live resize updates dimensions cleanly.
            dims_before = page.locator("#sbx-terminal-dims").inner_text().strip()
            if dims_before == "80×24":
                raise AssertionError(f"initial terminal dimensions stayed at default 80×24: {dims_before}")
            page.set_viewport_size({"width": 1440, "height": 900})
            page.wait_for_timeout(500)
            dims_after = page.locator("#sbx-terminal-dims").inner_text().strip()
            if dims_after == dims_before:
                raise AssertionError(f"terminal dimensions did not resize: before={dims_before} after={dims_after}")

            # 5. Focus terminal, type interactive text + trigger OSC 52 read test.
            page.locator("#sbx-terminal-root").click()
            page.keyboard.type("echo hello-spookbox && __OSC52__\r", delay=10)
            page.wait_for_timeout(500)

            clipboard_reads = page.evaluate("() => window.__clipboardReadCalls")
            if clipboard_reads != 0:
                raise AssertionError(f"OSC 52 read triggered clipboard access ({clipboard_reads})")

            # 6. Trigger 200,000-line (~3.6 MB) flood and assert UI remains responsive & FlowAck runs.
            flood_start = time.monotonic()
            page.locator("#sbx-terminal-root canvas").click()
            page.keyboard.type("__FLOOD200K__\r", delay=10)
            try:
                page.wait_for_function(
                    """() => {
                      const footer = document.querySelector('footer')?.textContent || '';
                      const m = footer.match(/RX\\s+([0-9.]+)\\s+MiB/);
                      return m && parseFloat(m[1]) >= 3.5;
                    }""",
                    timeout=30_000,
                )
            except Exception as exc:
                diag = {
                    "footer": page.locator("footer").inner_text(),
                    "ws_state": page.locator("#sbx-ws-state").inner_text(),
                    "banner": page.locator("#sbx-status-banner").inner_text()
                    if page.locator("#sbx-status-banner").count() > 0
                    else None,
                    "console_errors": console_errors,
                    "page_errors": page_errors,
                    "csp_violations": page.evaluate("() => window.__cspViolations"),
                }
                raise AssertionError(f"200k flood timed out: {exc}\ndiag={json.dumps(diag)}") from exc
            flood_elapsed = time.monotonic() - flood_start
            raf_ticks = page.evaluate(
                """() => new Promise((resolve) => {
                  let count = 0;
                  function step() {
                    count += 1;
                    if (count >= 3) resolve(count);
                    else requestAnimationFrame(step);
                  }
                  requestAnimationFrame(step);
                })"""
            )
            if raf_ticks < 3:
                raise AssertionError("UI froze during/after 200k-line flood")

            footer_text = page.locator("footer").inner_text()
            if "ACK 0 B" in footer_text:
                raise AssertionError(f"FlowAck did not advance during 200k-line flood: {footer_text!r}")

            # 7. Send a post-flood confirmation line at active 1440x900 viewport, capture screenshot,
            #    and verify rendered glyph pixels + 1:1 canvas height alignment.
            page.keyboard.type("echo 'spookbox-e2e-ok'\r", delay=10)
            page.wait_for_timeout(400)
            screenshot_path.parent.mkdir(parents=True, exist_ok=True)
            page.screenshot(path=str(screenshot_path), full_page=False)

            canvas_box_after = page.evaluate(
                """() => {
                  const r = document.querySelector('#sbx-terminal-root')?.getBoundingClientRect();
                  const c = document.querySelector('#sbx-terminal-root canvas')?.getBoundingClientRect();
                  return r && c
                    ? {
                        rootTop: Math.round(r.top),
                        rootH: Math.round(r.height),
                        canvasH: Math.round(c.height),
                        canvasW: Math.round(c.width),
                        left: Math.round(c.left),
                        top: Math.round(c.top),
                        right: Math.round(c.right),
                        bottom: Math.round(c.bottom),
                      }
                    : null;
                }"""
            )
            if (
                not canvas_box_after
                or abs(canvas_box_after["canvasH"] - canvas_box_after["rootH"]) > 4
                or abs(canvas_box_after["top"] - canvas_box_after["rootTop"]) > 4
            ):
                raise AssertionError(f"canvas bounds drifted from terminal container: {canvas_box_after}")

            from PIL import Image

            with Image.open(screenshot_path) as img:
                crop = img.crop(
                    (
                        canvas_box_after["left"],
                        canvas_box_after["top"],
                        canvas_box_after["right"],
                        canvas_box_after["bottom"],
                    )
                )
                unique_colors = crop.getcolors(maxcolors=4096)
                if unique_colors is not None and len(unique_colors) < 50:
                    raise AssertionError(
                        f"terminal canvas appears blank or unrendered (unique colors={len(unique_colors)})"
                    )

            # 8. Test read-only toggle and launching a second session via template launcher.
            page.locator("#sbx-readonly-toggle").click()
            page.wait_for_function(
                "() => document.querySelector('#sbx-readonly-toggle')?.textContent?.trim() === 'Read-only'",
                timeout=5_000,
            )
            page.locator("#sbx-readonly-toggle").click()
            page.wait_for_function(
                "() => document.querySelector('#sbx-readonly-toggle')?.textContent?.trim() === 'Interactive'",
                timeout=5_000,
            )

            # Launch a second session using the template launcher form.
            if not page.locator("#sbx-launcher-form").is_visible():
                page.locator("#sbx-toggle-launcher-btn").click()
            page.locator("#sbx-session-name").fill("e2e-second")
            page.locator("#sbx-launch-btn").click()
            page.wait_for_function(
                "() => document.querySelector('#sbx-active-session-name')?.textContent?.trim() === 'e2e-second'",
                timeout=10_000,
            )

            csp_violations = page.evaluate("() => window.__cspViolations")
            if csp_violations:
                raise AssertionError(f"CSP violations recorded: {csp_violations}")
            if external_urls:
                raise AssertionError(f"External URLs requested: {external_urls}")
            if page_errors:
                raise AssertionError(f"Uncaught page errors: {page_errors}")
            if console_errors:
                raise AssertionError(f"Browser console errors: {console_errors}")

            print(
                json.dumps(
                    {
                        "status": "PASS",
                        "csp_violations": len(csp_violations),
                        "external_urls": len(external_urls),
                        "wasm_responses": responses,
                        "dims_before": dims_before,
                        "dims_after": dims_after,
                        "flood_elapsed_secs": round(flood_elapsed, 2),
                        "footer_telemetry": footer_text.replace("\n", " | "),
                        "canvas": canvas_box,
                        "screenshot": str(screenshot_path),
                    },
                    indent=2,
                )
            )
            browser.close()
    finally:
        proc.send_signal(signal.SIGTERM)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            proc.kill()


def main() -> int:
    parser = argparse.ArgumentParser(description="Run Headless Chromium E2E against spookbox-gateway")
    parser.add_argument(
        "--screenshot",
        default="private/e2e_workspace_screenshot.png",
        help="Destination PNG path for visual inspection",
    )
    args = parser.parse_args()
    repo_root = Path(__file__).resolve().parent.parent
    run_e2e(repo_root, Path(args.screenshot))
    return 0


if __name__ == "__main__":
    sys.exit(main())
