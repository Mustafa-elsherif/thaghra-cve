"""Open the page on a phone and a desk screen with every outside request refused.

python tests/browser_smoke.py _site      # a folder holding docs/site and the model file
"""

import os
import sys
from functools import partial
from http.server import SimpleHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Thread

from playwright.sync_api import sync_playwright


class Quiet(SimpleHTTPRequestHandler):
    def log_message(self, *args):
        pass


def exercise(page, base, width):
    errors = []
    page.on("pageerror", lambda exc: errors.append(str(exc)))
    page.on("console", lambda m: m.type == "error" and errors.append(m.text))
    page.route("**/*", lambda r: r.continue_() if r.request.url.startswith(base) else r.abort())
    page.set_default_timeout(20000)
    page.goto(base + "/", wait_until="networkidle")
    page.locator("#verdict .p").wait_for()
    assert page.inner_text("#verdict .p").endswith("%")
    assert page.locator("#watch li").count() == 15
    assert page.locator("#curve path").count() == 2
    assert page.inner_text("#h-test") == "39,937"
    page.fill(
        "#f-text", "Unauthenticated remote code execution in the VPN gateway via a crafted request."
    )
    page.fill("#f-vector", "AV:N/AC:L/PR:N/UI:N")
    hot = page.inner_text("#verdict .p")
    page.fill("#f-text", "A typo in the help page.")
    page.fill("#f-vector", "")
    page.fill("#f-score", "")
    assert float(page.inner_text("#verdict .p")[:-1]) < float(hot[:-1])
    page.fill("#f-vector", "AV:Q")
    assert "Not a CVSS 3 vector part" in page.inner_text("#verdict")
    assert page.evaluate("document.fonts.check('600 40px Spectral')")
    assert page.evaluate("document.documentElement.scrollWidth") <= width
    assert not errors, errors


if __name__ == "__main__":
    site = Path(sys.argv[1] if len(sys.argv) > 1 else "_site").resolve()
    handler = partial(Quiet, directory=str(site))
    with ThreadingHTTPServer(("127.0.0.1", 0), handler) as http:
        Thread(target=http.serve_forever, daemon=True).start()
        base = f"http://127.0.0.1:{http.server_port}"
        with sync_playwright() as p:
            browser = p.chromium.launch(channel=os.getenv("BROWSER_CHANNEL") or None)
            for width, height in [(390, 844), (1280, 900)]:
                tab = browser.new_page(viewport={"width": width, "height": height})
                exercise(tab, base, width)
                print("Passed", width)
                tab.close()
            browser.close()
        http.shutdown()
