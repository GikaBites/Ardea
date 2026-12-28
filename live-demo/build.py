#!/usr/bin/env python3
"""Turns the demo console into a folder of plain web pages: the live demo.

It runs the real web console (publisher/) in demo mode, sample data only, on an empty Postgres database. It saves
every page, and every answer the page scripts ask for, and adds assets/demo.js, which plays those answers back in
the browser. The result needs no server and no sign-in: it opens at once and works on any static web host.

    python3 live-demo/build.py --out live-demo/dist          (live-demo/README.md: the database it needs)
"""
import argparse
import html
import json
import os
import pathlib
import re
import shutil
import sys
import time
from collections import deque
from urllib.parse import parse_qsl, urlencode, urljoin, urlsplit

HERE = pathlib.Path(__file__).resolve().parent
PUBLISHER = HERE.parent / "publisher"
BASE = "https://localhost"
SITE = "https://ardeasecurity.com"
INSTALL_URL = SITE + "/#install"

# Where the crawl starts. The variants are what the menus on those pages can choose; links find the rest.
SEEDS = ["/", "/queue", "/incidents", "/isolated", "/admin/users", "/admin/settings/overview",
         "/insights/report", "/insights/trends", "/insights/tuning", "/insights/suppressions"]
SEEDS += [f"/incidents?status={s}&range={r}" for s in ("attention", "resolved", "all") for r in ("24h", "7d", "30d", "90d")]
SEEDS += [f"/queue?who={w}&range={r}" for w in ("mine", "unassigned", "all") for r in ("7d", "30d", "90d")]
SEEDS += [f"/insights/report?range={r}" for r in ("7d", "30d", "90d")]
SEEDS += [f"/insights/{s}?siem={i}" for s in ("report", "trends", "tuning", "suppressions") for i in ("hq", "acme")]
PAGES = ("/queue", "/incidents", "/isolated", "/insights", "/admin/users", "/admin/settings")
KEEP_ARGS = {"status", "range", "who", "stage", "siem", "download"}      # other arguments are filters: not saved


def normal(url: str) -> str:
    """One spelling per page: arguments sorted, empty ones left out."""
    s = urlsplit(url)
    args = sorted((k, v) for k, v in parse_qsl(s.query) if v)
    return s.path + ("?" + urlencode(args) if args else "")


def wanted(url: str) -> bool:
    s = urlsplit(url)
    if s.path != "/" and not s.path.startswith(PAGES):
        return False
    return all(k in KEEP_ARGS for k, _ in parse_qsl(s.query))


def file_name(url: str, mimetype: str) -> str:
    s = urlsplit(url)
    name = re.sub(r"[^A-Za-z0-9.]+", "-", s.path.strip("/")) or "index"
    args = "-".join(f"{k}-{v}" for k, v in parse_qsl(s.query))
    if args:
        name += "--" + re.sub(r"[^A-Za-z0-9.]+", "-", args)
    if mimetype == "text/html":
        return name + ".html"
    return name if "." in name else name + {"text/csv": ".csv", "text/plain": ".txt"}.get(mimetype, ".bin")


class Console:
    """The real web console, signed in as the demo user, without a network in between."""

    def __init__(self):
        sys.path.insert(0, str(PUBLISHER))
        sys.dont_write_bytecode = True
        import app
        self.client = app.app.test_client()
        r = self.client.post("/login", data={"username": "demo", "password": "demo", "next": "/"}, base_url=BASE,
                             headers={"Sec-Fetch-Site": "same-origin"})
        if r.status_code != 302:
            sys.exit("Could not sign in as demo: is this an empty database, and is ARDEA_DEMO=true?")

    def get(self, url):
        return self.client.get(url, base_url=BASE)

    def json(self, url):
        r = self.get(url)
        if r.status_code != 200:
            sys.exit(f"{url} answered {r.status_code}")
        return r.get_json()


def crawl(console) -> tuple[dict, dict]:
    """url -> response for every page the menus and links reach, and url -> url for the redirects."""
    todo, pages, moved = deque(normal(u) for u in SEEDS), {}, {}
    while todo:
        url = todo.popleft()
        if url in pages or url in moved:
            continue
        r = console.get(url)
        if r.status_code in (301, 302, 303):
            moved[url] = normal(r.headers["Location"].removeprefix(BASE))
            if wanted(moved[url]):
                todo.append(moved[url])
            continue
        if r.status_code != 200:
            sys.exit(f"{url} answered {r.status_code}")
        pages[url] = r
        if r.mimetype != "text/html":
            continue
        for href in re.findall(r'href="([^"]*)"', r.get_data(as_text=True)):
            href = html.unescape(href).split("#")[0]
            if not href or href.startswith(("http:", "https:", "mailto:")):
                continue
            target = normal(urljoin("https://x" + url, href).removeprefix("https://x"))
            if wanted(target) and target not in pages:
                todo.append(target)
    return pages, moved


def rewrite(page: str, url: str, files: dict) -> str:
    """Links and files relative to the folder, so the demo works in any folder of any web host."""
    def link(m):
        attr, value = m.group(1), html.unescape(m.group(2))
        if value.startswith(("http:", "https:", "mailto:", "data:", "#")):
            return m.group(0)
        if value.startswith("/static/"):
            return f'{attr}="{html.escape(value[1:])}"'
        target, _, anchor = urljoin("https://x" + url, value).removeprefix("https://x").partition("#")
        anchor = "#" + anchor if anchor else ""
        if attr == "action":
            return f'{attr}="{html.escape(normal(target))}"'            # demo.js answers forms
        found = files.get(normal(target))
        if found:
            return f'{attr}="{html.escape(found + anchor)}"'
        if urlsplit(target).path == "/":                               # the alert list filters in the browser
            query = urlsplit(target).query
            return f'{attr}="index.html{"?" + html.escape(query) if query else ""}{anchor}"'
        if target.startswith("/api/alerts.csv"):
            return f'{attr}="alerts.csv" download'
        return f'{attr}="#" data-demo-only="{html.escape(urlsplit(target).path)}"'

    page = re.sub(r'\b(href|src|action)="([^"]*)"', link, page)
    page = re.sub(r'(name="csrf_token" value=")[^"]*', r"\1", page)
    page = re.sub(r'(name="csrf-token" content=")[^"]*', r"\1", page)
    page = re.sub(r'<div class="ar-demo" role="note">.*?</div>', BANNER, page, flags=re.S)
    page = re.sub(r'<div class="ar-nav__user">.*?</form>\s*</div>', "", page, flags=re.S)     # no account here
    front = 'id="ardea-state"' in page                                 # the alert list: the page people share
    about = ("The real Ardea console with sample alerts. Open an alert, see its evidence and every query behind the "
             "verdict. No sign-in, nothing to install.")
    head = (f'<meta name="description" content="{about}" />\n' + (SHARE.format(about=about) if front else
            '\t\t<meta name="robots" content="noindex" />\n') +
            '\t\t<link rel="stylesheet" href="assets/demo.css" />\n'
            '\t\t<script src="assets/data.js"></script>\n\t\t<script src="assets/demo.js"></script>\n\t')
    page = page.replace("</head>", "\t" + head + "</head>", 1)
    if front:                                                          # its data and the tour
        page = page.replace('<script src="static/js/app.js">', '<script src="assets/alerts.js"></script>\n'
                            '<script src="assets/state.js"></script>\n<script src="static/js/app.js">', 1)
        page = page.replace("</body>", '<script src="assets/tour.js"></script>\n\t</body>', 1)
        page = page.replace("<title>Alerts · Ardea</title>", f"<title>{TITLE}</title>")
    return page


TITLE = "Ardea live demo: an AI analyst for Elastic Security alerts"
SHARE = (f'\t\t<link rel="canonical" href="{SITE}/demo/" />\n\t\t<meta property="og:type" content="website" />\n'
         f'\t\t<meta property="og:url" content="{SITE}/demo/" />\n\t\t<meta property="og:title" content="{TITLE}" />\n'
         '\t\t<meta property="og:description" content="{about}" />\n'
         f'\t\t<meta property="og:image" content="{SITE}/og.png" />\n'
         '\t\t<meta name="twitter:card" content="summary_large_image" />\n')
BANNER = (f'<div class="ar-demo dm-bar" role="note"><span><b>Live demo</b> with sample alerts. '
          f'<span class="dm-bar__more">The verdicts are examples, and every Pro and MSP feature is on.</span></span>'
          f'<span class="dm-bar__cta"><a class="dm-tourlink" href="index.html?tour=1">Take the 1-minute tour</a>'
          f'<a class="dm-install" href="{INSTALL_URL}" target="_top">Install free</a></span></div>')


def main():
    p = argparse.ArgumentParser(description="Save the demo console as static pages.")
    p.add_argument("--out", default=str(HERE / "dist"))
    out = pathlib.Path(p.parse_args().out).resolve()
    os.environ["ARDEA_DEMO"] = "true"
    os.environ.setdefault("ARDEA_MINUTES_PER_ALERT", "10")
    os.environ["TZ"] = "UTC"                                           # demo.js moves the times to the visitor's
    time.tzset()
    if out.exists():
        shutil.rmtree(out)
    (out / "assets").mkdir(parents=True)

    console = Console()
    built = int(time.time() * 1000)
    pages, moved = crawl(console)
    files = {url: file_name(url, r.mimetype) for url, r in pages.items()}
    if len(set(files.values())) != len(files):
        sys.exit("Two pages would get the same file name")
    files |= {url: files[target] for url, target in moved.items() if target in files}
    for url, r in pages.items():
        target = out / files[url]
        if r.mimetype == "text/html":
            target.write_text(rewrite(r.get_data(as_text=True), url, files), encoding="utf-8")
        else:
            target.write_bytes(r.data)
    (out / "alerts.csv").write_bytes(console.get("/api/alerts.csv").data)

    alerts, offset = [], 0
    while True:
        part = console.json(f"/api/alerts?limit=100&offset={offset}")
        alerts += part["alerts"]
        if not part["has_more"]:
            break
        offset = part["next_offset"]
    trails, questions, machines = {}, {}, {}
    for a in alerts:
        trail = console.json(f"/api/alerts/{a['alert_id']}/trail")
        trails[a["alert_id"]] = {"steps": trail["steps"], "feedback": trail["feedback"]}
        asked = console.json(f"/api/alerts/{a['alert_id']}/questions")["questions"]
        if asked:
            questions[a["alert_id"]] = asked
        machine = console.json(f"/api/alerts/{a['alert_id']}/machine")
        if machine["state"] != "unknown":
            machines[machine["host"]] = machine["state"]

    def script(name, var, value):
        text = json.dumps(value, ensure_ascii=False, separators=(",", ":"), default=str).replace("</", "<\\/")
        (out / "assets" / name).write_text(f"window.{var}={text};\n", encoding="utf-8")

    script("data.js", "ARDEA_DEMO", {"built": built, "pages": files, "install": INSTALL_URL})
    script("alerts.js", "ARDEA_DEMO_ALERTS", {"alerts": alerts, "trails": trails, "questions": questions, "machines": machines})
    for f in sorted((HERE / "assets").iterdir()):
        shutil.copy(f, out / "assets" / f.name)
    shutil.copytree(PUBLISHER / "static", out / "static")
    size = sum(f.stat().st_size for f in out.rglob("*") if f.is_file())
    print(f"{len(pages)} pages, {len(alerts)} alerts, {size / 1e6:.1f} MB in {out}")


if __name__ == "__main__":
    main()
