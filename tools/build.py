#!/usr/bin/env python3
"""Bake data/*.json into index.html.

Each section's markup lives between <!-- build:NAME --> and <!-- /build:NAME -->
markers in index.html and is regenerated from data/ on every run. Asset links
get ?v=<content hash> so a deploy never pairs new markup with a cached old
stylesheet or script.

The page then needs no fetch(): it opens from file://, browser find works before
any script runs, and assets/site.js only adds copy buttons, search and checklist
state on top of the static markup.

Usage:
  python3 tools/build.py          rewrite index.html
  python3 tools/build.py --check  exit 1 if index.html is out of date (CI)
"""
import hashlib
import json
import os
import re
import sys
from html import escape

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DATA = os.path.join(ROOT, "data")
INDEX = os.path.join(ROOT, "index.html")
ZEEK_TABLE = "Zeek and Suricata reference"


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return json.load(fh)


def e(text):
    return escape(str(text), quote=True)


def code_line(text):
    return ('<div class="cmd"><code>' + e(text) + '</code>'
            '<button type="button" class="copy" aria-label="Copy to clipboard">copy</button></div>')


def runnable(f):
    return "<" not in f  # placeholders such as <suspect> are prose, not filters


# Column proportions per table family, so every table of a family shares one grid.
GRIDS = {
    "ref": (22, 42, 36),      # Goal / Filter or Command / Note
    "anchor": (20, 26, 54),   # anchors and Zeek/Suricata: short field, long meaning
    "pattern": (20, 34, 46),  # Pattern / Indicators / Start here
}


def table(columns, rows, grid):
    cols = "".join('<col style="width:%d%%">' % w for w in GRIDS[grid])
    head = "".join("<th>" + e(c) + "</th>" for c in columns)
    body = "\n".join('<tr class="entry">' + "".join("<td>" + cell + "</td>" for cell in r) + "</tr>"
                     for r in rows)
    return ('<table class="grid-' + grid + '"><colgroup>' + cols + "</colgroup><thead><tr>" + head +
            "</tr></thead><tbody>\n" + body + "\n</tbody></table>")


def grouped(items):
    order, groups = [], {}
    for it in items:
        g = it.get("group") or "General"
        if g not in groups:
            groups[g] = []
            order.append(g)
        groups[g].append(it)
    return [(g, groups[g]) for g in order]


def render_filters(items):
    out = []
    for name, entries in grouped(items):
        rows = [[e(it["goal"]), "".join(code_line(f) for f in it["filters"]), e(it.get("note", ""))]
                for it in entries]
        out.append("<h3>" + e(name) + "</h3>\n" + table(["Goal", "Filter", "Note"], rows, "ref"))
    return "\n".join(out)


def render_commands(items):
    out = []
    for name, entries in grouped(items):
        rows = [[e(it["goal"]), code_line(it["command"]), e(it.get("note", ""))] for it in entries]
        out.append("<h3>" + e(name) + "</h3>\n" + table(["Goal", "Command", "Note"], rows, "ref"))
    return "\n".join(out)


def render_concepts(concepts):
    """First concept is shown open; the rest are native <details> so every title
    stays scannable. Search in site.js opens a collapsed one when it matches."""
    out = []
    for n, c in enumerate(concepts):
        inner = []
        if c.get("hex"):
            inner.append('<pre class="hex" aria-label="Hex dump">' + e(c["hex"]) + "</pre>")
        inner += ["<p>" + e(p) + "</p>" for p in c["body"]]
        if c.get("look_for"):
            inner.append('<p class="note">Look for:</p><ul class="look">' +
                         "".join("<li>" + e(x) + "</li>" for x in c["look_for"]) + "</ul>")
        for key, label in (("filters", "Display filters"), ("bpf", "BPF")):
            items = [f for f in c.get(key, []) if runnable(f)]
            if items:
                inner.append('<p class="note">' + label + ":</p>" + "".join(code_line(f) for f in items))
        if n == 0:
            out.append('<article class="card entry" id="' + e(c["id"]) + '">\n<h3>' + e(c["title"]) + "</h3>\n" +
                       "\n".join(inner) + "\n</article>")
        else:
            out.append('<details class="card entry" id="' + e(c["id"]) + '">\n<summary><h3>' + e(c["title"]) +
                       "</h3></summary>\n" + "\n".join(inner) + "\n</details>")
    return "\n".join(out)


def render_headers(tables):
    return "\n".join("<h3>" + e(t["title"]) + "</h3>\n" +
                     table(t["columns"], [[e(c) for c in r] for r in t["rows"]], "anchor")
                     for t in tables if t["title"] != ZEEK_TABLE)


def render_zeek(tables):
    return "\n".join(table(t["columns"], [[e(c) for c in r] for r in t["rows"]], "anchor")
                     for t in tables if t["title"] == ZEEK_TABLE)


TONK_NET = "https://tonk.6b74.dev/net/"
TONK_PAGES = {"recon", "initial_access", "discovery", "lateral", "credential", "collection", "c2", "exfil", "impact", "cloud", "ics"}


def render_patterns(patterns):
    rows = []
    for p in patterns:
        name = e(p["pattern"])
        if p.get("tonk"):
            page, tid = p["tonk"]["page"], p["tonk"]["technique"]
            if page not in TONK_PAGES:
                raise SystemExit("patterns.json: unknown TONK NET page %r for %s" % (page, p["pattern"]))
            name += ('<a class="tonk-ref" href="%s%s.html#%s" target="_blank" rel="noopener" '
                     'title="Hunt %s on TONK NET">%s &#8599;</a>' % (TONK_NET, e(page), e(tid), e(tid), e(tid)))
        elif p.get("attack"):
            tid = p["attack"]
            if not re.match(r"^T\d{4}(\.\d{3})?$", tid):
                raise SystemExit("patterns.json: bad ATT&CK id %r for %s" % (tid, p["pattern"]))
            path = tid.replace(".", "/")
            name += ('<a class="tonk-ref" href="https://attack.mitre.org/techniques/%s/" target="_blank" rel="noopener" '
                     'title="%s on MITRE ATT&amp;CK (no TONK NET row yet)">%s &#8599;</a>' % (e(path), e(tid), e(tid)))
        cell = "".join(code_line(f) for f in p["filters"])
        if p.get("action"):
            cell += '<span class="note">' + e(p["action"]) + "</span>"
        rows.append([name, e(p["indicators"]), cell])
    return table(["Pattern", "Indicators", "Start here"], rows, "pattern")


def render_checklist(items):
    return "\n".join('<div class="check entry"><input type="checkbox" id="chk-' + e(i["id"]) + '">'
                     '<label for="chk-' + e(i["id"]) + '">' + e(i["text"]) + "</label></div>"
                     for i in items)


def render_meta(meta):
    v = meta["verified_with"]
    return e("Verified against tshark %s and tcpdump %s. Last verified %s." %
             (v["tshark"], v["tcpdump"], meta["last_verified"]))


def sections():
    headers = load("headers.json")
    return {
        "meta": render_meta(load("meta.json")),
        "concepts": render_concepts(load("concepts.json")),
        "wireshark": render_filters(load("wireshark.json")),
        "bpf": render_filters(load("bpf.json")),
        "tshark": render_commands(load("tshark.json")),
        "headers": render_headers(headers),
        "zeek": render_zeek(headers),
        "patterns": render_patterns(load("patterns.json")),
        "checklist": render_checklist(load("checklist.json")),
    }


def asset_version(path):
    with open(os.path.join(ROOT, path), "rb") as fh:
        return hashlib.sha256(fh.read()).hexdigest()[:10]


def build(html):
    for name, markup in sections().items():
        pattern = re.compile(r"(<!-- build:%s -->).*?(<!-- /build:%s -->)" % (name, name), re.S)
        if not pattern.search(html):
            raise SystemExit("index.html is missing the build:%s markers" % name)
        html = pattern.sub(lambda m: m.group(1) + "\n" + markup + "\n" + m.group(2)
                           if name != "meta" else m.group(1) + markup + m.group(2), html)
    return re.sub(r'(["\'])(assets/[\w.-]+\.(?:css|js))(?:\?v=[\w]+)?\1',
                  lambda m: m.group(1) + m.group(2) + "?v=" + asset_version(m.group(2)) + m.group(1), html)


def main():
    with open(INDEX, encoding="utf-8") as fh:
        current = fh.read()
    fresh = build(current)
    if "--check" in sys.argv:
        if fresh != current:
            print("index.html is out of date with data/ or assets/: run python3 tools/build.py")
            return 1
        print("index.html is up to date")
        return 0
    if fresh != current:
        with open(INDEX, "w", encoding="utf-8") as fh:
            fh.write(fresh)
        print("index.html rebuilt")
    else:
        print("index.html already up to date")
    return 0


if __name__ == "__main__":
    sys.exit(main())
