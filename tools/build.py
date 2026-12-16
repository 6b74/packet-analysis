#!/usr/bin/env python3
"""Bake data/*.json into index.html.

Each section's markup lives between <!-- build:NAME --> and <!-- /build:NAME -->
markers in index.html and is regenerated from data/ on every run. Asset links
get ?v=<content hash> so a deploy never pairs new markup with a cached old
stylesheet or script.

The page then needs no fetch(): it opens from file://, browser find works before
any script runs, and reads top to bottom with scripts off. assets/site.js turns the
same markup into the three-pane view.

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


def slug(text, seen):
    base = re.sub(r"[^a-z0-9]+", "-", text.lower()).strip("-")[:60]
    name, n = base, 2
    while name in seen:
        name, n = "%s-%d" % (base, n), n + 1
    seen.add(name)
    return name


def code_line(text, lang=""):
    return ('<div class="cmd"' + (' data-lang="%s"' % lang if lang else "") + '><code>' + e(text) + '</code>'
            '<button type="button" class="copy" aria-label="Copy to clipboard">copy</button></div>')


def node(label, inner):
    """One branch of the details pane. Native <details>, so it folds without a script."""
    return '<details class="node" open><summary>' + e(label) + "</summary>" + inner + "</details>" if inner else ""


def runnable(f):
    return not re.search(r"<\w+>", f)  # placeholders such as <suspect> are prose, not filters


def table(columns, rows):
    head = "".join("<th>" + e(c) + "</th>" for c in columns)
    body = "\n".join("<tr>" + "".join("<td>" + e(c) + "</td>" for c in r) + "</tr>" for r in rows)
    return "<table><thead><tr>" + head + "</tr></thead><tbody>\n" + body + "\n</tbody></table>"


# What the Protocol column says, and which Wireshark coloring rule the row borrows (site.css).
PROTO = {"Stream and noise": "Any", "Primitives": "Any", "TCP flags": "TCP", "IP header": "IP", "UDP and DNS": "DNS", "Identity and file sharing": "Auth, files",
         "VLAN tagged traffic": "VLAN", "Services": "Services"}
COLOR = {"TCP": "tcp", "UDP": "udp", "DNS": "udp", "DHCP": "udp", "HTTP": "http", "TLS": "tls", "ICMP": "icmp", "ARP": "arp", "Auth, files": "smb",
         "Services": "smb"}


def protocol(group, text):
    if group in ("TCP and UDP header", "Payload offsets"):
        return "UDP" if text.startswith("udp") else "TCP"
    if group == "DNS and other UDP":
        return "DNS" if "port 53 " in text + " " else "UDP"
    if group == "ICMP and ARP":
        return "ARP" if text.startswith("arp") else "ICMP"
    return PROTO.get(group, group)


class Pages:
    """Every entry is one numbered row, in the order the sections are built."""
    def __init__(self):
        self.n, self.ids = 0, set(KINDS)

    def entry(self, kind, proto, color, title, shown, body, ident=None):
        self.n += 1
        ident = ident or slug(title, self.ids)
        self.ids.add(ident)
        return ('<li class="pkt c-%s" id="%s" data-kind="%s"><a class="row" href="#%s"><span class="no">%d</span><span class="k">%s</span>'
                '<span class="p">%s</span><span class="i">%s</span><code class="f">%s</code></a><div class="body">%s</div></li>'
                % (color, e(ident), kind, e(ident), self.n, e(KINDS[kind]), e(proto), e(title), e(shown), body))

    def filters(self, kind, lang, items):
        out = []
        for it in items:
            proto = protocol(it["group"], it["filters"][0])
            body = node(KINDS[kind], "".join(code_line(f, lang) for f in it["filters"])) + node("Notes", "<p>%s</p>" % e(it["note"]) if it.get("note") else "")
            out.append(self.entry(kind, proto, COLOR.get(proto, "ip"), it["goal"], it["filters"][0], body))
        return "\n".join(out)

    def commands(self, items):
        out = []
        for it in items:
            tool = re.search(r"\b(tshark|tcpdump|editcap|mergecap|capinfos)\b", it["command"])
            body = node("Command", code_line(it["command"], "command")) + node("Notes", "<p>%s</p>" % e(it["note"]) if it.get("note") else "")
            out.append(self.entry("tshark", tool[1] if tool else "shell", "cmd", it["goal"], it["command"], body))
        return "\n".join(out)

    def patterns(self, patterns):
        out = []
        for p in patterns:
            tid, link = "", ""
            if p.get("tonk"):
                page, tid = p["tonk"]["page"], p["tonk"]["technique"]
                if page not in TONK_PAGES:
                    raise SystemExit("patterns.json: unknown TONK NET page %r for %s" % (page, p["pattern"]))
                link = '<p><a href="%s%s.html#%s" target="_blank" rel="noopener">Hunt %s on TONK NET</a></p>' % (TONK_NET, e(page), e(tid), e(tid))
            elif p.get("attack"):
                tid = p["attack"]
                if not re.match(r"^T\d{4}(\.\d{3})?$", tid):
                    raise SystemExit("patterns.json: bad ATT&CK id %r for %s" % (tid, p["pattern"]))
                link = ('<p><a href="https://attack.mitre.org/techniques/%s/" target="_blank" rel="noopener">%s on MITRE ATT&amp;CK</a> (no TONK NET row yet)</p>'
                        % (e(tid.replace(".", "/")), e(tid)))
            body = (node("Indicators", "<p>%s</p>" % e(p["indicators"])) + node("Start here", "".join(code_line(f, "display") for f in p["filters"])
                    + ("<p>%s</p>" % e(p["action"]) if p.get("action") else "")) + node("Technique", link))
            out.append(self.entry("patterns", tid or "Anomaly", "bad", p["pattern"], p["filters"][0], body))
        return "\n".join(out)

    def headers(self, tables):
        return "\n".join(self.entry("headers", "Zeek, Suricata" if t["title"] == ZEEK_TABLE else "Table", "ref", t["title"], ", ".join(r[0] for r in t["rows"]),
                                    node("Reference", table(t["columns"], t["rows"])),
                                    "zeek" if t["title"] == ZEEK_TABLE else None) for t in tables)

    def notes(self, concepts, workflow, checklist):
        steps = "<ol>" + "".join("<li>" + re.sub(r"`([^`]+)`", lambda m: "<code>" + e(m[1]) + "</code>", e(x)) + "</li>" for x in workflow) + "</ol>"
        out = [self.entry("concepts", "Workflow", "ref", "Triage workflow", "capinfos, hierarchy, conversations, pivot, write up", node("Steps", steps), "workflow")]
        for c in concepts:
            body = node("Explanation", ('<pre class="hex" aria-label="Hex dump">' + e(c["hex"]) + "</pre>" if c.get("hex") else "") + "".join("<p>" + e(p) + "</p>" for p in c["body"]))
            body += node("Look for", "<ul>" + "".join("<li>" + e(x) + "</li>" for x in c["look_for"]) + "</ul>" if c.get("look_for") else "")
            shown = []
            for key, label, lang in (("filters", "Display filters", "display"), ("bpf", "Capture filters", "bpf")):
                items = [f for f in c.get(key, []) if runnable(f)]
                shown += items
                body += node(label, "".join(code_line(f, lang) for f in items))
            out.append(self.entry("concepts", "Concept", "ref", c["title"], shown[0] if shown else "", body, c["id"]))
        checks = "".join('<div class="check"><input type="checkbox" id="chk-%s"><label for="chk-%s">%s</label></div>' % (e(i["id"]), e(i["id"]), e(i["text"])) for i in checklist)
        out.append(self.entry("concepts", "Checklist", "ref", "Core analysis skills", "Tick off what you can do from memory",
                              node("Skills", '<p class="progress" id="progress"></p>' + checks + "<p>Progress is saved in this browser only.</p>"), "checklist"))
        return "\n".join(out)


# section id -> (name in the Type column)
KINDS = {"wireshark": "Display filter", "bpf": "Capture filter", "tshark": "Command", "patterns": "Attack", "headers": "Header", "concepts": "Note"}
TONK_NET = "https://tonk.6b74.dev/net/"
TONK_PAGES = {"recon", "initial_access", "discovery", "lateral", "credential", "collection", "c2", "exfil", "impact", "cloud", "ics"}


def render_meta(meta):
    v = meta["verified_with"]
    return e("Filters tested on tshark %s and tcpdump %s, %s" % (v["tshark"], v["tcpdump"], meta["last_verified"]))


def render_matches(matches):
    """Example packets, inline because a page opened from disk cannot fetch. < is escaped so no data can end the script."""
    return '<script type="application/json" id="matches">' + json.dumps(matches, ensure_ascii=False, separators=(",", ":")).replace("<", "\\u003c") + "</script>"


def sections():
    p = Pages()
    return {
        "meta": render_meta(load("meta.json")),
        "wireshark": p.filters("wireshark", "display", load("wireshark.json")),
        "bpf": p.filters("bpf", "bpf", load("bpf.json")),
        "tshark": p.commands(load("tshark.json")),
        "patterns": p.patterns(load("patterns.json")),
        "headers": p.headers(load("headers.json")),
        "concepts": p.notes(load("concepts.json"), load("workflow.json"), load("checklist.json")),
        "matches": render_matches(load("matches.json")),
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
