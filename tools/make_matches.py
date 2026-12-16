#!/usr/bin/env python3
"""Find a real packet for every filter, and real output for every command. Writes data/matches.json.

For each display filter and BPF expression: the first packet in the test capture that
tshark or tcpdump says it matches, how many match, and which bytes of that packet the
filter reads. Byte positions come from tshark's own dissection (PDML), and a field is
only marked when the bytes at that position equal the value tshark reports. Fields that
Wireshark works out for itself, or reads from reassembled data, have no bytes to mark.

Run tools/make_sample.py first, then this, then tools/build.py. Needs tshark and tcpdump.
"""
import ctypes
import ctypes.util
import json
import os
import re
import subprocess
import tempfile
import xml.etree.ElementTree as ET

from verify import SAMPLE, DATA, load

OUT = os.path.join(DATA, "matches.json")
CAP = 320          # bytes kept per packet, enough for every header and the start of the payload
LINES, WIDTH = 16, 150   # command output kept


def run(cmd):
    # stdin, not a path: some distributions confine tshark with AppArmor
    with open(SAMPLE, "rb") as fh:
        p = subprocess.run(cmd, stdin=fh, capture_output=True, env={**os.environ, "TZ": "UTC"})
    return p.stdout.decode(errors="replace") if p.returncode == 0 else ""


def dissect():
    """frame number -> {bytes, info, fields: [(name, pos, size)], layers: {name: pos}}"""
    info = {}
    for ln in run(["tshark", "-n", "-r", "-", "-T", "fields", "-e", "frame.number", "-e", "_ws.col.Protocol", "-e", "_ws.col.Source",
                   "-e", "_ws.col.Destination", "-e", "_ws.col.Info"]).splitlines():
        n, *rest = ln.split("\t")
        info[int(n)] = rest
    frames = {}
    hexes = run(["tshark", "-n", "-r", "-", "-T", "json", "-x"])
    raw = [bytes.fromhex(p["_source"]["layers"]["frame_raw"][0]) for p in json.loads(hexes, strict=False)]
    for n, pkt in enumerate(ET.fromstring(run(["tshark", "-n", "-r", "-", "-T", "pdml"])).iter("packet"), 1):
        data, fields, layers = raw[n - 1], [], {}
        for proto in pkt.findall("proto"):
            name = proto.get("name")
            if name in ("geninfo", "frame") or name.startswith("fake"):
                continue
            pos, size = int(proto.get("pos") or 0), int(proto.get("size") or 0)
            layers.setdefault(name, pos)
            fields.append((name, pos, size))
            for f in proto.iter("field"):
                pos, size = int(f.get("pos") or 0), int(f.get("size") or 0)
                val = f.get("unmaskedvalue") or f.get("value") or ""
                if f.get("name") and size and val and data[pos:pos + size].hex() == val.lower():
                    fields.append((f.get("name"), pos, size))
        frames[n] = {"bytes": data, "info": info[n], "fields": fields, "layers": layers}
    return frames


def merge(hits):
    """One entry per field and place, in byte order."""
    return [list(h) for h in sorted(set(hits), key=lambda h: (h[1], h[2], h[0]))]


def display_bytes(expr, fr):
    names = set(re.findall(r"[a-z][\w-]*(?:\.[\w-]+)*", re.sub(r'"[^"]*"', "", expr)))
    hits, protos = [], []
    for text in re.findall(r'\bframe (?:contains|matches) "(?:\(\?i\))?([^"]+)"', expr):
        at = fr["bytes"].lower().find(text.lower().encode())
        if at >= 0:
            hits.append((f'"{text}"', at, len(text)))
    for name, pos, size in fr["fields"]:
        if name in names and pos + size <= len(fr["bytes"]):
            if "." in name:
                if name + "#1" in expr and any(h[0] == name for h in hits):
                    continue   # only the first, outer one was asked for
                hits.append((name, pos, size))
            else:
                protos.append((name, pos, size))
    return merge(hits or protos)


CONST = {"tcpflags": 13, "icmptype": 0, "icmpcode": 1, "icmp6type": 0, "icmp6code": 1}
LAYER = {"ether": "eth", "ip6": "ipv6", "icmp6": "icmpv6"}


def bpf_bytes(expr, fr):
    """Follow each proto[offset:size] in the packet, including offsets computed from other bytes."""
    data, layers, hits = fr["bytes"], fr["layers"], []

    def value(text):
        out, i = "", 0
        for m in iter(lambda: re.compile(r"\b(ether|ip6|ip|tcp|udp|icmp6|icmp|arp)\s*\[").search(text, i), None):
            depth, j = 1, m.end()
            while depth:
                depth += {"[": 1, "]": -1}.get(text[j], 0)
                j += 1
            inner, size = text[m.end():j - 1], 1
            if re.search(r":\s*[124]$", inner):
                inner, size = inner.rsplit(":", 1)[0], int(inner[-1])
            name, off = m[1], value(inner)
            base = layers.get(LAYER.get(name, name))
            if base is None or off is None or base + off + size > len(data):
                return None
            hits.append((f"{name}[{off}:{size}]" if size > 1 else f"{name}[{off}]", base + off, size))
            out += text[i:m.start()] + str(int.from_bytes(data[base + off:base + off + size], "big"))
            i = j
        out += text[i:]
        for k, v in CONST.items():
            out = re.sub(r"\b%s\b" % k, str(v), out)
        return eval(out, {"__builtins__": {}}) if re.fullmatch(r"[\s\da-fx()&|<>+*/-]+", out) else None

    for m in re.finditer(r"\b(ether|ip6|ip|tcp|udp|icmp6|icmp|arp)\s*\[", expr):
        depth, j = 1, m.end()
        while depth:
            depth += {"[": 1, "]": -1}.get(expr[j], 0)
            j += 1
        value(expr[m.start():j])
    words = re.sub(r"\[[^\]]*\]+", "", expr)
    want = []
    for key, what in ((r"(?<!ether )\b(?:host|net)\b", ("ip.src", "ip.dst", "ipv6.src", "ipv6.dst", "arp.src.proto_ipv4", "arp.dst.proto_ipv4")), (r"\b(?:port|portrange)\b", ("tcp.srcport", "tcp.dstport", "udp.srcport", "udp.dstport")),
                      (r"\bether host\b|\bether (?:multicast|broadcast)\b", ("eth.dst",) if "cast" in expr else ("eth.src", "eth.dst")), (r"\bvlan\b", ("vlan.id",))):
        for m in re.finditer(key, words):
            side = re.search(r"\b(src|dst)\s+(?:and\s+|or\s+)?$", words[:m.start()])
            want += [w for w in what if not side or (side[1] == "src") == ("src" in w)]
    hits += [f for f in fr["fields"] if f[0] in want]
    if not hits and re.search(r"\b(ip6?|tcp|udp|icmp6?|arp|vlan|proto)\b", expr):   # a bare protocol name is a test on the type and protocol bytes
        hits = [f for f in fr["fields"] if f[0] in ("eth.type", "ip.proto", "ipv6.nxt") and f[1] < 60]
    return merge(hits)


class Program(ctypes.Structure):
    _fields_ = [("len", ctypes.c_uint), ("insns", ctypes.c_void_p)]


class Header(ctypes.Structure):
    _fields_ = [("sec", ctypes.c_long), ("usec", ctypes.c_long), ("caplen", ctypes.c_uint32), ("len", ctypes.c_uint32)]


def bpf_frames(expr, frames):
    """Which frames a capture filter keeps, asked of libpcap itself. tcpdump numbers only what it prints."""
    pcap = ctypes.CDLL(ctypes.util.find_library("pcap"))
    pcap.pcap_open_dead.restype = ctypes.c_void_p
    handle, prog = ctypes.c_void_p(pcap.pcap_open_dead(1, 262144)), Program()
    if pcap.pcap_compile(handle, ctypes.byref(prog), expr.encode(), 1, 0xffffffff):
        raise SystemExit(f"libpcap rejects: {expr}")
    keep = [n for n, f in frames.items()
            if pcap.pcap_offline_filter(ctypes.byref(prog), ctypes.byref(Header(0, 0, len(f["bytes"]), len(f["bytes"]))), f["bytes"])]
    pcap.pcap_freecode(ctypes.byref(prog))
    pcap.pcap_close(handle)
    return keep


def matching(kind, expr, frames):
    if kind == "bpf":
        return bpf_frames(expr, frames)
    return [int(n) for n in run(["tshark", "-n", "-r", "-", "-Y", expr, "-T", "fields", "-e", "frame.number"]).split()]


def output(command):
    """Run a read-only command on the test capture, as file.pcapng in an empty folder."""
    if "file.pcapng" not in command or re.search(r"<|>|-w |--export|-i |KEYLOG|^editcap|^mergecap", command):
        return None
    with tempfile.TemporaryDirectory() as tmp:
        subprocess.run(["editcap", "-F", "pcapng", "-", os.path.join(tmp, "file.pcapng")], stdin=open(SAMPLE, "rb"), capture_output=True, check=True)
        p = subprocess.run(["bash", "-c", command], cwd=tmp, capture_output=True, timeout=60, env={**os.environ, "TZ": "UTC"})
    lines = [ln.rstrip()[:WIDTH] for ln in p.stdout.decode(errors="replace").expandtabs(4).splitlines()]
    while lines and not lines[0]:
        lines.pop(0)
    if p.returncode or not any(lines):
        return None
    return {"lines": lines[:LINES], "more": max(0, len(lines) - LINES)}


def main():
    frames = dissect()
    used, out = {}, {"display": {}, "bpf": {}, "commands": {}}
    todo = [("display", f) for it in load("wireshark.json") + load("patterns.json") + load("concepts.json") for f in it.get("filters", [])]
    todo += [("bpf", f) for it in load("bpf.json") for f in it["filters"]] + [("bpf", f) for it in load("concepts.json") for f in it.get("bpf", [])]
    for kind, expr in todo:
        if "<" in expr and kind == "display" and re.search(r"<\w+>", expr):
            continue
        nums = matching(kind, expr, frames)
        if not nums:
            out[kind][expr] = None
            continue
        read = bpf_bytes if kind == "bpf" else display_bytes
        # prefer the first packet that has bytes to show
        best = next((n for n in nums[:40] if read(expr, frames[n])), nums[0])
        out[kind][expr] = {"frame": best, "count": len(nums), "bytes": [h for h in read(expr, frames[best]) if h[1] < CAP]}
        used[best] = True
    for it in load("tshark.json"):
        got = output(it["command"])
        if got:
            out["commands"][it["command"]] = got
    out["total"] = len(frames)
    out["frames"] = {str(n): {"info": frames[n]["info"], "size": len(frames[n]["bytes"]), "hex": frames[n]["bytes"][:CAP].hex()} for n in sorted(used)}
    with open(OUT, "w", encoding="utf-8") as fh:
        json.dump(out, fh, ensure_ascii=False, separators=(",", ":"))
        fh.write("\n")
    for kind in ("display", "bpf"):
        d = out[kind]
        print(f"{kind}: {len(d)} filters, {sum(v is not None for v in d.values())} with a packet, {sum(bool(v and v['bytes']) for v in d.values())} with bytes marked")
    print(f"commands with output: {len(out['commands'])}, packets kept: {len(used)}")


if __name__ == "__main__":
    main()
