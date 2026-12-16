#!/usr/bin/env python3
"""Validate every filter in data/ against the installed Wireshark and tcpdump.

Checks:
  wireshark.json   each display filter compiles in tshark (syntax, field names)
  bpf.json         each BPF expression compiles in tcpdump (-d, no capture needed)
  concepts.json    each filter in "filters" compiles in tshark
  tshark.json      each command starts with a known binary
  matches.json     every filter has an example packet entry

Filters that compile but match nothing in tools/sample/sample.pcap are reported
as warnings, not failures: the sample is synthetic and not exhaustive.

Exit code 1 on any syntax failure. Requires tshark and tcpdump on PATH.
"""
import json
import os
import re
import shutil
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DATA = os.path.join(ROOT, "data")
SAMPLE = os.path.join(ROOT, "tools", "sample", "sample.pcap")
KNOWN_BINARIES = {"tshark", "capinfos", "tcpdump", "editcap", "mergecap", "SSLKEYLOGFILE=$HOME/keys.log"}


def load(name):
    with open(os.path.join(DATA, name), encoding="utf-8") as fh:
        return json.load(fh)


def tshark_check(expr):
    """Return (ok, matches, error). Syntax check first, then a match count on the sample."""
    # Read the capture from stdin: some distributions confine tshark with an
    # AppArmor profile that blocks opening files from arbitrary paths.
    with open(SAMPLE, "rb") as fh:
        proc = subprocess.run(
            ["tshark", "-r", "-", "-Y", expr, "-T", "fields", "-e", "frame.number"],
            stdin=fh, capture_output=True,
        )
    proc.stdout = proc.stdout.decode(errors="replace")
    proc.stderr = proc.stderr.decode(errors="replace")
    if proc.returncode != 0:
        return False, 0, (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
    matches = len([ln for ln in proc.stdout.splitlines() if ln.strip()])
    return True, matches, ""


def bpf_check(expr):
    """Return (ok, matches, error). Compile first, then count matches in the sample."""
    proc = subprocess.run(
        ["tcpdump", "-d", "-y", "EN10MB", expr], capture_output=True, text=True,
    )
    if proc.returncode != 0:
        return False, 0, (proc.stderr.strip().splitlines() or ["unknown error"])[-1]
    with open(SAMPLE, "rb") as fh:
        run = subprocess.run(
            ["tcpdump", "-nn", "-q", "-r", "-", expr], stdin=fh, capture_output=True, text=True,
        )
    matches = len([ln for ln in run.stdout.splitlines() if ln.strip()])
    return True, matches, ""


# Precision checks: each corrected filter must match exactly the packets it
# should, and the naive version it replaces must not. Counts refer to the
# synthetic sample built by tools/make_sample.py.
PRECISION = [
    ("bpf", "tcp[tcpflags] & (tcp-fin|tcp-push|tcp-urg) == (tcp-fin|tcp-push|tcp-urg)", 3,
     "all-three-bits test matches the Xmas probe and both full trees, but no plain FIN or PSH traffic"),
    ("bpf", "tcp[tcpflags] & (tcp-fin|tcp-push|tcp-urg) != 0", None,
     "naive Xmas test (shown for contrast, must match more than the strict form)"),
    ("bpf", "tcp[tcpflags] == tcp-syn and tcp port 443 and src port 51501", 0,
     "exact SYN match misses the ECN-setup SYN"),
    ("bpf", "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and src port 51501", 1,
     "masked SYN match catches the ECN-setup SYN"),
    ("bpf", "tcp port 445 and tcp[((tcp[12] & 0xf0) >> 2) + 4:4] = 0xff534d42", 1,
     "SMBv1 magic found after the NetBIOS header"),
    ("bpf", "tcp port 445 and tcp[((tcp[12] & 0xf0) >> 2):4] = 0xff534d42", 0,
     "SMBv1 magic at payload offset 0 is the wrong offset"),
    ("bpf", "vlan and tcp dst port 80 and tcp[tcpflags] & tcp-syn != 0", 1,
     "vlan keyword finds the tagged SYN"),
    ("bpf", "tcp dst port 80 and tcp[tcpflags] & tcp-syn != 0 and src port 51513", 0,
     "without vlan, the tagged SYN is invisible"),
    ("bpf", "udp port 5355 and udp[10] & 0x80 != 0", 1,
     "LLMNR response bit isolates the answer, not the query"),
    ("bpf", "tcp port 8090 and ip[2:2] - ((ip[0] & 0x0f) << 2) - ((tcp[12] & 0xf0) >> 2) != 0", 1,
     "payload formula finds the ACK-only bulk segment and ignores the padded pure ACK"),
    ("bpf", "tcp port 8090 and tcp[tcpflags] & (tcp-push|tcp-ack) == (tcp-push|tcp-ack)", 0,
     "PSH+ACK filter misses the ACK-only bulk segment"),
    ("bpf", "tcp port 53 and tcp[((tcp[12] & 0xf0) >> 2) + 4] & 0x80 != 0", 1,
     "DNS over TCP response found at payload offset 4"),
    ("bpf", "tcp port 53 and tcp[((tcp[12] & 0xf0) >> 2) + 2] & 0x80 != 0", 0,
     "UDP-style offset 2 reads the transaction ID on TCP, not the flags"),
    ("bpf", "tcp[tcpflags] & (tcp-syn|tcp-ack) == tcp-syn and tcp dst port 443 and src port 51800", 0,
     "bare tcp[] offsets match IPv4 only and miss the IPv6 SYN"),
    ("bpf", "ip6[6] = 6 and ip6[53] & 0x12 = 0x02", 1,
     "ip6[] offsets find the IPv6 SYN with no extension headers"),
    ("bpf", "ip6 and tcp dst port 443", 1,
     "plain tcp misses the SYN behind a hop-by-hop header"),
    ("ws", "tcp.segment.overlap && tcp.srcport == 51901", 1,
     "broad overlap catches the evasion stream"),
    ("ws", "tcp.segment.overlap.conflict && tcp.srcport == 51901", 1,
     "conflict catches the evasion stream"),
    ("ws", "tcp.segment.overlap.conflict && tcp.srcport == 51900", 0,
     "conflict ignores the benign stream whose repeated bytes match"),
    ("ws", "icmp.type == 3 && (icmp.code == 3 || icmp.code == 13)", 2,
     "port unreachable and administratively prohibited, not frag-needed"),
    ("bpf", "icmp[icmptype] == icmp-unreach and (icmp[icmpcode] == 3 or icmp[icmpcode] == 13)", 2,
     "BPF form selects the same two codes"),
    ("ws", "tcp.flags.fin == 1 && tcp.flags.push == 1 && tcp.flags.urg == 1", 3,
     "the three-flag Xmas test also matches both full Christmas tree packets"),
    ("ws", "tcp.flags == 0x029", 1, "exact 0x029 isolates the Nmap Xmas probe"),
    ("ws", "tcp.flags & 0x03f == 0x03f", 2, "mask catches the full tree with and without ECN"),
    ("ws", "tcp.flags == 0x03f", 1, "exact 0x03f misses the ECN variant"),
    ("bpf", "tcp[tcpflags] & 0x3f == 0x29", 1, "BPF exact Xmas matches only the Nmap probe"),
    ("bpf", "tcp[tcpflags] & 0x3f == 0x3f", 2, "BPF full tree catches both variants"),
    ("ws", "ip.src == ip.dst && (icmp.type == 3 || icmp.type == 11)", 4,
     "bare comparison matches every ICMP error via the quoted inner header"),
    ("ws", "ip.src#1 == ip.dst#1 && !(ip.src#1 == 127.0.0.0/8)", 1,
     "outer-header comparison finds only the Land packet"),
    ("bpf", "ip[12:4] = ip[16:4] and not net 127.0.0.0/8", 1, "BPF Land reads the outer header only"),
    ("ws", "ip.proto == 1 && (ip.flags.mf == 1 || ip.frag_offset > 0)", 3,
     "ip.proto form shows every fragment of the ICMP datagram"),
    ("ws", "icmp && (ip.flags.mf == 1 || ip.frag_offset > 0)", 1,
     "icmp form shows only the frame that completes reassembly"),
    ("ws", "dns.flags.response == 1 && udp.length > 512", 2,
     "size alone also flags the benign solicited large answer"),
    ("ws", "dns.flags.response == 1 && !dns.response_to && udp.length > 512", 1,
     "unsolicited and oversized together isolate the reflection"),
    ("ws", "smb.cmd == 0x72", 1, "SMBv1 negotiate decoded"),
    ("ws", "smb2.nt_status == 0xc000006d", 1, "SMB2 STATUS_LOGON_FAILURE decoded"),
    ("ws", "tls.handshake.extension.type == 65037", 1,
     "ECH extension 0xfe0d found in the ClientHello"),
    ("bpf", "ip6 protochain 6", 2,
     "protochain walks extension headers and finds both IPv6 SYNs"),
]


def precision():
    failures = []
    naive_count = None
    for kind, expr, expected, why in PRECISION:
        ok, matches, err = bpf_check(expr) if kind == "bpf" else tshark_check(expr)
        if not ok:
            failures.append(f"precision {expr}: {err}")
            continue
        if expected is None:
            naive_count = matches
            continue
        if matches != expected:
            failures.append(f"precision expected {expected}, got {matches}: {why} [{expr}]")
    strict = bpf_check(PRECISION[0][1])[1]
    if naive_count is not None and naive_count <= strict:
        failures.append("precision: naive Xmas filter should over-match the strict one")
    return failures


def count_packets(path):
    with open(path, "rb") as fh:
        out = subprocess.run(["tshark", "-r", "-", "-T", "fields", "-e", "frame.number"],
                             stdin=fh, capture_output=True, text=True).stdout
    return len([ln for ln in out.splitlines() if ln.strip()])


def tool_checks():
    """Run the documented editcap and mergecap forms on the sample and check counts.
    The sample holds 3 byte-identical duplicate frames and 6 beacons spaced 60 s
    apart starting at epoch 1700000000 (2023-11-14T22:13:20Z)."""
    import tempfile
    failures = []
    total = count_packets(SAMPLE)
    with tempfile.TemporaryDirectory() as tmp:
        out = os.path.join(tmp, "out.pcapng")
        cases = [
            (["editcap", "-d", SAMPLE, out], total - 3,
             "editcap -d removes exactly the duplicate frames"),
            (["editcap", "-r", SAMPLE, out, "1-10"], 10,
             "editcap -r keeps the listed frame range"),
            (["editcap", "-A", "2023-11-14T22:13:00Z", "-B", "2023-11-14T22:16:40Z", SAMPLE, out], 4,
             "ISO 8601 with Z selects the first 4 beacons regardless of local time zone"),
            (["editcap", "-A", "1700000000", "-B", "1700000200", SAMPLE, out], 4,
             "epoch seconds select the same window"),
            (["mergecap", "-w", out, SAMPLE, SAMPLE], total * 2,
             "mergecap -w combines both inputs"),
        ]
        for args, expect, why in cases:
            proc = subprocess.run(args, capture_output=True, text=True)
            if proc.returncode != 0:
                failures.append(f"tool {args[0]}: {proc.stderr.strip()[-200:]} ({why})")
                continue
            got = count_packets(out)
            if got != expect:
                failures.append(f"tool expected {expect}, got {got}: {why}")
    return failures, len(cases)


def main():
    for tool in ("tshark", "tcpdump", "editcap", "mergecap"):
        if shutil.which(tool) is None:
            print(f"missing required tool: {tool}")
            return 1
    if not os.path.exists(SAMPLE):
        print("sample pcap missing: run python3 tools/make_sample.py")
        return 1

    failures, warnings, checked = [], [], 0

    for entry in load("wireshark.json"):
        for f in entry["filters"]:
            checked += 1
            ok, matches, err = tshark_check(f)
            if not ok:
                failures.append(f"wireshark [{entry['goal']}] {f}: {err}")
            elif matches == 0:
                warnings.append(f"wireshark [{entry['goal']}] matches no sample packet: {f}")

    for entry in load("bpf.json"):
        for f in entry["filters"]:
            checked += 1
            ok, matches, err = bpf_check(f)
            if not ok:
                failures.append(f"bpf [{entry['goal']}] {f}: {err}")
            elif matches == 0:
                warnings.append(f"bpf [{entry['goal']}] matches no sample packet: {f}")

    for concept in load("concepts.json"):
        for f in concept.get("filters", []):
            if "<" in f:  # placeholder such as <suspect>, not a runnable filter
                continue
            checked += 1
            ok, matches, err = tshark_check(f)
            if not ok:
                failures.append(f"concepts [{concept['id']}] {f}: {err}")
        for f in concept.get("bpf", []):
            checked += 1
            ok, matches, err = bpf_check(f)
            if not ok:
                failures.append(f"concepts bpf [{concept['id']}] {f}: {err}")

    for pat in load("patterns.json"):
        if not pat.get("filters"):
            failures.append(f"patterns [{pat['pattern']}] has no runnable filter")
        for f in pat.get("filters", []):
            checked += 1
            ok, matches, err = tshark_check(f)
            if not ok:
                failures.append(f"patterns [{pat['pattern']}] {f}: {err}")

    for entry in load("tshark.json"):
        checked += 1
        binary = entry["command"].split()[0]
        if binary not in KNOWN_BINARIES:
            failures.append(f"tshark [{entry['goal']}] unknown binary: {binary}")

    # Every filter needs its example packet baked in, with the same number of matches
    baked = load("matches.json")
    for lang, check, files in (("display", tshark_check, ("wireshark.json", "patterns.json", "concepts.json")), ("bpf", bpf_check, ("bpf.json", "concepts.json"))):
        for name in files:
            for entry in load(name):
                for f in entry.get("bpf" if (lang, name) == ("bpf", "concepts.json") else "filters", []):
                    if re.search(r"<\w+>", f):
                        continue
                    checked += 1
                    if f not in baked[lang]:
                        failures.append(f"matches.json has no entry for {f}: run tools/make_matches.py, then tools/build.py")
                    elif (baked[lang][f] or {"count": 0})["count"] != check(f)[1]:
                        warnings.append(f"matches.json count differs on this tshark or tcpdump build: {f}")

    p_fail = precision()
    failures += p_fail
    checked += len(PRECISION)

    # Version-dependent behavior, reported rather than asserted
    benign = tshark_check("tcp.segment.overlap && tcp.srcport == 51900")[1]
    print(f"INFO tshark flags the benign partial overlap as tcp.segment.overlap: {'yes' if benign else 'no'}")

    t_fail, t_count = tool_checks()
    failures += t_fail
    checked += t_count

    for w in warnings:
        print("WARN", w)
    for f in failures:
        print("FAIL", f)
    print(f"checked {checked} entries: {len(failures)} failures, {len(warnings)} warnings")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
