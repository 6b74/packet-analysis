#!/usr/bin/env python3
"""Validate every filter in data/ against the installed Wireshark and tcpdump.

Checks:
  wireshark.json   each display filter compiles in tshark (syntax, field names)
  bpf.json         each BPF expression compiles in tcpdump (-d, no capture needed)
  concepts.json    each filter in "filters" compiles in tshark
  tshark.json      each command starts with a known binary

Filters that compile but match nothing in tools/sample/sample.pcap are reported
as warnings, not failures: the sample is synthetic and not exhaustive.

Exit code 1 on any syntax failure. Requires tshark and tcpdump on PATH.
"""
import json
import os
import shutil
import subprocess
import sys

ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)), "..")
DATA = os.path.join(ROOT, "data")
SAMPLE = os.path.join(ROOT, "tools", "sample", "sample.pcap")
KNOWN_BINARIES = {"tshark", "capinfos", "tcpdump", "SSLKEYLOGFILE=$HOME/keys.log"}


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
    ("bpf", "tcp[tcpflags] & (tcp-fin|tcp-push|tcp-urg) == (tcp-fin|tcp-push|tcp-urg)", 1,
     "Xmas must match only the FIN+PSH+URG probe, not plain FIN or PSH traffic"),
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
    ("bpf", "ip6 protochain 6", 2,
     "protochain walks extension headers and finds both IPv6 SYNs"),
]


def precision():
    failures = []
    naive_count = None
    for kind, expr, expected, why in PRECISION:
        ok, matches, err = bpf_check(expr)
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


def main():
    for tool in ("tshark", "tcpdump"):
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

    for entry in load("tshark.json"):
        checked += 1
        binary = entry["command"].split()[0]
        if binary not in KNOWN_BINARIES:
            failures.append(f"tshark [{entry['goal']}] unknown binary: {binary}")

    p_fail = precision()
    failures += p_fail
    checked += len(PRECISION)

    for w in warnings:
        print("WARN", w)
    for f in failures:
        print("FAIL", f)
    print(f"checked {checked} entries: {len(failures)} failures, {len(warnings)} warnings")
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
