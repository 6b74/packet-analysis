# TONK: Packet Analysis

A verified field reference for packet triage, BPF capture engineering, and protocol forensics with tshark, tcpdump, Zeek, and Suricata. Every display filter and BPF expression is compiled and run against a test capture in CI on current Wireshark and tcpdump releases.

The packet-level companion to [TONK](https://tonk.6b74.dev/): attack patterns link to the matching technique on TONK NET.

Live site (GitHub Pages): https://packets.6b74.dev/

The folder is plain static files, so it also deploys unchanged to Cloudflare Pages (no build command, output directory `/`).

## What is here

| Path | Contents |
| --- | --- |
| `data/wireshark.json` | Display filters, grouped by protocol, with notes |
| `data/bpf.json` | Capture filters and payload-offset expressions |
| `data/tshark.json` | Command reference for triage, extraction, capture, and decryption |
| `data/headers.json` | TCP flags, protocol values, header sizes, Zeek and Suricata anchors |
| `data/patterns.json` | Attack and anomaly patterns with starting filters, GUI steps, and an optional `tonk` link to the matching TONK NET technique, or `attack` (a MITRE ATT&CK id) when TONK NET has no row for it |
| `data/concepts.json` | Field notes, evidence handling first: hex decoding, handshake, teardown, fingerprinting, fragmentation, DNS, TLS and QUIC, HTTP, beaconing, BPF pitfalls, IPv6 |
| `data/checklist.json` | Core analysis proficiencies, a self-assessment rubric |
| `data/workflow.json` | The triage steps. Text in backticks becomes code |
| `data/matches.json` | Generated. For each filter, a packet it matches and the bytes it reads; for each read-only command, its output |
| `data/meta.json` | Versions used for verification and the changelog |
| `tools/build.py` | Bakes `data/*.json` into `index.html` and versions asset links by content hash. `--check` fails if the page is stale |
| `tools/make_sample.py` | Builds a synthetic capture that exercises the index |
| `tools/make_matches.py` | Writes `data/matches.json` from the test capture, using tshark's own dissection and libpcap |
| `tools/verify.py` | Compiles every display filter in tshark and every BPF expression in tcpdump, runs each against the sample capture, and runs precision tests on filters that are easy to get wrong (Xmas masks, ECN SYNs, VLAN offsets, SMB framing) |
| `assets/site.css`, `assets/site.js` | The three-pane layout, search, keys, copy buttons, and checklist state on the baked markup |
| `assets/tonk-theme.css`, `assets/tonk-theme.js`, `assets/fonts/` | The shared TONK theme (dark, light, high contrast) and Atkinson Hyperlegible fonts. Verbatim copies of the files in every TONK repo; update them from there, not here |

`data/` is the source of truth. `tools/build.py` writes every section into `index.html` as static markup, so the page opens directly from disk (`file://`), and reads fully with JavaScript off. `assets/site.js` turns the same markup into the three-pane window.

## Using it

It is laid out like Wireshark. Pick a row in the list and the panes below show the filter with its notes, and a real packet it matches with the bytes it reads marked.

| Key | Does |
| --- | --- |
| `/` | Search. The bar turns green when something matches and red when nothing does |
| Up and Down, or `j` and `k` | Move through the list |
| `c` | Copy the first filter or command in the open entry |
| Esc | Clear the search, then return to the list |

Row colors follow Wireshark's default coloring rules. Every entry has its own link in the address bar.

## Verifying filters

```bash
sudo apt-get install -y tshark tcpdump   # or your platform's equivalents
pip install scapy
python3 tools/make_sample.py
python3 tools/verify.py
```

`verify.py` fails on any filter that does not compile, and on any precision test where a filter matches the wrong number of packets. It warns, without failing, on filters that match nothing in the synthetic sample. The sample is not exhaustive, so a warning is a prompt to test against a real capture, not a defect by itself.

CI runs the same checks, plus `tools/build.py --check`, on every push and weekly, so a Wireshark release that renames a field shows up here first.

## Adding an entry

1. Add the item to the matching file in `data/`. Keep the `group` field consistent with existing groups so the tables stay grouped.
2. Run `python3 tools/make_sample.py`, then `python3 tools/make_matches.py`, to find its example packet. If nothing in the capture matches, add a packet to `make_sample.py`.
3. Run `python3 tools/build.py` to regenerate `index.html`, and commit both.
4. Run `python3 tools/verify.py` locally.
5. Open `index.html` and confirm the entry appears and the copy button works.
6. Update `data/meta.json` when you change the verified tool versions or add a changelog line.

Filters go in `filters` as an array so multi-part entries stay copyable one line at a time. Placeholders such as `<suspect>` are allowed in prose and are skipped by the validator. In `patterns.json`, `filters` holds runnable display filters only (validated, rendered with copy buttons) and `action` holds GUI steps or prose.

Asset links in `index.html` carry `?v=` set from each file's content hash by `build.py`, so a changed stylesheet or script is always fetched fresh after a deploy.

## Scope and caveats

- Filters and commands are checked for syntax and field names against the versions in `data/meta.json`. Behavior on a specific capture still needs confirming against that capture.
- Concept notes describe common behavior. Stack behavior, default TTLs, and fingerprint values vary by version and configuration. Treat fingerprints as corroborating evidence only.
- Pattern links point at `https://tonk.6b74.dev/net/<page>.html#<technique>`. `build.py` rejects an unknown page name; whether the technique still exists on that page is not checked, so recheck links when TONK NET data is reorganized.

## License

Content is provided for reference use. Add a license file before accepting outside contributions.
