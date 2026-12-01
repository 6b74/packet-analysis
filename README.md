# Packet Analysis Index

A living reference for packet-level analysis: Wireshark display filters, BPF capture filters, tshark workflows, protocol anchors, attack patterns, and concept notes. Built for GCIA study and for day-to-day investigation work.

Live site (GitHub Pages): https://6b74.github.io/packet-analysis/

The folder is plain static files, so it also deploys unchanged to Cloudflare Pages (no build command, output directory `/`).

## What is here

| Path | Contents |
| --- | --- |
| `data/wireshark.json` | Display filters, grouped by protocol, with notes |
| `data/bpf.json` | Capture filters and payload-offset expressions |
| `data/tshark.json` | Command reference for triage, extraction, capture, and decryption |
| `data/headers.json` | TCP flags, protocol values, header sizes, Zeek and Suricata anchors |
| `data/patterns.json` | Attack and anomaly patterns with starting filters |
| `data/concepts.json` | In-depth notes: handshake, teardown, fingerprinting, fragmentation, DNS, TLS, HTTP, beaconing, evidence handling |
| `data/checklist.json` | GCIA study checklist |
| `data/meta.json` | Versions used for verification and the changelog |
| `tools/make_sample.py` | Builds a synthetic capture that exercises the index |
| `tools/verify.py` | Compiles every display filter in tshark and every BPF expression in tcpdump, runs each against the sample capture, and runs precision tests on filters that are easy to get wrong (Xmas masks, ECN SYNs, VLAN offsets, SMB framing) |
| `assets/site.css`, `assets/site.js` | Page layout and the script that renders the data |
| `assets/tonk-theme.css`, `assets/tonk-theme.js`, `assets/fonts/` | The shared TONK theme (dark, light, high contrast) and Atkinson Hyperlegible fonts. Verbatim copies of the files in every TONK repo; update them from there, not here |

The site has no build step. `index.html` loads the JSON files at runtime, so serve the folder over HTTP (for example, `python3 -m http.server`) rather than opening the file directly.

## Verifying filters

```bash
sudo apt-get install -y tshark tcpdump   # or your platform's equivalents
pip install scapy
python3 tools/make_sample.py
python3 tools/verify.py
```

`verify.py` fails on any filter that does not compile, and on any precision test where a filter matches the wrong number of packets. It warns, without failing, on filters that match nothing in the synthetic sample. The sample is not exhaustive, so a warning is a prompt to test against a real capture, not a defect by itself.

CI runs the same checks on every push and weekly, so a Wireshark release that renames a field shows up here first.

## Releasing changes

Asset URLs in `index.html` carry a `?v=` version. Bump it whenever `assets/` changes, so browsers holding a cached copy (GitHub Pages caches for 10 minutes) fetch the new CSS and JS with the new page instead of mixing old and new.

## Adding an entry

1. Add the item to the matching file in `data/`. Keep the `group` field consistent with existing groups so the tables stay grouped.
2. Run `python3 tools/verify.py` locally.
3. Open the page and confirm the entry appears and the copy button works.
4. Update `data/meta.json` when you change the verified tool versions or add a changelog line.

Filters go in `filters` as an array so multi-part entries stay copyable one line at a time. Placeholders such as `<suspect>` are allowed in prose and are skipped by the validator.

## Scope and caveats

- Filters and commands are checked for syntax and field names against the versions in `data/meta.json`. Behavior on a specific capture still needs confirming against that capture.
- Concept notes describe common behavior. Stack behavior, default TTLs, and fingerprint values vary by version and configuration. Treat fingerprints as corroborating evidence only.
- Nothing here is an exam dump. It is a working reference for analysis.

## License

Content is provided for study and reference use. Add a license file before accepting outside contributions.
