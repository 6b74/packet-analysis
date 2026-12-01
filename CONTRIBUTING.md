# Contributing

Pull requests are welcome for corrections, new filters, and clearer concept notes.

- Every filter must pass `python3 tools/verify.py` before it is merged.
- Edit `data/`, not the generated sections of `index.html`. Run `python3 tools/build.py` and commit the result; CI fails if they disagree.
- State the tool version a change was verified against in `data/meta.json`.
- Keep prose free of unverified claims. If a behavior depends on configuration, say so.
- Do not add real capture data or indicators tied to a specific organization.
