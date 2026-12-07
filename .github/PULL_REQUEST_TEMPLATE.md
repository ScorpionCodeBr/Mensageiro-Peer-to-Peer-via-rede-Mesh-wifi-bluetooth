## What this PR does

<!-- One or two sentences: what changed and why. -->

## How to test it

```bash
.venv/bin/python -m pytest -q
.venv/bin/python scripts/demo_mesh.py
```

<!-- Add the specific commands or steps that prove the change works. -->

## Limitations

<!-- What this change does NOT do. If it has a limitation, say so here —
and update docs/SPEC.md (section 10) or the module docstring if it applies. -->

## Checklist

- [ ] `pytest -q` passes (61 tests, all green).
- [ ] The demo (`scripts/demo_mesh.py`) still passes.
- [ ] New behavior has a test in `tests/`.
- [ ] Code comments are in simple American English and explain the *why*.
- [ ] No simulated transport is presented as real (CONTRIBUTING.md, rule 3).
- [ ] `docs/SPEC.md` updated if the protocol, packet format, or limits changed.
- [ ] No private keys, `.pem` files, secrets, or personal data included.
