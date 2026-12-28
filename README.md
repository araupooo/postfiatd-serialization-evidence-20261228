# postfiatd serialization

Canonical binary serialization in postfiatd: `STObject` field ordering,
`SField` field codes, field-ID headers, variable-length prefixes,
object/array terminators, and signing serialization with hash prefixes
and SHA-512-half.

- `evidence/2026-12-27-serialization/REPORT.md` — findings with pinned
  source citations (commit `0085a1ff885d6a446369cf73a4430f75af22be55`).
- `evidence/2026-12-27-serialization/harness/model.py` — synthetic
  stdlib-only model of the cited rules (does not execute postfiatd),
  55 checks.
- `evidence/2026-12-27-serialization/logs/` — unedited harness output.
- `evidence/2026-12-27-serialization/scripts/verify-upstream-pin.sh` —
  pinned-commit digest verification.
- `ci-evidence.md` — how CI verifies this pack.

Run:

```sh
cd evidence/2026-12-27-serialization
python3 harness/model.py logs/harness.json > logs/harness.log
bash scripts/verify-upstream-pin.sh
sha256sum -c MANIFEST.sha256
```
