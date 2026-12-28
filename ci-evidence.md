# CI evidence

Two workflows verify this pack:

- `.github/workflows/ci.yml` — verifies the recorded upstream pin via
  `bash scripts/verify-upstream-pin.sh`, reruns the harness and diffs
  `logs/harness.json` / `logs/harness.log` byte-for-byte, checks
  `MANIFEST.sha256`, then repeats the harness run in a clean copy of the
  tree (clean-clone step) and diffs again.
- `.github/workflows/tamper-abort.yml` — copies the evidence directory,
  modifies one byte of `REPORT.md`, and asserts `sha256sum -c
  MANIFEST.sha256` fails with exit code 1, proving tampering is detected.

Local equivalents:

```sh
cd evidence/2026-12-27-serialization
bash scripts/verify-upstream-pin.sh
python3 harness/model.py /tmp/harness.json > /tmp/harness.log
diff logs/harness.json /tmp/harness.json
diff logs/harness.log /tmp/harness.log
sha256sum -c MANIFEST.sha256
```

Expected: pin verification passes, harness reports 55/55 checks passed,
diffs are empty, and all 7 manifest entries report OK.
