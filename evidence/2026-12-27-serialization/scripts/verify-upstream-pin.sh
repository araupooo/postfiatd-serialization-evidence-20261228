#!/usr/bin/env bash
# Verify the pinned upstream source files this pack cites.
# Usage: verify-upstream-pin.sh [UPSTREAM_DIR]
# With UPSTREAM_DIR (or $UPSTREAM_DIR set): SHA-256 of each cited file in
# that checkout must match the recorded digest.
# Without it: the recorded pin (commit + digests) in ../REPORT.md must
# match the constants below, so CI without an upstream checkout still
# checks the pin is intact and unedited.
set -u
PIN_COMMIT="0085a1ff885d6a446369cf73a4430f75af22be55"
HERE="$(cd "$(dirname "$0")" && pwd)"
REPORT="$HERE/../REPORT.md"
UPSTREAM="${1:-${UPSTREAM_DIR:-}}"

# path sha256 pairs recorded from the pinned checkout (read-only).
PINNED="
include/xrpl/protocol/STObject.h e48ee5b624d38d7eb6dde7bbdf829a016cc014a4d80409b74f322f14dadb190f
include/xrpl/protocol/SField.h 443e774c2d85dbd0da87f08e31c212ca00874d0e4826179d192ed562069c8271
include/xrpl/protocol/Serializer.h e06fcfbdfd1ec032bf4bd710494c6a8086c8140d510188b6396a90153d29fd9e
include/xrpl/protocol/STTx.h 1aeb29d41d3c8157e1a07c91fbceece5b0592da0db9925e4d8059e754ae1bfff
include/xrpl/protocol/HashPrefix.h d4871691961216f1801ebf4fce0047b68fdd08796e58151aeffb3d1cdfdae4b3
include/xrpl/protocol/detail/sfields.macro eaf93c4dcc56d86e58be51d1acab71c90e3f64fc4bc79806882a5458d62c20e3
src/libxrpl/protocol/STObject.cpp 13e609b93680f74ca70ec2516248589a44a1fa91654139c46ae9b31361c07ed6
src/libxrpl/protocol/Serializer.cpp 5e8a56c5153ea929df7bc1eaae591a14e16724b6fe2dfe2382ab47ecabb4e7b1
src/libxrpl/protocol/STTx.cpp fe99214954f5157a76b8b8b38bee2c61c63a011da5fcc44a12493288ed1458c1
"

fail=0
echo "pinned_commit $PIN_COMMIT"
if ! grep -q "$PIN_COMMIT" "$REPORT"; then
  echo "FAIL report_missing_pin_commit"
  fail=1
fi
while read -r path digest; do
  [ -n "$path" ] || continue
  if ! grep -q "$digest" "$REPORT"; then
    echo "FAIL report_missing_digest $path"
    fail=1
  fi
  if [ -n "$UPSTREAM" ]; then
    actual="$(sha256sum "$UPSTREAM/$path" 2>/dev/null | awk '{print $1}')"
    if [ "$actual" = "$digest" ]; then
      echo "PASS pin $path $digest"
    else
      echo "FAIL pin $path expected=$digest actual=${actual:-missing}"
      fail=1
    fi
  else
    echo "PASS recorded_pin $path $digest"
  fi
done <<EOF
$PINNED
EOF
if [ "$fail" -eq 0 ]; then
  echo "RESULT pin verification passed"
else
  echo "RESULT pin verification FAILED"
fi
exit "$fail"
