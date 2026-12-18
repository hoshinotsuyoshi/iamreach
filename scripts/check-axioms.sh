#!/bin/sh
# Checks that the theorems of the Lean library use only propext, Quot.sound and
# Classical.choice (no sorryAx, no Lean.ofReduceBool from native_decide).
# Generated checks (iamreach runs) do the same test on each `safe` theorem.
set -eu
cd "$(dirname "$0")/../lean"
LAKE=${IAMREACH_LAKE:-$HOME/.elan/bin/lake}
"$LAKE" build >/dev/null
out=$("$LAKE" env lean ../scripts/axioms-core.lean)
echo "$out"
bad=$(echo "$out" | sed -n 's/.*depends on axioms: \[\(.*\)\]/\1/p' | tr ',' '\n' | sed 's/ //g' |
  grep -vxE 'propext|Quot.sound|Classical.choice' || true)
if [ -n "$bad" ]; then
  echo "unexpected axioms: $bad" >&2
  exit 1
fi
if grep -rn 'native_decide' --include='*.lean' . ../scripts | grep -v '^\./\.lake/'; then
  echo "native_decide is not allowed" >&2
  exit 1
fi
echo "axioms OK"
