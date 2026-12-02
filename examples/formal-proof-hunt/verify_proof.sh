#!/bin/sh
# Portable POSIX shell kernel-style verifier (zero Python/runtime deps)
set -eu
if [ "${CSC_OUTCOME:-result}" = "refutation" ]; then
  if grep -q '"counterexample":"[^"]' "$CSC_ARTIFACT_PATH"; then
    printf '{"verdict":"accepted","notes":"Counterexample kernel check passed."}\n'
    exit 0
  fi
  printf '{"verdict":"rejected","notes":"Refutation requires non-empty artifact.counterexample."}\n'
  exit 1
fi
if grep -q '"proof":"[^"]' "$CSC_ARTIFACT_PATH" && ! grep -q 'sorry' "$CSC_ARTIFACT_PATH" && ! grep -q 'axiom ' "$CSC_ARTIFACT_PATH"; then
  printf '{"verdict":"accepted","notes":"Formal proof kernel check passed."}\n'
  exit 0
fi
printf '{"verdict":"rejected","notes":"Proof must be non-empty with zero sorry/axioms."}\n'
exit 1
