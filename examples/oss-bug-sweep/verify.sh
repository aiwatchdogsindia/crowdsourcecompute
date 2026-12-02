#!/bin/sh
# Portable POSIX shell deterministic verifier (zero Python/runtime deps)
set -eu
if grep -q '"tests_passed":true' "$CSC_ARTIFACT_PATH" && (grep -q '"patch":"[^"]' "$CSC_ARTIFACT_PATH" || grep -q '"files":\[' "$CSC_ARTIFACT_PATH"); then
  printf '{"verdict":"accepted","notes":"Deterministic patch & test gate passed."}\n'
  exit 0
fi
printf '{"verdict":"rejected","notes":"Artifact must include non-empty patch/files and tests_passed=true."}\n'
exit 1
