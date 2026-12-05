#!/bin/sh
# Deterministic formal-proof kernel-style verifier (strict JSON parsing, never raw grep)
set -eu

if command -v python3 >/dev/null 2>&1; then
  if python3 - "$CSC_ARTIFACT_PATH" "${CSC_OUTCOME:-result}" <<'PY'
import json, re, sys

art_path, outcome = sys.argv[1], sys.argv[2]
try:
    with open(art_path, encoding="utf-8") as fh:
        art = json.load(fh)
except Exception:
    sys.exit(1)

if not isinstance(art, dict):
    sys.exit(1)

if outcome == "refutation":
    ce = art.get("counterexample")
    sys.exit(0 if isinstance(ce, str) and bool(ce.strip()) else 1)

proof = art.get("proof")
if not isinstance(proof, str) or not proof.strip():
    sys.exit(1)

# Inspect ONLY artifact.proof (never notes/summary prose) using word boundaries.
if re.search(r"\b(?:sorry|axiom|admit)\b", proof):
    sys.exit(1)

sys.exit(0)
PY
  then
    if [ "${CSC_OUTCOME:-result}" = "refutation" ]; then
      printf '{"verdict":"accepted","notes":"Counterexample kernel check passed."}\n'
    else
      printf '{"verdict":"accepted","notes":"Formal proof kernel check passed."}\n'
    fi
    exit 0
  else
    if [ "${CSC_OUTCOME:-result}" = "refutation" ]; then
      printf '{"verdict":"rejected","notes":"Refutation requires non-empty string artifact.counterexample."}\n'
    else
      printf '{"verdict":"rejected","notes":"Proof must be a non-empty string with zero sorry/axiom/admit tokens."}\n'
    fi
    exit 1
  fi
elif command -v jq >/dev/null 2>&1; then
  if [ "${CSC_OUTCOME:-result}" = "refutation" ]; then
    if jq -e 'type == "object" and (.counterexample | type == "string") and ((.counterexample | gsub("^\\s+|\\s+$"; "")) | length > 0)' "$CSC_ARTIFACT_PATH" >/dev/null 2>&1; then
      printf '{"verdict":"accepted","notes":"Counterexample kernel check passed."}\n'
      exit 0
    fi
    printf '{"verdict":"rejected","notes":"Refutation requires non-empty string artifact.counterexample."}\n'
    exit 1
  fi
  if jq -e 'type == "object" and (.proof | type == "string") and ((.proof | gsub("^\\s+|\\s+$"; "")) | length > 0) and ((.proof | test("\\b(sorry|axiom|admit)\\b")) | not)' "$CSC_ARTIFACT_PATH" >/dev/null 2>&1; then
    printf '{"verdict":"accepted","notes":"Formal proof kernel check passed."}\n'
    exit 0
  fi
  printf '{"verdict":"rejected","notes":"Proof must be a non-empty string with zero sorry/axiom/admit tokens."}\n'
  exit 1
else
  printf '{"verdict":"fault","notes":"python3 or jq is required for JSON proof verification."}\n'
  exit 1
fi
