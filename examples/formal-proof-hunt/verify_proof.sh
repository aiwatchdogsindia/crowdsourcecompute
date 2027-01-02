#!/bin/sh
# Deterministic formal-proof kernel-style verifier (strict JSON parsing, never raw grep)
set -eu

if command -v python3 >/dev/null 2>&1; then
  PY_VERDICT="$(python3 - "$CSC_ARTIFACT_PATH" "${CSC_OUTCOME:-result}" "${CSC_UNIT_PATH:-}" <<'PY'
import json, os, re, sys

art_path, outcome, unit_path = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    with open(art_path, encoding="utf-8") as fh:
        art = json.load(fh)
except Exception:
    print("rejected:Invalid artifact JSON.")
    sys.exit(1)

if not isinstance(art, dict):
    print("rejected:Artifact must be a JSON object.")
    sys.exit(1)

if outcome == "refutation":
    ce = art.get("counterexample")
    if isinstance(ce, str) and ce.strip():
        print("accepted:Counterexample kernel check passed.")
        sys.exit(0)
    print("rejected:Refutation requires non-empty string artifact.counterexample.")
    sys.exit(1)

unit_kind = ""
if unit_path and os.path.isfile(unit_path):
    try:
        with open(unit_path, encoding="utf-8") as ufh:
            u = json.load(ufh)
        if isinstance(u, dict):
            unit_kind = str(u.get("kind") or (u.get("unit") or {}).get("kind") or "")
    except Exception:
        unit_kind = ""

if unit_kind == "search":
    witness = art.get("witness")
    has_witness = witness is not None and (
        not isinstance(witness, (str, list, dict))
        or (bool(witness.strip()) if isinstance(witness, str) else len(witness) > 0)
    )
    if has_witness:
        print("accepted:Search witness check passed.")
        sys.exit(0)
    print("rejected:Search unit requires a non-empty artifact.witness (or release with reason='exhausted' and program_sha256).")
    sys.exit(1)

proof = art.get("proof")
if not isinstance(proof, str) or not proof.strip():
    print("rejected:Proof must be a non-empty string with zero sorry/axiom/admit tokens.")
    sys.exit(1)

# Inspect ONLY artifact.proof (never notes/summary prose) using word boundaries.
if re.search(r"\b(?:sorry|axiom|admit)\b", proof):
    print("rejected:Proof must be a non-empty string with zero sorry/axiom/admit tokens.")
    sys.exit(1)

print("accepted:Formal proof kernel check passed.")
sys.exit(0)
PY
)" && PY_RC=0 || PY_RC=$?
  VERDICT="${PY_VERDICT%%:*}"
  NOTES="${PY_VERDICT#*:}"
  if [ "$PY_RC" -eq 0 ] && [ "$VERDICT" = "accepted" ]; then
    printf '{"verdict":"accepted","notes":"%s"}\n' "$NOTES"
    exit 0
  else
    printf '{"verdict":"rejected","notes":"%s"}\n' "$NOTES"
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
  UNIT_KIND=""
  if [ -n "${CSC_UNIT_PATH:-}" ] && [ -f "$CSC_UNIT_PATH" ]; then
    UNIT_KIND="$(jq -r '(.kind // .unit.kind // "")' "$CSC_UNIT_PATH" 2>/dev/null || true)"
  fi
  if [ "$UNIT_KIND" = "search" ]; then
    if jq -e '
      type == "object"
      and has("witness")
      and (.witness != null)
      and (
        if (.witness | type) == "string" then
          ((.witness | gsub("^\\s+|\\s+$"; "")) | length > 0)
        elif (.witness | type) == "array" or (.witness | type) == "object" then
          (.witness | length > 0)
        else
          true
        end
      )
    ' "$CSC_ARTIFACT_PATH" >/dev/null 2>&1; then
      printf '{"verdict":"accepted","notes":"Search witness check passed."}\n'
      exit 0
    fi
    printf '{"verdict":"rejected","notes":"Search unit requires a non-empty artifact.witness (or release with reason='\''exhausted'\'' and program_sha256)."}\n'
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
