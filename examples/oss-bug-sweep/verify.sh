#!/bin/sh
# Deterministic OSS patch & test verifier for CrowdsourceCompute.
#
# Modes:
#   1. Real repo verification (set CSC_REPO_DIR and CSC_TEST_CMD on the Hub):
#      Extracts artifact.patch or artifact.files into an isolated temp copy of CSC_REPO_DIR,
#      applies the unified diff / file changes, and executes CSC_TEST_CMD to verify tests pass.
#   2. Lightweight structural fallback (when CSC_REPO_DIR / CSC_TEST_CMD are unset, e.g. demos/CI):
#      Verifies the artifact contains a non-empty patch or files array plus tests_passed=true.
set -eu

if [ -n "${CSC_REPO_DIR:-}" ] && [ -n "${CSC_TEST_CMD:-}" ]; then
  WORK="$(mktemp -d)"
  trap 'rm -rf "$WORK"' EXIT
  cp -a "$CSC_REPO_DIR/." "$WORK/"

  if command -v python3 >/dev/null 2>&1; then
    python3 - "$CSC_ARTIFACT_PATH" "$WORK" <<'PY'
import json, os, subprocess, sys
art = json.load(open(sys.argv[1], encoding="utf-8"))
work = sys.argv[2]
patch = art.get("patch")
files = art.get("files")
if not patch and not files:
    sys.stderr.write("Artifact must provide non-empty patch or files\n")
    sys.exit(1)
if isinstance(files, list):
    for f in files:
        rel = f.get("path", "")
        if not rel or rel.startswith("/") or ".." in rel.split("/"):
            sys.stderr.write(f"Unsafe file path: {rel}\n")
            sys.exit(1)
        dst = os.path.join(work, rel)
        os.makedirs(os.path.dirname(dst), exist_ok=True)
        with open(dst, "w", encoding="utf-8") as out:
            out.write(f.get("content", ""))
if isinstance(patch, str) and patch.strip():
    p = subprocess.run(["git", "apply", "--whitespace=nowarn", "-"], input=patch.encode(), cwd=work)
    if p.returncode != 0:
        sys.stderr.write("git apply failed for artifact.patch\n")
        sys.exit(1)
PY
  else
    printf '{"verdict":"fault","notes":"python3 required for CSC_REPO_DIR patch materialization"}\n'
    exit 1
  fi

  if (cd "$WORK" && sh -c "$CSC_TEST_CMD") >/dev/null 2>&1; then
    printf '{"verdict":"accepted","notes":"Patch applied cleanly and CSC_TEST_CMD passed."}\n'
    exit 0
  else
    printf '{"verdict":"rejected","notes":"CSC_TEST_CMD failed after applying submitted patch."}\n'
    exit 1
  fi
fi

if grep -q '"tests_passed":true' "$CSC_ARTIFACT_PATH" && (grep -q '"patch":"[^"]' "$CSC_ARTIFACT_PATH" || grep -q '"files":\[' "$CSC_ARTIFACT_PATH"); then
  printf '{"verdict":"accepted","notes":"Deterministic patch & test gate passed."}\n'
  exit 0
fi
printf '{"verdict":"rejected","notes":"Artifact must include non-empty patch/files and tests_passed=true."}\n'
exit 1
