#!/bin/sh
# Deterministic OSS patch & test verifier for CrowdsourceCompute.
#
# Modes:
#   1. Real repo verification (set CSC_REPO_DIR and CSC_TEST_CMD on the Hub):
#      Validates every path in artifact.patch (via `git apply --numstat --summary`) and
#      artifact.files against CSC_ALLOWED_PATHS (default `src/,tests/`) with realpath
#      containment and symlink/.git rejection, applies them into an isolated temp copy,
#      and executes CSC_TEST_CMD inside an isolated container sandbox (CSC_SANDBOX_IMAGE).
#   2. Lightweight structural fallback (when CSC_REPO_DIR / CSC_TEST_CMD are unset, e.g. demos/CI):
#      Parses JSON strictly (never raw grep) and verifies non-empty patch or valid files plus
#      exact boolean tests_passed=true.
set -eu

if [ -n "${CSC_REPO_DIR:-}" ] && [ -n "${CSC_TEST_CMD:-}" ]; then
  WORK="$(mktemp -d)"
  cleanup() {
    rm -rf "$WORK"
  }
  trap cleanup EXIT
  trap 'cleanup; exit 130' INT
  trap 'cleanup; exit 143' TERM
  trap 'cleanup; exit 129' HUP
  cp -a "$CSC_REPO_DIR/." "$WORK/"

  if ! command -v python3 >/dev/null 2>&1; then
    printf '{"verdict":"fault","notes":"python3 required for CSC_REPO_DIR patch verification"}\n'
    exit 1
  fi

  if ! python3 - "$CSC_ARTIFACT_PATH" "$WORK" <<'PY'
import json, os, re, subprocess, sys

art_path, work = sys.argv[1], sys.argv[2]
work_real = os.path.realpath(work)
allowed_raw = os.environ.get("CSC_ALLOWED_PATHS", "src/,tests/")
allowed_paths = [p.strip() for p in allowed_raw.split(",") if p.strip()]

def is_path_allowed(rel: str) -> bool:
    if not rel or "\x00" in rel or "\\" in rel or ":" in rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    if any(p in ("", ".", "..") or p.lower() == ".git" for p in parts):
        return False
    if not allowed_paths:
        return True
    for pat in allowed_paths:
        if pat.endswith("*"):
            if rel.startswith(pat[:-1]):
                return True
        elif pat.endswith("/"):
            if rel.startswith(pat):
                return True
        else:
            if rel == pat or rel.startswith(pat + "/"):
                return True
    return False

def is_regular_file_mode(mode_str: str) -> bool:
    s = mode_str.strip()
    if not s or any(ch not in "01234567" for ch in s):
        return False
    try:
        mode = int(s, 8)
    except ValueError:
        return False
    return (mode & ~0o777) == 0o100000

def ensure_no_symlink_components(rel: str) -> str:
    cur = work_real
    parts = rel.split("/")
    for part in parts[:-1]:
        cur = os.path.join(cur, part)
        if os.path.islink(cur):
            raise ValueError(f"Symlink component rejected: {rel}")
    dst = os.path.join(cur, parts[-1])
    if os.path.islink(dst) or os.path.isdir(dst):
        raise ValueError(f"Symlink or directory target rejected: {rel}")
    parent_real = os.path.realpath(os.path.dirname(dst))
    if os.path.commonpath([work_real, parent_real]) != work_real:
        raise ValueError(f"Path escapes workspace: {rel}")
    return dst

def parse_git_rename_paths(raw_path: str):
    # Handle git numstat rename notation: `a/{old => new}/b` or `old => new`
    if " => " not in raw_path:
        return [raw_path]
    m = re.match(r"^(.*)\{([^{}]*) => ([^{}]*)\}(.*)$", raw_path)
    if m:
        pre, old_mid, new_mid, suf = m.groups()
        old_p = (pre + old_mid + suf).replace("//", "/")
        new_p = (pre + new_mid + suf).replace("//", "/")
        return [old_p.lstrip("/"), new_p.lstrip("/")]
    old_p, new_p = raw_path.split(" => ", 1)
    return [old_p.strip(), new_p.strip()]

try:
    with open(art_path, encoding="utf-8") as fh:
        art = json.load(fh)
except Exception as exc:
    sys.stderr.write(f"Invalid artifact JSON: {exc}\n")
    sys.exit(1)

if not isinstance(art, dict):
    sys.stderr.write("Artifact must be a JSON object\n")
    sys.exit(1)

patch = art.get("patch")
files = art.get("files")
has_patch = isinstance(patch, str) and bool(patch.strip())
has_files = isinstance(files, list) and len(files) > 0
if not has_patch and not has_files:
    sys.stderr.write("Artifact must provide non-empty patch or files\n")
    sys.exit(1)

if has_files:
    for f in files:
        if not isinstance(f, dict) or not isinstance(f.get("path"), str) or not isinstance(f.get("content"), str):
            sys.stderr.write("Each files[] entry must be an object with string path and content\n")
            sys.exit(1)
        rel = f["path"].strip()
        if not is_path_allowed(rel):
            sys.stderr.write(f"Disallowed file path: {rel}\n")
            sys.exit(1)
        try:
            dst = ensure_no_symlink_components(rel)
            os.makedirs(os.path.dirname(dst), exist_ok=True)
            dst = ensure_no_symlink_components(rel)
            with open(dst, "w", encoding="utf-8") as out:
                out.write(f["content"])
        except Exception as exc:
            sys.stderr.write(f"Unsafe file write rejected ({rel}): {exc}\n")
            sys.exit(1)

if has_patch:
    inspect = subprocess.run(
        ["git", "-c", "core.quotePath=false", "apply", "--numstat", "--summary", "-"],
        input=patch,
        cwd=work,
        capture_output=True,
        text=True,
        encoding="utf-8",
    )
    if inspect.returncode != 0:
        sys.stderr.write("git apply --numstat failed for artifact.patch\n")
        sys.exit(1)

    touched = []
    seen_touched = set()
    def add_touched(path: str):
        p = path.strip()
        if p and p not in seen_touched:
            seen_touched.add(p)
            touched.append(p)

    for line in inspect.stdout.splitlines():
        if "\t" in line:
            cols = line.split("\t")
            if len(cols) >= 3:
                for p in parse_git_rename_paths(cols[2].strip()):
                    add_touched(p)
        else:
            stripped = line.strip()
            if not stripped:
                continue
            m_cd = re.match(r"^(?:create|delete) mode ([0-7]+)\s+(.+)$", stripped)
            if m_cd:
                if not is_regular_file_mode(m_cd.group(1)):
                    sys.stderr.write(f"Non-regular file mode rejected in patch: {line}\n")
                    sys.exit(1)
                add_touched(m_cd.group(2))
                continue
            m_mc = re.match(r"^mode change ([0-7]+)\s*=>\s*([0-7]+)\s+(.+)$", stripped)
            if m_mc:
                if not is_regular_file_mode(m_mc.group(1)) or not is_regular_file_mode(m_mc.group(2)):
                    sys.stderr.write(f"Non-regular file mode change rejected in patch: {line}\n")
                    sys.exit(1)
                add_touched(m_mc.group(3))
                continue
            m_rc = re.match(r"^(?:rename|copy)\s+(.+?)\s+\(\d+%\)$", stripped)
            if m_rc:
                for p in parse_git_rename_paths(m_rc.group(1).strip()):
                    add_touched(p)
                continue
            m_rw = re.match(r"^rewrite\s+(.+?)\s+\(\d+%\)$", stripped)
            if m_rw:
                add_touched(m_rw.group(1))
                continue
            # Fail closed on unrecognized summary lines or any symlink/gitlink mode token.
            if re.search(r"\b(?:0*120[0-7]{3}|0*160[0-7]{3})\b", stripped):
                sys.stderr.write(f"Symlink/gitlink mode rejected in patch: {line}\n")
                sys.exit(1)
            sys.stderr.write(f"Unrecognized git apply summary line rejected: {line}\n")
            sys.exit(1)

    if not touched:
        sys.stderr.write("Patch touches no files\n")
        sys.exit(1)

    for rel in touched:
        if not is_path_allowed(rel):
            sys.stderr.write(f"Patch touches disallowed path: {rel}\n")
            sys.exit(1)
        try:
            ensure_no_symlink_components(rel)
        except Exception as exc:
            sys.stderr.write(f"Patch target unsafe ({rel}): {exc}\n")
            sys.exit(1)

    apply_res = subprocess.run(
        ["git", "apply", "--whitespace=nowarn", "-"],
        input=patch.encode("utf-8"),
        cwd=work,
        capture_output=True,
    )
    if apply_res.returncode != 0:
        sys.stderr.write("git apply failed for artifact.patch\n")
        sys.exit(1)

    for rel in touched:
        dst = os.path.join(work_real, rel)
        if os.path.islink(dst):
            sys.stderr.write(f"Patch created symlink: {rel}\n")
            sys.exit(1)
        if os.path.exists(dst):
            dst_real = os.path.realpath(dst)
            if os.path.commonpath([work_real, dst_real]) != work_real:
                sys.stderr.write(f"Patched file escapes workspace: {rel}\n")
                sys.exit(1)
PY
  then
    printf '{"verdict":"rejected","notes":"Artifact patch/files failed path, symlink, or allowed_paths validation."}\n'
    exit 1
  fi

  # Execute CSC_TEST_CMD inside an isolated container sandbox by default (no network,
  # read-only rootfs, dropped capabilities, ephemeral tmpfs). Host execution is refused
  # unless CSC_ALLOW_UNSANDBOXED_TEST_CMD=1 is explicitly set for local development.
  if [ -n "${CSC_SANDBOX_IMAGE:-}" ]; then
    CONTAINER_BIN=""
    if command -v docker >/dev/null 2>&1; then
      CONTAINER_BIN="docker"
    elif command -v podman >/dev/null 2>&1; then
      CONTAINER_BIN="podman"
    else
      printf '{"verdict":"fault","notes":"CSC_SANDBOX_IMAGE set but neither docker nor podman found."}\n'
      exit 1
    fi
    if "$CONTAINER_BIN" run --rm \
      --network=none \
      --read-only \
      --cap-drop=ALL \
      --security-opt=no-new-privileges \
      --pids-limit=256 \
      --memory=512m \
      --tmpfs /tmp:rw,noexec,nosuid,size=64m \
      --tmpfs /work-run:rw,nosuid,size=256m \
      -v "$WORK:/work-src:ro" \
      -w /work-run \
      "$CSC_SANDBOX_IMAGE" \
      sh -eu -c 'cp -a /work-src/. /work-run/ && sh -c "$1"' _ "$CSC_TEST_CMD" >/dev/null 2>&1; then
      printf '{"verdict":"accepted","notes":"Patch validated and sandboxed CSC_TEST_CMD passed."}\n'
      exit 0
    else
      printf '{"verdict":"rejected","notes":"Sandboxed CSC_TEST_CMD failed after applying submitted patch."}\n'
      exit 1
    fi
  elif [ "${CSC_ALLOW_UNSANDBOXED_TEST_CMD:-0}" = "1" ]; then
    if (cd "$WORK" && sh -c "$CSC_TEST_CMD") >/dev/null 2>&1; then
      printf '{"verdict":"accepted","notes":"Patch validated and local CSC_TEST_CMD passed."}\n'
      exit 0
    else
      printf '{"verdict":"rejected","notes":"CSC_TEST_CMD failed after applying submitted patch."}\n'
      exit 1
    fi
  else
    printf '{"verdict":"fault","notes":"Refusing unsandboxed host CSC_TEST_CMD execution; set CSC_SANDBOX_IMAGE (container sandbox) or CSC_ALLOW_UNSANDBOXED_TEST_CMD=1 for local dev."}\n'
    exit 1
  fi
fi

# Structural fallback mode: strictly parse JSON (never raw grep).
if command -v python3 >/dev/null 2>&1; then
  if python3 - "$CSC_ARTIFACT_PATH" <<'PY'
import json, os, re, sys

allowed_raw = os.environ.get("CSC_ALLOWED_PATHS", "src/,tests/")
allowed_paths = [p.strip() for p in allowed_raw.split(",") if p.strip()]

def is_path_allowed(rel: str) -> bool:
    if not rel or "\x00" in rel or "\\" in rel or ":" in rel or rel.startswith("/"):
        return False
    parts = rel.split("/")
    if any(p in ("", ".", "..") or p.lower() == ".git" for p in parts):
        return False
    if not allowed_paths:
        return True
    for pat in allowed_paths:
        if pat.endswith("*"):
            if rel.startswith(pat[:-1]):
                return True
        elif pat.endswith("/"):
            if rel.startswith(pat):
                return True
        else:
            if rel == pat or rel.startswith(pat + "/"):
                return True
    return False

def is_regular_file_mode(mode_str: str) -> bool:
    s = mode_str.strip()
    if not s or any(ch not in "01234567" for ch in s):
        return False
    try:
        mode = int(s, 8)
    except ValueError:
        return False
    return (mode & ~0o777) == 0o100000

def unquote_diff_path(raw: str) -> str:
    s = raw.strip()
    if len(s) >= 2 and s.startswith('"') and s.endswith('"'):
        inner = s[1:-1]
        out = []
        i = 0
        while i < len(inner):
            if inner[i] == "\\" and i + 1 < len(inner):
                nxt = inner[i + 1]
                if nxt in ('"', "\\"):
                    out.append(nxt)
                else:
                    out.append("\\" + nxt)
                i += 2
            else:
                out.append(inner[i])
                i += 1
        return "".join(out)
    return s

def parse_diff_git_tokens(rest: str):
    toks = []
    i = 0
    n = len(rest)
    while i < n:
        while i < n and rest[i].isspace():
            i += 1
        if i >= n:
            break
        if rest[i] == '"':
            start = i
            i += 1
            while i < n:
                if rest[i] == "\\" and i + 1 < n:
                    i += 2
                    continue
                if rest[i] == '"':
                    i += 1
                    break
                i += 1
            toks.append(unquote_diff_path(rest[start:i]))
        else:
            start = i
            while i < n and not rest[i].isspace():
                i += 1
            toks.append(rest[start:i])
    return toks

def validate_patch_header_path(raw_path: str, require_ab: bool) -> bool:
    cleaned = unquote_diff_path(raw_path.split("\t", 1)[0])
    if cleaned == "/dev/null":
        return True
    if require_ab:
        if cleaned.startswith("a/") or cleaned.startswith("b/"):
            rel = cleaned[2:]
        else:
            return False
    else:
        rel = cleaned
    return is_path_allowed(rel)

def parse_hunk_counts(line: str):
    if not line.startswith("@@ "):
        return None
    end = line.find(" @@", 3)
    if end == -1:
        return None
    header = line[3:end]
    old_c, new_c = 1, 1
    saw_old = saw_new = False
    for part in header.split():
        if part.startswith("-"):
            saw_old = True
            if "," in part:
                try:
                    old_c = int(part.split(",", 1)[1])
                except ValueError:
                    return None
        elif part.startswith("+"):
            saw_new = True
            if "," in part:
                try:
                    new_c = int(part.split(",", 1)[1])
                except ValueError:
                    return None
    return (old_c, new_c) if (saw_old and saw_new) else None

try:
    with open(sys.argv[1], encoding="utf-8") as fh:
        art = json.load(fh)
except Exception:
    sys.exit(1)

if not isinstance(art, dict) or art.get("tests_passed") is not True:
    sys.exit(1)

patch = art.get("patch")
files = art.get("files")
valid_patch = False
if isinstance(patch, str) and patch.strip():
    valid_patch = True
    old_rem = new_rem = 0
    for raw_line in patch.splitlines():
        line = raw_line.rstrip("\r")
        if line.startswith("diff --git "):
            old_rem = new_rem = 0
            for tok in parse_diff_git_tokens(line[11:]):
                if not validate_patch_header_path(tok, True):
                    sys.exit(1)
            continue
        if old_rem > 0 or new_rem > 0:
            if line.startswith(" "):
                old_rem = max(0, old_rem - 1)
                new_rem = max(0, new_rem - 1)
                continue
            if line.startswith("-") and not line.startswith("--- "):
                old_rem = max(0, old_rem - 1)
                continue
            if line.startswith("+") and not line.startswith("+++ "):
                new_rem = max(0, new_rem - 1)
                continue
            if line.startswith("\\"):
                continue
            if line.startswith("--- ") and old_rem > 0:
                old_rem -= 1
                continue
            if line.startswith("+++ ") and new_rem > 0:
                new_rem -= 1
                continue
            old_rem = new_rem = 0
        hc = parse_hunk_counts(line)
        if hc is not None:
            old_rem, new_rem = hc
            continue
        if line.startswith("+++ ") or line.startswith("--- "):
            if not validate_patch_header_path(line[4:], True):
                sys.exit(1)
        elif line.startswith(("rename from ", "rename to ", "copy from ", "copy to ")):
            rest = line.split(" ", 2)[2]
            if not validate_patch_header_path(rest, False):
                sys.exit(1)
        elif line.startswith(("new file mode ", "old mode ", "new mode ", "deleted file mode ")):
            mode_tok = line.rsplit(" ", 1)[-1]
            if not is_regular_file_mode(mode_tok):
                sys.exit(1)
        elif line.startswith("index "):
            parts = line[6:].split()
            if len(parts) == 2 and ".." in parts[0]:
                a, b = parts[0].split("..", 1)
                if a and b and re.fullmatch(r"[0-9a-fA-F]+", a) and re.fullmatch(r"[0-9a-fA-F]+", b):
                    if not is_regular_file_mode(parts[1]):
                        sys.exit(1)

valid_files = False
if isinstance(files, list) and len(files) > 0:
    valid_files = True
    for entry in files:
        if not isinstance(entry, dict):
            sys.exit(1)
        rel = entry.get("path")
        content = entry.get("content")
        if not isinstance(rel, str) or not isinstance(content, str) or not is_path_allowed(rel.strip()):
            sys.exit(1)

sys.exit(0 if (valid_patch or valid_files) else 1)
PY
  then
    printf '{"verdict":"accepted","notes":"Deterministic patch & test gate passed."}\n'
    exit 0
  fi
  printf '{"verdict":"rejected","notes":"Artifact must include non-empty valid patch/files (within allowed_paths) and tests_passed=true."}\n'
  exit 1
elif command -v jq >/dev/null 2>&1; then
  if jq -e '
    type == "object"
    and .tests_passed == true
    and (
      ((.patch | type == "string") and ((.patch | gsub("^\\s+|\\s+$"; "")) | length > 0))
      or ((.files | type == "array") and (.files | length > 0) and all(.files[]; type == "object" and (.path | type == "string") and (.path | length > 0) and (.content | type == "string")))
    )
  ' "$CSC_ARTIFACT_PATH" >/dev/null 2>&1; then
    printf '{"verdict":"accepted","notes":"Deterministic patch & test gate passed."}\n'
    exit 0
  fi
  printf '{"verdict":"rejected","notes":"Artifact must include non-empty valid patch/files and tests_passed=true."}\n'
  exit 1
else
  printf '{"verdict":"fault","notes":"python3 or jq is required for JSON artifact verification."}\n'
  exit 1
fi
