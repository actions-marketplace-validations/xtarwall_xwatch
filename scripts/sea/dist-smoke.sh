#!/usr/bin/env bash
# Smoke test for a packaged XWatch (the container image or a single-executable binary).
#
#   scripts/sea/dist-smoke.sh <workdir> <command...>
#
# Builds two throwaway git repos from engine/test/fixtures under <workdir>/repo-js and <workdir>/repo-py, then runs
#   <command> --version | check (JS and Python fixtures) | scan --base HEAD~1 --sarif | mcp (one initialize round-trip)
# with the working directory set to the fixture repo. <command> is anything that runs XWatch: ./xwatch-linux-x64, or
# `docker run ... ghcr.io/xtarwall/xwatch:<tag>` (mount <workdir>/repo-* at the same path or use XW_REPO_IN_CMD).
# Env:
#   XW_NO_NODE=1        fail if `node` is on PATH (proves a binary runs without Node).
#   XW_OUT_IN_CMD=path  where <command> sees <workdir>/out (default <workdir>/out); SARIF must sit outside the repo.
#   XW_SKIP_CHECK=1     skip `check` (debugging only; no workflow sets it).
#   XW_REPO_IN_CMD=path where <command> sees the fixture repo (passed as --repo; default: no --repo, uses cwd).
# Exit 0 only if every step passed. A scan exit of 0 or 1 counts as a run (1 = a Confirmed finding); 2 fails.
set -euo pipefail
here="$(cd "$(dirname "$0")/../.." && pwd)"
work="$1"; shift
[ "$#" -ge 1 ] || { echo "usage: dist-smoke.sh <workdir> <command...>"; exit 2; }
mkdir -p "$work/out"
out_in_cmd="${XW_OUT_IN_CMD:-$work/out}"
fail() { echo "SMOKE FAIL: $*" >&2; exit 1; }

if [ "${XW_NO_NODE:-0}" = "1" ]; then
  if command -v node >/dev/null 2>&1; then fail "node is on PATH ($(command -v node)); the binary must run without it"; fi
  echo "ok: no node on PATH ($PATH)"
fi

mkrepo() { # <fixture dir> <dest>
  rm -rf "$2"; mkdir -p "$2"; cp -R "$1"/. "$2"/
  ( cd "$2"
    g() { git -c user.name=smoke -c user.email=smoke@example.invalid -c init.defaultBranch=main -c commit.gpgsign=false "$@"; }
    g init -q && g add -A && g commit -qm base
    f="$(git ls-files | grep -E '\.(js|ts|py)$' | head -1)"
    printf '\n// smoke change\n' >> "$f"; [ "${f##*.}" = py ] && sed -i.bak '$ s|^// |# |' "$f" && rm -f "$f.bak"
    g commit -qam change )
}
mkrepo "$here/engine/test/fixtures/mapper/express" "$work/repo-js"
mkrepo "$here/engine/test/fixtures/python/flask" "$work/repo-py"

run_in() { # <repo dir> <args...>
  local d="$1"; shift
  local repo_args=()
  [ -n "${XW_REPO_IN_CMD:-}" ] && repo_args=(--repo "$XW_REPO_IN_CMD")
  ( cd "$d" && "${XW_CMD[@]}" "$@" ${repo_args[@]+"${repo_args[@]}"} )
}
XW_CMD=("$@")

v="$( ( cd "$work/repo-js" && "${XW_CMD[@]}" --version ) )" || fail "--version exited non-zero"
echo "$v" | grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+' || fail "--version printed '$v'"
# the packaged version must be this checkout's package.json version (sed, not node: the binary smoke has no node)
want="$(sed -n 's/^  "version": *"\([^"]*\)".*/\1/p' "$here/package.json" | head -1)"
[ -n "$want" ] || fail "could not read the version from package.json"
got="$(printf '%s\n' "$v" | head -1 | awk '{print $1}' | tr -d '\r')"
[ "$got" = "$want" ] || fail "--version printed '$got', package.json says '$want'"
echo "ok: --version = $v"

for r in repo-js repo-py; do
  if [ "${XW_SKIP_CHECK:-0}" = "1" ]; then echo "SKIPPED: check on $r (XW_SKIP_CHECK=1)"; continue; fi
  set +e; run_in "$work/$r" check > "$work/out/check-$r.txt" 2> "$work/out/check-$r.err"; c=$?; set -e
  [ "$c" -eq 0 ] || { cat "$work/out/check-$r.err" >&2; fail "check on $r exited $c"; }
  grep -q "Understood your app" "$work/out/check-$r.txt" || { cat "$work/out/check-$r.txt" >&2; fail "check on $r printed no report"; }
  echo "ok: check on $r: $(grep -m1 -A1 'Understood your app' "$work/out/check-$r.txt" | tail -1 | sed 's/^ *//')"
done

set +e; run_in "$work/repo-js" scan --base HEAD~1 --sarif "$out_in_cmd/xwatch.sarif" --fail-on never > "$work/out/scan.txt" 2> "$work/out/scan.err"; c=$?; set -e
[ "$c" -le 1 ] || { cat "$work/out/scan.err" >&2; fail "scan exited $c"; }
grep -Eq '"version": *"2\.1\.0"' "$work/out/xwatch.sarif" || fail "scan wrote no SARIF 2.1.0 file"
echo "ok: scan exit $c, SARIF 2.1.0 written"

init='{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"dist-smoke","version":"0"}}}'
printf '%s\n' "$init" > "$work/out/mcp.in"
( cd "$work/repo-js" && "${XW_CMD[@]}" mcp < "$work/out/mcp.in" > "$work/out/mcp.out" 2> "$work/out/mcp.err" ) & pid=$!
for _ in $(seq 1 60); do grep -q serverInfo "$work/out/mcp.out" 2>/dev/null && break; kill -0 "$pid" 2>/dev/null || break; sleep 1; done
kill "$pid" 2>/dev/null || true; wait "$pid" 2>/dev/null || true
grep -q '"serverInfo"' "$work/out/mcp.out" || { cat "$work/out/mcp.err" >&2; fail "mcp initialize got no serverInfo"; }
echo "ok: mcp initialize -> $(grep -o '"serverInfo":{[^}]*}' "$work/out/mcp.out")"
echo "SMOKE PASS"
