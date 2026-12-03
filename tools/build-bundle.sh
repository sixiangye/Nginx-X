#!/usr/bin/env bash
set -euo pipefail
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
out="${1:?output file required}"
marker='# All modules load before'
# Refuse to overwrite the source file being read.
if [[ -e "$out" && "$(readlink -f "$out")" == "$(readlink -f "$root/nx.sh")" ]]; then
  echo 'build-bundle: refusing to overwrite nx.sh' >&2
  exit 1
fi
# The bundle replaces the eager loader by truncating at this marker. A changed
# or missing comment must fail the build instead of shipping nx.sh + modules.
grep -qF "$marker" "$root/nx.sh" || {
  echo "build-bundle: loader marker missing from nx.sh: $marker" >&2
  exit 1
}
stage="$(mktemp "${TMPDIR:-/tmp}/nx-bundle.XXXXXX")" || exit 1
trap 'rm -f "$stage"' EXIT
awk -v marker="$marker" 'index($0, marker) == 1 { exit } { print }' "$root/nx.sh" > "$stage"
# The eager loader must be gone: if it leaks in, the installed nx looks for
# lib/*.sh at runtime and exits with "missing module"; bash -n still passes.
if grep -q '^for nx_module in ' "$stage"; then
  echo 'build-bundle: loader loop leaked into the bundle header' >&2
  exit 1
fi
# Persist install identity before the execution guard; never derive it from PATH.
printf '\nNX_INSTALLED_TARGET=%q\nNX_INSTALLED_REPO=%q\n' "${NX_BUNDLE_TARGET:-}" "${NX_BUNDLE_REPO:-}" >> "$stage"
for module in dependencies repositories templates certificates transactions access https diagnostics backend forward; do
  [[ -r "$root/lib/$module.sh" ]] || { echo "build-bundle: missing module: $module" >&2; exit 1; }
  cat "$root/lib/$module.sh" >> "$stage"
  printf '\n' >> "$stage"
done
cat >> "$stage" <<'GUARD'
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
  case "${1:-}" in
    --help|-h) echo "Usage: nx (interactive Nginx-X manager)" ;;
    *) main ;;
  esac
fi
GUARD
bash -n "$stage"
mv -f "$stage" "$out"
trap - EXIT
