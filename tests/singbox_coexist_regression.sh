#!/usr/bin/env bash
set -euo pipefail
# Third-party Nginx manager coexistence (e.g. sing-box):
#  - externally marked fragments are never import candidates, never imported,
#    and are reported read-only
#  - a listening port owned by such a fragment is reported before creating a site
#  - "domain only" catch-all skips a socket the foreign fragment implicitly owns
#  - a transaction rollback keeps a concurrent foreign write and removes only
#    Nginx-X managed files
# shellcheck source=tests/fixtures/test-environment.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixtures/test-environment.sh"
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
# shellcheck disable=SC1091
source "$ROOT/nx.sh"
T="$(mktemp -d)"
trap 'nx_test_cleanup; rm -rf "$T"' EXIT
CONF_DIR="$T/conf"
STATE_DIR="$T/state"
DOMAIN_ONLY_STATE="$STATE_DIR/domain-only.conf"
SSL_DIR="$T/ssl"
# Never snapshot or restore the runner's installed nginx.conf in this fixture.
NGINX_MAIN_CONF="$T/nginx.conf"
# shellcheck disable=SC2034
SUDO=""
mkdir -p "$CONF_DIR" "$STATE_DIR" "$SSL_DIR"
printf 'DOMAIN_ONLY=1\n' > "$DOMAIN_ONLY_STATE"

# Foreign fragment shaped like sing-box's subscription server (implicit default).
SB="$CONF_DIR/sing-box.conf"
cat > "$SB" <<'EOF'
# managed_by=sing-box
# listen_port=23456
# sub_path=secret
server {
    listen 23456;
    listen [::]:23456;
    server_name _;
    location / { return 404; }
}
EOF

# A managed site deliberately shares the foreign listening port (F4 scenario).
cat > "$CONF_DIR/site.example-23456.conf" <<'EOF'
# managed_by=Nginx-X
# domain=site.example
server {
 listen 23456;
 server_name site.example;
 location / { return 200 'site'; }
}
EOF
# A second managed site on an unrelated socket must still get its catch-all.
cat > "$CONF_DIR/other.example-18080.conf" <<'EOF'
# managed_by=Nginx-X
# domain=other.example
server {
 listen 18080;
 server_name other.example;
 location / { return 200 'other'; }
}
EOF

# --- X1: import scan / read-only inventory ----------------------------------
scan="$(_scan_unmanaged_confs)"
if grep -q 'sing-box.conf' <<< "$scan"; then
  echo 'FAIL: external fragment offered for import' >&2
  exit 1
fi
ext_list="$(_list_external_managed_confs)"
if [[ "$ext_list" != "$SB" ]]; then
  echo "FAIL: external inventory: ${ext_list}" >&2
  exit 1
fi
if [[ "$(nx_conf_external_owner "$SB")" != 'sing-box' ]]; then
  echo 'FAIL: external owner not recognised' >&2
  exit 1
fi
nx_conf_is_external_managed "$SB"
if nx_conf_is_external_managed "$CONF_DIR/site.example-23456.conf"; then
  echo 'FAIL: managed site treated as external' >&2
  exit 1
fi

# --- X2: import refusal -----------------------------------------------------
if import_single_conf "$SB" >/dev/null 2>&1; then
  echo 'FAIL: external fragment was imported' >&2
  exit 1
fi

# --- X5: port ownership probe ----------------------------------------------
if [[ "$(nginx_port_external_owner 23456)" != 'sing-box' ]]; then
  echo 'FAIL: foreign port not attributed to its manager' >&2
  exit 1
fi
if nginx_port_external_owner 18080 >/dev/null 2>&1; then
  echo 'FAIL: managed port reported as externally owned' >&2
  exit 1
fi

# --- X3: catch-all must skip the foreign socket, keep the managed one -------
nx_access_sync_files
domain_only="$(domain_only_conf_path)"
if [[ -f "$domain_only" ]] && grep -q 'listen 23456 default_server' "$domain_only"; then
  echo 'FAIL: catch-all claimed a socket implicitly owned by a foreign fragment' >&2
  exit 1
fi
grep -q 'listen 18080 default_server' "$domain_only" || {
  echo 'FAIL: managed socket lost its catch-all' >&2
  exit 1
}

# --- X4: rollback keeps a concurrent foreign write --------------------------
printf 0 > "$T/reloads"
reload_nginx_safe() { printf '%s\n' "$(( $(cat "$T/reloads") + 1 ))" > "$T/reloads"; return 0; }
confirm() { return 0; }
# Simulated concurrent writer during the transaction window + forced failure.
nx_access_sync_files() {
  printf '# foreign-owner-write\n' >> "$SB"
  return 1
}
if disable_conf site.example-23456.conf >/dev/null 2>&1; then
  echo 'FAIL: rollback was not triggered' >&2
  exit 1
fi
grep -q 'foreign-owner-write' "$SB" || {
  echo 'FAIL: rollback reverted a concurrent foreign write' >&2
  exit 1
}
grep -q '^# managed_by=sing-box$' "$SB" || {
  echo 'FAIL: foreign marker lost during rollback' >&2
  exit 1
}
[[ -e "$CONF_DIR/site.example-23456.conf" && ! -e "$CONF_DIR/site.example-23456.conf.bak" ]] || {
  echo 'FAIL: managed site was not restored' >&2
  exit 1
}
[[ -e "$CONF_DIR/other.example-18080.conf" ]] || {
  echo 'FAIL: unrelated managed site lost' >&2
  exit 1
}

echo 'singbox coexist regression: ok'
