#!/usr/bin/env bash
# shellcheck disable=SC1003,SC1090,SC1091,SC2016,SC2034,SC2317
# SC2016/SC1003: expectation strings are literal Nginx syntax and C escapes;
# they must never be expanded by the shell.
# Generic forward proxy (path-prefix mode): rendering, policy, response
# rewriting, validation and menus. No real Nginx is required; the transaction
# is invoked but not locked/snapshotted.
set -euo pipefail
# shellcheck source=tests/fixtures/test-environment.sh
source "$(dirname "${BASH_SOURCE[0]}")/fixtures/test-environment.sh"
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
T="$(mktemp -d)"
trap 'nx_test_cleanup; rm -rf "$T"' EXIT
bash "$ROOT/tools/build-bundle.sh" "$T/nx"

fail() { echo "FAIL: $*" >&2; exit 1; }

for entry in "$ROOT/nx.sh" "$T/nx"; do
 (
  # shellcheck disable=SC1090
  source "$entry"
  SUDO=''
  ipv6_available() { return 1; }
  require_nginx_installed() { :; }
  is_port_used_os() { return 1; }
  port_has_ssl_listener() { return 1; }
  # Callbacks run directly: this unit test does not exercise locking/reload.
  nx_transaction() ( "$@" )

  # Deterministic version/module probe without depending on a real Nginx binary.
  # fake_nginx VERSION [1]; the second argument advertises http_sub_module.
  fake_nginx() {
    local version="$1" with_sub="${2:-0}"
    {
      printf '#!/bin/sh\n'
      printf 'case "$1" in\n'
      printf "  -v) printf '%%s\\\\n' %q >&2 ;;\n" "nginx version: nginx/${version}"
      if [[ "$with_sub" == 1 ]]; then
        printf "  -V) printf '%%s\\\\n' %q %q >&2 ;;\n" "nginx version: nginx/${version}" 'configure arguments: --with-http_sub_module'
      else
        printf "  -V) printf '%%s\\\\n' %q >&2 ;;\n" "nginx version: nginx/${version}"
      fi
      printf '  *) exit 1 ;;\nesac\n'
    } > "$T/nginx"
    chmod +x "$T/nginx"
    NGINX_BIN="$T/nginx"
  }
  expect_line() {
    local file="$1" line="$2"
    grep -Fxq -- "$line" "$file" || fail "missing line: $line (in ${file##*/})"
  }
  expect_absent() {
    local file="$1" pattern="$2"
    if grep -Fq -- "$pattern" "$file"; then fail "unexpected: $pattern (in ${file##*/})"; fi
  }
  reject_build() {
    local name="$1"; shift
    if "$@" 2>/dev/null; then fail "accepted invalid input: $name"; fi
    [[ ! -e "$T/reject.conf" ]] || fail "invalid input wrote a config: $name"
  }

  openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=nx-forward-ca \
    -addext 'subjectAltName=DNS:proxy.example.com' \
    -keyout "$T/ca.key" -out "$T/ca.pem" >/dev/null 2>&1
  mkdir -p "$SSL_DIR/proxy.example.com"
  cp "$T/ca.pem" "$SSL_DIR/proxy.example.com/fullchain.pem"
  cp "$T/ca.key" "$SSL_DIR/proxy.example.com/privkey.pem"

  # ---- identity, state and helper exclusion ----
  [[ "$(nx_forward_conf_path)" == "$CONF_DIR/00-nx-forward-proxy.conf" ]]
  [[ "$(nx_forward_state)" == absent ]]
  printf '# managed_by=Nginx-X\nserver { listen 18090; server_name _; }\n' > "$CONF_DIR/00-nx-forward-proxy.conf"
  [[ "$(nx_forward_state)" == enabled ]]
  mv "$CONF_DIR/00-nx-forward-proxy.conf" "$CONF_DIR/00-nx-forward-proxy.conf.bak"
  [[ "$(nx_forward_state)" == disabled ]]
  nx_managed_conf_is_helper "$CONF_DIR/00-nx-forward-proxy.conf" ||
    fail 'forward helper is not recognized'
  # A disabled helper keeps its identity so the menu can still manage it.
  nx_managed_conf_is_helper "$CONF_DIR/00-nx-forward-proxy.conf.bak" ||
    fail 'disabled forward helper is not recognized'
  printf '# managed_by=Nginx-X\nserver { listen 80; server_name site.example.com; }\n' > "$CONF_DIR/site.example.com-80.conf"
  list_managed_conf_files 0 | grep -q 'site.example.com-80.conf' || fail 'managed site disappeared'
  if list_managed_conf_files 0 | grep -q '00-nx-forward-proxy'; then
    fail 'forward helper leaked into the site list'
  fi
  print_conf_list > "$T/list" 2>&1 || fail 'site list failed beside the helper'
  expect_absent "$T/list" '00-nx-forward-proxy'
  grep -q 'site.example.com' "$T/list" || fail 'site list omitted a managed site'
  rm -f "$CONF_DIR"/*

  # ---- modern TLS render (10 arguments, rewriting off) ----
  fake_nginx '1.27.4'
  build_forward_proxy_conf 18091 1 proxy.example.com https '*' on "$T/ca.pem" 127.0.0.53 64m \
    "$T/tls.conf"
  for line in \
    '# managed_by=Nginx-X' \
    '# nx_forward_proxy=1' \
    '# forward_port=18091' \
    '# forward_tls=1' \
    '# forward_entry=proxy.example.com' \
    '# forward_protocols=https' \
    '# forward_allow=*' \
    '# forward_verify=on' \
    "# forward_ca=$T/ca.pem" \
    '# forward_resolvers=127.0.0.53' \
    '# forward_body_limit=64m' \
    '# forward_body_rewrite=0' \
    '    listen 18091 ssl;' \
    '    server_name proxy.example.com;' \
    '    http2 on;' \
    "    ssl_certificate     $SSL_DIR/proxy.example.com/fullchain.pem;" \
    "    ssl_certificate_key $SSL_DIR/proxy.example.com/privkey.pem;" \
    '    resolver 127.0.0.53 valid=60s;' \
    '    client_max_body_size 64m;' \
    'map $request_uri $nx_forward_target {' \
    '    "~*^/(https?://[^/?#[:space:]]+)(/[^#[:space:]]*)$" $1$2;' \
    '    "~*^/(https?://[^/?#[:space:]]+)([?][^#[:space:]]*)$" $1/$2;' \
    '    "~*^/(https?://[^/?#[:space:]]+)$" $1/;' \
    'map $request_uri $nx_forward_origin {' \
    'map $request_uri $nx_forward_scheme {' \
    '        if ($nx_forward_target = "") {' \
    '        if ($nx_forward_origin !~* "^https://[^/?#[:space:]]+$") {' \
    '        proxy_pass $nx_forward_target;' \
    '        proxy_set_header Host $proxy_host;' \
    '        proxy_set_header X-Forwarded-Proto $nx_forward_scheme;' \
    '        proxy_redirect $nx_forward_origin /$nx_forward_origin;' \
    '        proxy_ssl_server_name on;' \
    '        proxy_ssl_verify on;' \
    "        proxy_ssl_trusted_certificate $T/ca.pem;" \
    '        proxy_read_timeout 3600s;' ; do
    expect_line "$T/tls.conf" "$line"
  done
  # map values keep raw request bytes; "set $x $1" would re-escape them.
  expect_absent "$T/tls.conf" 'set $nx_forward'
  # The removed host mode must leave no trace in rendered configurations.
  expect_absent "$T/tls.conf" 'forward_mode'
  expect_absent "$T/tls.conf" 'nx_forward_authority'
  expect_absent "$T/tls.conf" 'default_server'
  expect_absent "$T/tls.conf" 'X-NX-Forward-Hop'
  # No rewriting by default: no sub_filter / Accept-Encoding override.
  expect_absent "$T/tls.conf" 'sub_filter'
  expect_absent "$T/tls.conf" 'Accept-Encoding'
  if grep -q '\\' "$T/tls.conf"; then fail 'rendered config contains a backslash escape'; fi
  expect_absent "$T/tls.conf" 'listen 18091 ssl http2;'
  [[ "$(conf_meta_get "$T/tls.conf" forward_port)" == 18091 ]] || fail 'metadata port lost'
  [[ "$(conf_meta_get "$T/tls.conf" forward_entry)" == proxy.example.com ]] || fail 'metadata entry lost'
  [[ "$(conf_meta_get "$T/tls.conf" forward_body_rewrite)" == 0 ]] || fail 'metadata rewrite lost'
  [[ "$(nx_forward_meta "$T/tls.conf" forward_resolvers)" == 127.0.0.53 ]] || fail 'metadata resolver lost'
  nx_access_parse "$T/tls.conf" scan > "$T/scan" || fail 'access parser rejected the helper'
  grep -Fxq '1|0.0.0.0:18091|1|0|proxy.example.com' "$T/scan" ||
    fail 'access parser did not report the TLS listener'
  nx_conf_query tls-check "$T/tls.conf" "$NGINX_MAIN_CONF" || fail 'tls-check rejected the helper'

  # ---- legacy HTTP/2 syntax ----
  fake_nginx '1.22.1'
  build_forward_proxy_conf 18092 1 proxy.example.com https '*' on "$T/ca.pem" 127.0.0.53 64m \
    "$T/legacy.conf"
  expect_line "$T/legacy.conf" '    listen 18092 ssl http2;'
  expect_absent "$T/legacy.conf" 'http2 on;'
  fake_nginx '1.27.4'

  # ---- plain HTTP entry, any target, verification off ----
  build_forward_proxy_conf 18093 0 '' both '*' off '' 1.1.1.1 32m "$T/plain.conf"
  expect_line "$T/plain.conf" '    listen 18093;'
  expect_line "$T/plain.conf" '    server_name _;'
  expect_line "$T/plain.conf" '        proxy_ssl_verify off;'
  expect_line "$T/plain.conf" '        if ($nx_forward_origin !~* "^https?://[^/?#[:space:]]+$") {'
  expect_absent "$T/plain.conf" 'ssl_certificate'
  expect_absent "$T/plain.conf" 'http2 on;'
  nx_access_parse "$T/plain.conf" scan | grep -Fxq '1|0.0.0.0:18093|0|0|_' ||
    fail 'plain listener identity changed'

  # ---- target allow list and scheme policy ----
  build_forward_proxy_conf 18094 0 '' https 'api.example.com,*.example.org' off '' 127.0.0.1 64m \
    "$T/allow.conf"
  expect_line "$T/allow.conf" '# forward_allow=api.example.com,*.example.org'
  expect_line "$T/allow.conf" '        if ($nx_forward_origin !~* "^https://(?:api[.]example[.]com|(?:[A-Za-z0-9-]+[.])*example[.]org)(?::[0-9]+)?$") {'
  nx_access_parse "$T/allow.conf" scan >/dev/null || fail 'access parser rejected the allow list'
  [[ "$(nx_forward_allow_regex 'a.example.com')" == 'a[.]example[.]com' ]] || fail 'escaped host changed'
  [[ "$(nx_forward_allow_regex '*.example.org')" == '(?:[A-Za-z0-9-]+[.])*example[.]org' ]] ||
    fail 'wildcard host changed'

  # ---- resolver normalization ----
  [[ "$(nx_forward_resolvers_normalize '127.0.0.1 [::1]')" == '127.0.0.1 [::1]' ]] ||
    fail 'resolver normalization changed IPv6 brackets'
  [[ "$(nx_forward_resolvers_normalize '127.0.0.1 127.0.0.1')" == '127.0.0.1' ]] || fail 'duplicate resolver kept'
  printf 'nameserver 127.0.0.53\nnameserver fe80::1%%eth0\nnameserver 1.1.1.1\n' > "$T/resolv.conf"
  [[ "$(NX_FORWARD_RESOLV_CONF="$T/resolv.conf" nx_forward_default_resolvers)" == '127.0.0.53 1.1.1.1' ]] ||
    fail 'system resolver defaults not filtered'

  # ---- rejected input never writes a config ----
  reject_build bad-port build_forward_proxy_conf 70000 0 '' https '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build no-port build_forward_proxy_conf '' 0 '' https '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-protocol build_forward_proxy_conf 18095 0 '' ftp '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-resolver build_forward_proxy_conf 18095 0 '' https '*' off '' resolver.invalid 64m "$T/reject.conf"
  reject_build empty-resolver build_forward_proxy_conf 18095 0 '' https '*' off '' '' 64m "$T/reject.conf"
  reject_build bad-allow build_forward_proxy_conf 18095 0 '' https 'bad_host!' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bare-star-allow build_forward_proxy_conf 18095 0 '' https '*,a.example.com' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-limit build_forward_proxy_conf 18095 0 '' https '*' off '' 1.1.1.1 64mb "$T/reject.conf"
  reject_build missing-cert build_forward_proxy_conf 18095 1 nocert.example.com https '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-entry build_forward_proxy_conf 18095 1 'bad entry' https '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build missing-ca build_forward_proxy_conf 18095 0 '' https '*' on "$T/missing.pem" 1.1.1.1 64m "$T/reject.conf"
  printf 'not a certificate\n' > "$T/broken.pem"
  reject_build broken-ca build_forward_proxy_conf 18095 0 '' https '*' on "$T/broken.pem" 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-tls build_forward_proxy_conf 18095 2 '' https '*' off '' 1.1.1.1 64m "$T/reject.conf"
  reject_build bad-rewrite-flag build_forward_proxy_conf 18095 0 '' https '*' off '' 1.1.1.1 64m "$T/reject.conf" maybe

  # ---- response URL rewriting: absolute address of this port ----
  fake_nginx '1.27.4' 1
  build_forward_proxy_conf 18096 1 proxy.example.com https 'api.example.com' on "$T/ca.pem" \
    127.0.0.53 64m "$T/rewrite.conf" 1
  for line in \
    '# forward_body_rewrite=1' \
    '        proxy_set_header Accept-Encoding "";' \
    '        sub_filter_once off;' \
    '        sub_filter_types application/json text/html text/xml text/plain text/css application/javascript text/javascript;' \
    "        sub_filter 'https://api.example.com/' 'https://proxy.example.com:18096/https://api.example.com/';" \
    "        sub_filter 'https://api.example.com\"' 'https://proxy.example.com:18096/https://api.example.com\"';" \
    "        sub_filter \"https://api.example.com'\" \"https://proxy.example.com:18096/https://api.example.com'\";" \
    "        sub_filter 'https://api.example.com:' 'https://proxy.example.com:18096/https://api.example.com:';" ; do
    expect_line "$T/rewrite.conf" "$line"
  done
  # A single https policy never rewrites plain http URLs.
  expect_absent "$T/rewrite.conf" "'http://api.example.com/"
  if grep -q '\\' "$T/rewrite.conf"; then fail 'rewrite config contains a backslash escape'; fi
  nx_access_parse "$T/rewrite.conf" scan >/dev/null || fail 'access parser rejected the rewrite config'
  # Default HTTPS port: the port suffix disappears from the rewritten address.
  build_forward_proxy_conf 443 1 proxy.example.com https 'api.example.com' on "$T/ca.pem" \
    127.0.0.53 64m "$T/rewrite-443.conf" 1
  expect_line "$T/rewrite-443.conf" "        sub_filter 'https://api.example.com/' 'https://proxy.example.com/https://api.example.com/';"
  # "both" also rewrites the plain http scheme form.
  build_forward_proxy_conf 18097 1 proxy.example.com both 'api.example.com' on "$T/ca.pem" \
    127.0.0.53 64m "$T/rewrite-both.conf" 1
  expect_line "$T/rewrite-both.conf" "        sub_filter 'http://api.example.com/' 'https://proxy.example.com:18097/http://api.example.com/';"
  # No entry domain: fall back to the root-relative prefix (browser-resolvable).
  build_forward_proxy_conf 18098 0 '' https 'api.example.com' off '' 1.1.1.1 64m \
    "$T/rewrite-relative.conf" 1
  expect_line "$T/rewrite-relative.conf" "        sub_filter 'https://api.example.com/' '/https://api.example.com/';"
  # Rewriting needs the module and concrete (non-wildcard) domains.
  fake_nginx '1.27.4'
  reject_build rewrite-no-module build_forward_proxy_conf 18106 0 '' https 'api.example.com' off '' \
    1.1.1.1 64m "$T/reject.conf" 1
  fake_nginx '1.27.4' 1
  reject_build rewrite-star-allow build_forward_proxy_conf 18106 0 '' https '*' off '' 1.1.1.1 64m \
    "$T/reject.conf" 1
  reject_build rewrite-wildcard-allow build_forward_proxy_conf 18106 0 '' https 'api.example.com,*.example.org' \
    off '' 1.1.1.1 64m "$T/reject.conf" 1
  [[ "$(nx_forward_rewrite_domains 'a.example.com, a.example.com,b.example.com')" == $'a.example.com\nb.example.com' ]] ||
    fail 'rewrite domain enumeration changed'
  [[ "$(nx_forward_rewrite_origin 1 proxy.example.com 443)" == 'https://proxy.example.com' ]] ||
    fail 'rewrite origin lost the default-port rule'
  [[ "$(nx_forward_rewrite_origin 0 proxy.example.com 33333)" == 'http://proxy.example.com:33333' ]] ||
    fail 'rewrite origin lost the explicit port'
  if nx_forward_rewrite_origin 0 '' 33333; then fail 'rewrite origin accepted an empty entry'; fi

  # ---- wizard: create, report, rebuild and lifecycle ----
  rm -f "$CONF_DIR"/*
  nx_forward_wizard <<< $'18095\nproxy.example.com\n1\napi.example.com\n1\n'"$T/ca.pem"$'\n1.1.1.1\n64m\ny\n' \
    > "$T/wizard.out" 2>&1 || { cat "$T/wizard.out" >&2; fail 'wizard did not create the helper'; }
  [[ -f "$CONF_DIR/00-nx-forward-proxy.conf" ]] || fail 'wizard wrote no config'
  helper="$CONF_DIR/00-nx-forward-proxy.conf"
  expect_line "$helper" '    listen 18095 ssl;'
  expect_line "$helper" '    server_name proxy.example.com;'
  expect_line "$helper" '# forward_allow=api.example.com'
  expect_line "$helper" "# forward_ca=$T/ca.pem"
  expect_line "$helper" '# forward_body_rewrite=1'
  expect_line "$helper" "        sub_filter 'https://api.example.com/' 'https://proxy.example.com:18095/https://api.example.com/';"
  nx_forward_status > "$T/status"
  for line in \
    '通用转发端口：已启用' \
    '监听端口：18095' \
    '入口协议：HTTPS（证书：proxy.example.com）；目标仅 https' \
    '目标允许：api.example.com' \
    "上游 TLS 校验：on（$T/ca.pem）" \
    'DNS resolver：1.1.1.1' \
    '请求体上限：64m' \
    '响应接口改写：开（返回的绝对接口地址改写为 https://proxy.example.com:18095/https://目标站点/…）' \
    "配置文件：$helper" \
    '访问示例：https://proxy.example.com:18095/https://example.com/' ; do
    grep -Fxq -- "$line" "$T/status" || fail "status line missing: $line"
  done
  # Blank answers keep every stored parameter (8 values + confirm).
  nx_forward_wizard <<< $'\n\n\n\n\n\n\n\ny\n' > "$T/rebuild.out" 2>&1 ||
    { cat "$T/rebuild.out" >&2; fail 'rebuild failed'; }
  expect_line "$helper" '# forward_body_rewrite=1'
  expect_line "$helper" '    listen 18095 ssl;'
  expect_line "$helper" "        sub_filter 'https://api.example.com/' 'https://proxy.example.com:18095/https://api.example.com/';"
  # Rewriting can be switched off again (rewrite prompt = 2).
  nx_forward_wizard <<< $'\n\n\n\n2\n\n\n\ny\n' > "$T/rewrite-off.out" 2>&1 ||
    { cat "$T/rewrite-off.out" >&2; fail 'rewrite-off rebuild failed'; }
  expect_line "$helper" '# forward_body_rewrite=0'
  expect_absent "$helper" 'sub_filter'

  # A configuration written by the removed host mode is reported, not hidden.
  cp "$helper" "$T/helper.saved"
  cat > "$helper" <<'LEGACY'
# managed_by=Nginx-X
# forward_mode=host
# forward_port=18099
# forward_tls=0
# forward_entry=
# forward_protocols=http
# forward_allow=site.example
# forward_verify=on
# forward_ca=
# forward_resolvers=1.1.1.1
# forward_body_limit=0
server { listen 18099 default_server; server_name _; location / { return 200; } }
LEGACY
  nx_forward_status > "$T/legacy-status" || fail 'legacy status failed'
  grep -q '旧版 Host 路由' "$T/legacy-status" || fail 'legacy host configuration was not reported'
  # Rebuilding it produces a prefix-mode configuration (prompt count unchanged).
  nx_forward_wizard <<< $'\n\n\n\n\n\n\n\ny\n' > "$T/legacy-rebuild.out" 2>&1 ||
    { cat "$T/legacy-rebuild.out" >&2; fail 'legacy rebuild failed'; }
  expect_absent "$helper" 'forward_mode'
  expect_absent "$helper" 'default_server'
  expect_line "$helper" '# forward_port=18099'
  expect_line "$helper" '# forward_protocols=https'
  expect_line "$helper" '    server_name _;'
  cp "$T/helper.saved" "$helper"

  # EOF at the first prompt is cancellation, never a publish.
  rc=0
  nx_forward_wizard < /dev/null > /dev/null 2>&1 || rc=$?
  [[ "$rc" == 10 ]] || fail "wizard EOF returned $rc"
  # Menu navigation returns on 0, on EOF and after an invalid choice.
  clear() { :; }
  nx_forward_menu <<< '0' > "$T/menu.out" 2>&1 || fail 'menu did not return'
  grep -q '通用转发端口（一个端口反代任意域名）' "$T/menu.out" || fail 'menu header missing'
  grep -q '监听端口：18095' "$T/menu.out" || fail 'menu did not show the live status'
  nx_forward_menu < /dev/null > "$T/menu.out" 2>&1 || fail 'menu EOF did not return'
  nx_forward_menu <<< $'9\n\n0' > "$T/menu.out" 2>&1 || fail 'menu rejected an invalid choice'
  grep -q '无效输入' "$T/menu.out" || fail 'menu accepted an invalid choice'
  nx_forward_disable || fail 'disable failed'
  [[ "$(nx_forward_state)" == disabled ]] || fail 'helper not disabled'
  nx_forward_status > "$T/status" || fail 'disabled status failed'
  grep -q '通用转发端口：已停用' "$T/status" || fail 'disabled status missing'
  nx_forward_enable || fail 'enable failed'
  [[ "$(nx_forward_state)" == enabled ]] || fail 'helper not re-enabled'
  nx_forward_delete <<< 'y' > "$T/delete.out" 2>&1 || fail 'delete failed'
  [[ "$(nx_forward_state)" == absent ]] || fail 'helper not deleted'
  nx_forward_status > "$T/status" || fail 'absent status failed'
  grep -Fxq '通用转发端口：未创建' "$T/status" || fail 'absent status missing'

  echo "PASS: $(basename "$entry") forward proxy render, policy, rewriting, validation and menus"
 )
done
echo 'ok: forward proxy regression'
