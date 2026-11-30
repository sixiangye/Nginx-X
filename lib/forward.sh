#!/usr/bin/env bash
# Nginx-X: generic forward proxy (one listener, arbitrary targets).
#
# A request whose path begins with /<scheme>://<host>[/path][?query] is proxied
# to that absolute URL, so
#   https://proxy.example:33333/https://a.example/x  ->  https://a.example/x
# and the same listener serves /https://b.example/ immediately as well.
#
# The listener is a managed helper, not a site: it has no per-domain identity,
# no access policy and no certificate of its own beyond the entry name, so it is
# excluded from the site list, the import scan and the derived access policy.
# Target hosts are resolved at request time, therefore the generated server
# always carries an explicit resolver.

nx_forward_conf_path() {
  printf '%s\n' "${CONF_DIR}/00-nx-forward-proxy.conf"
}

# enabled: active include; disabled: retained as .conf.bak; absent: never made.
nx_forward_state() {
  local path
  path="$(nx_forward_conf_path)"
  if [[ -f "$path" && ! -L "$path" ]]; then printf 'enabled\n'; return 0; fi
  if [[ -f "${path}.bak" && ! -L "${path}.bak" ]]; then printf 'disabled\n'; return 0; fi
  printf 'absent\n'
}

# Parameters live in the generated file so status and rebuilds never guess.
# A missing key is an empty value; only an unreadable/corrupt file fails.
nx_forward_meta() {
  local file="$1" key="$2" value
  [[ -f "$file" ]] || return 1
  value="$(conf_meta_get "$file" "$key")" || return 1
  printf '%s\n' "$value"
}

# Nginx resolver addresses are IP literals with an optional port. IPv6 needs
# brackets so "::1" is never read as "host:port". Output is normalized.
nx_forward_resolvers_normalize() {
  python3 - "$1" <<'PYNXFORWARDRESOLVER'
import ipaddress, sys
tokens = sys.argv[1].split()
if not 1 <= len(tokens) <= 4:
    sys.exit('resolver count must be between 1 and 4')
result = []
for token in tokens:
    address, port = token, ''
    if token.startswith('['):
        end = token.find(']')
        if end < 0:
            sys.exit('invalid resolver: ' + token)
        rest = token[end + 1:]
        if rest and not rest.startswith(':'):
            sys.exit('invalid resolver: ' + token)
        address, port = token[1:end], rest[1:]
    elif token.count(':') == 1:
        address, port = token.split(':')
    if port and not (port.isdigit() and 1 <= int(port) <= 65535):
        sys.exit('invalid resolver port: ' + token)
    if '%' in address:
        # Scoped/link-local addresses are not usable by the Nginx resolver.
        sys.exit('unsupported scoped resolver: ' + token)
    try:
        parsed = ipaddress.ip_address(address)
    except ValueError:
        sys.exit('invalid resolver address: ' + token)
    text = '[' + str(parsed) + ']' if parsed.version == 6 else str(parsed)
    if port:
        text += ':' + str(int(port))
    if text not in result:
        result.append(text)
print(' '.join(result))
PYNXFORWARDRESOLVER
}

# System default, filtered through the same validator (scoped/link-local or
# stub entries we cannot use are skipped instead of poisoning the list).
nx_forward_default_resolvers() {
  local file="${NX_FORWARD_RESOLV_CONF:-/etc/resolv.conf}" candidate normalized
  local -a valid=()
  [[ -f "$file" && ! -L "$file" && -r "$file" ]] || return 1
  while IFS= read -r candidate; do
    [[ -n "$candidate" ]] || continue
    normalized="$(nx_forward_resolvers_normalize "$candidate" 2>/dev/null)" || continue
    valid+=("$normalized")
    (( ${#valid[@]} < 4 )) || break
  done < <(awk '$1 == "nameserver" && NF >= 2 { print $2 }' "$file")
  (( ${#valid[@]} )) || return 1
  local IFS=' '
  printf '%s\n' "${valid[*]}"
}

# Comma separated target hosts -> Nginx regex alternation.
# "*.suffix" matches the suffix itself and every subdomain. A literal dot is
# written as [.] so no backslash escaping is needed inside a quoted argument.
nx_forward_allow_regex() {
  local spec="$1" entry base normalized result=""
  local -a entries=()
  [[ -n "$spec" ]] || { error "目标允许列表不能为空。" >&2; return 1; }
  IFS=',' read -r -a entries <<< "$spec"
  for entry in "${entries[@]}"; do
    normalized="$(trim_spaces "$entry")"
    [[ -n "$normalized" ]] || continue
    if [[ "$normalized" == '*.'* ]]; then
      base="${normalized#\*.}"
      valid_domain "$base" || { error "目标允许列表格式不合法：${normalized}" >&2; return 1; }
      result="${result:+$result|}(?:[A-Za-z0-9-]+[.])*${base//./[.]}"
    else
      [[ "$normalized" != '*' ]] || { error "通配符只能写成 *.example.com。" >&2; return 1; }
      valid_domain "$normalized" || { error "目标允许列表格式不合法：${normalized}" >&2; return 1; }
      result="${result:+$result|}${normalized//./[.]}"
    fi
  done
  [[ -n "$result" ]] || { error "目标允许列表不能为空。" >&2; return 1; }
  printf '%s\n' "$result"
}

# Request-time policy: the evaluated target must match this Nginx regex.
# "*" means any host; otherwise the allow list is embedded in the pattern.
nx_forward_policy_regex() {
  local protocols="$1" allow_list="$2" scheme authority
  case "$protocols" in
    https) scheme='https' ;;
    both) scheme='https?' ;;
    *) error "目标协议策略必须为 https 或 both。" >&2; return 1 ;;
  esac
  if [[ -z "$allow_list" || "$allow_list" == '*' ]]; then
    authority='[^/?#[:space:]]+'
  else
    authority="$(nx_forward_allow_regex "$allow_list")" || return 1
    authority="(?:${authority})(?::[0-9]+)?"
  fi
  printf '^%s://%s$\n' "$scheme" "$authority"
}

# Human readable example for the configured parameters.
nx_forward_example_url() {
  local tls_enabled="$1" entry="$2" listen_port="$3" scheme="http" authority
  if [[ "$tls_enabled" == 1 ]]; then scheme="https"; fi
  authority="${entry:-<本机IP或域名>}"
  if [[ "${scheme}:${listen_port}" != "https:443" && "${scheme}:${listen_port}" != "http:80" ]]; then
    authority="${authority}:${listen_port}"
  fi
  printf '%s://%s/https://example.com/\n' "$scheme" "$authority"
}

# Render the listener. Every interpolated value is validated here because this
# is the only place that writes Nginx syntax; callers must not bypass it.
#
# Usage: build_forward_proxy_conf PORT TLS ENTRY PROTOCOLS ALLOW VERIFY CA RESOLVERS LIMIT OUT
#   TLS      1 = https listener using ENTRY certificate, 0 = plain http
#   ENTRY    entry name (certificate + server_name); "_" when empty
#   ALLOW    "*" or comma separated target hosts
#   VERIFY   on|off upstream TLS verification for https targets
#   CA       PEM bundle used when VERIFY is on (validated by the shared policy)
build_forward_proxy_conf() {
  local listen_port="$1" tls_enabled="$2" entry="$3" protocols="$4" allow_list="$5"
  local tls_verify="$6" tls_ca="$7" resolvers="$8" body_limit="$9" out="${10}"
  local policy http2_syntax listen_flags="" tls_block="" verify_block=""
  local tls_result entry_name

  valid_port "$listen_port" || { error "监听端口不合法：${listen_port}" >&2; return 1; }
  [[ "$tls_enabled" == 0 || "$tls_enabled" == 1 ]] || { error "HTTPS 开关不合法：${tls_enabled}" >&2; return 1; }
  [[ -n "$tls_verify" ]] || tls_verify=on
  [[ -n "$body_limit" ]] || body_limit=64m
  [[ "$body_limit" =~ ^[1-9][0-9]{0,4}[kKmMgG]?$ ]] || { error "请求体上限不合法：${body_limit}" >&2; return 1; }
  if [[ -z "$allow_list" ]]; then allow_list='*'; fi
  policy="$(nx_forward_policy_regex "$protocols" "$allow_list")" || return 1
  resolvers="$(nx_forward_resolvers_normalize "$resolvers")" || {
    error "DNS resolver 地址不合法（需要 IP，可带端口；最多 4 个）。" >&2; return 1
  }

  # Upstream verification is shared with the external proxy policy: never
  # downgrade silently to "off" when a CA is missing or invalid.
  tls_result="$(nx_external_tls_policy "https://forward.invalid" "" "" "$tls_verify" "$tls_ca")" || return 1
  IFS='|' read -r tls_verify tls_ca <<< "$tls_result"

  entry_name="${entry:-_}"
  if [[ "$tls_enabled" == 1 ]]; then
    valid_server_name_input "$entry" || { error "入口域名不合法：${entry}" >&2; return 1; }
    [[ -f "${SSL_DIR}/${entry}/fullchain.pem" && -r "${SSL_DIR}/${entry}/fullchain.pem" &&
       -f "${SSL_DIR}/${entry}/privkey.pem" && -r "${SSL_DIR}/${entry}/privkey.pem" ]] || {
      error "缺少 ${entry} 的证书：${SSL_DIR}/${entry}/fullchain.pem 或 privkey.pem" >&2
      return 1
    }
    http2_syntax="$(nginx_http2_syntax)"
    if [[ "$http2_syntax" == directive ]]; then
      listen_flags="ssl"
      tls_block="    http2 on;
    ssl_certificate     ${SSL_DIR}/${entry}/fullchain.pem;
    ssl_certificate_key ${SSL_DIR}/${entry}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;"
    else
      listen_flags="ssl http2"
      tls_block="    ssl_certificate     ${SSL_DIR}/${entry}/fullchain.pem;
    ssl_certificate_key ${SSL_DIR}/${entry}/privkey.pem;
    ssl_protocols TLSv1.2 TLSv1.3;"
    fi
  fi

  if [[ "$tls_verify" == on ]]; then
    verify_block="        proxy_ssl_verify on;
        proxy_ssl_trusted_certificate ${tls_ca};
        proxy_ssl_verify_depth 5;"
  else
    verify_block="        # WARNING: upstream certificate verification explicitly disabled.
        proxy_ssl_verify off;"
  fi

  cat > "$out" <<EOF
# managed_by=Nginx-X
# nx_forward_proxy=1
# forward_port=${listen_port}
# forward_tls=${tls_enabled}
# forward_entry=${entry}
# forward_protocols=${protocols}
# forward_allow=${allow_list}
# forward_verify=${tls_verify}
# forward_ca=${tls_ca}
# forward_resolvers=${resolvers}
# forward_body_limit=${body_limit}

# Generic forward proxy: /<scheme>://<target-host>[/path] is parsed per request
# and proxied, so one listener serves any number of target sites.
#
# The target is assembled by map variables on purpose: "if"/rewrite captures are
# escaped again for requests that already carry percent-encoding, which would
# double-encode the forwarded path, while map values keep the raw request bytes.
map \$request_uri \$nx_forward_target {
    default "";
    "~*^/(https?://[^/?#[:space:]]+)(/[^#[:space:]]*)\$" \$1\$2;
    "~*^/(https?://[^/?#[:space:]]+)([?][^#[:space:]]*)\$" \$1/\$2;
    "~*^/(https?://[^/?#[:space:]]+)\$" \$1/;
}
map \$request_uri \$nx_forward_origin {
    default "";
    "~*^/(https?://[^/?#[:space:]]+)(?:[^#[:space:]]*)\$" \$1;
}
map \$request_uri \$nx_forward_scheme {
    default "";
    "~*^/(https?)://[^/?#[:space:]]+[^#[:space:]]*\$" \$1;
}

server {
    listen ${listen_port}${listen_flags:+ ${listen_flags}};
$(nginx_listen_ipv6_line "$listen_port" "$listen_flags")
    server_name ${entry_name};
${tls_block}

    # Target hosts are resolved per request; a variable proxy_pass needs this.
    resolver ${resolvers} valid=60s;
    resolver_timeout 10s;

    client_max_body_size ${body_limit};

    location / {
        if (\$nx_forward_target = "") {
            return 400 "Nginx-X forward proxy: expected /https://host/path, for example /https://example.com/";
        }
        if (\$nx_forward_origin !~* "${policy}") {
            return 403 "Nginx-X forward proxy: target not allowed by the configured policy";
        }

        proxy_pass \$nx_forward_target;
        proxy_http_version 1.1;
        proxy_set_header Host \$proxy_host;
        proxy_set_header X-Real-IP \$remote_addr;
        proxy_set_header X-Forwarded-For \$proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto \$nx_forward_scheme;
        proxy_set_header X-Forwarded-Host \$proxy_host;
        proxy_set_header Upgrade \$http_upgrade;
        proxy_set_header Connection \$connection_upgrade;

        # Keep redirects that point at the target inside this listener.
        proxy_redirect \$nx_forward_origin /\$nx_forward_origin;

        proxy_ssl_server_name on;
${verify_block}

        proxy_connect_timeout 10s;
        proxy_read_timeout 3600s;
        proxy_send_timeout 3600s;
    }
}
EOF
}

# Publish exactly one helper file inside the transaction. The callback also
# drops a disabled copy so a rebuild never leaves two listener definitions.
nx_forward_write_files() {
  local tmp="$1" target="$2" old="${3:-}"
  nx_write_conf "$tmp" "$target" "$old" || return 1
  if [[ -f "${target}.bak" && ! -L "${target}.bak" ]]; then
    ${SUDO} rm -f "${target}.bak" || return 1
  fi
  return 0
}

nx_forward_remove_files() {
  local path="$1" victim
  for victim in "$path" "${path}.bak"; do
    [[ -e "$victim" || -L "$victim" ]] || continue
    nx_remove_conf "$victim" || return 1
  done
  return 0
}

nx_forward_status() {
  local path state status port tls entry protocols allow_list tls_verify tls_ca resolvers
  local body_limit protocol_text allow_text verify_text
  path="$(nx_forward_conf_path)"
  state="$(nx_forward_state)"
  case "$state" in
    enabled) status="已启用" ;;
    disabled) status="已停用（.conf.bak）"; path="${path}.bak" ;;
    *) printf '通用转发端口：未创建\n'; return 0 ;;
  esac
  port="$(nx_forward_meta "$path" forward_port)" || return 1
  tls="$(nx_forward_meta "$path" forward_tls)" || return 1
  entry="$(nx_forward_meta "$path" forward_entry)" || return 1
  protocols="$(nx_forward_meta "$path" forward_protocols)" || return 1
  allow_list="$(nx_forward_meta "$path" forward_allow)" || return 1
  tls_verify="$(nx_forward_meta "$path" forward_verify)" || return 1
  tls_ca="$(nx_forward_meta "$path" forward_ca)" || return 1
  resolvers="$(nx_forward_meta "$path" forward_resolvers)" || return 1
  body_limit="$(nx_forward_meta "$path" forward_body_limit)" || return 1

  if [[ "$tls" == 1 ]]; then
    protocol_text="HTTPS（证书：${entry}）"
  else
    protocol_text="HTTP（未启用 HTTPS）"
  fi
  case "$protocols" in
    both) protocol_text="${protocol_text}；目标 http + https" ;;
    *) protocol_text="${protocol_text}；目标仅 https" ;;
  esac
  if [[ -z "$allow_list" || "$allow_list" == '*' ]]; then
    allow_text="任意目标（开放代理，请用防火墙/鉴权限制来源）"
  else
    allow_text="$allow_list"
  fi
  if [[ "$tls_verify" == on ]]; then verify_text="on（${tls_ca}）"; else verify_text="off（不校验，存在风险）"; fi

  printf '通用转发端口：%s\n' "$status"
  printf '监听端口：%s\n' "${port:-未知}"
  printf '入口协议：%s\n' "$protocol_text"
  printf '目标允许：%s\n' "$allow_text"
  printf '上游 TLS 校验：%s\n' "$verify_text"
  printf 'DNS resolver：%s\n' "${resolvers:-未知}"
  printf '请求体上限：%s\n' "${body_limit:-未知}"
  printf '配置文件：%s\n' "$path"
  printf '访问示例：%s\n' "$(nx_forward_example_url "$tls" "$entry" "$port")"
}

nx_forward_enable() {
  local path
  path="$(nx_forward_conf_path)"
  [[ -f "${path}.bak" && ! -L "${path}.bak" ]] || { error "没有可启用的通用转发端口配置。"; return 1; }
  [[ ! -e "$path" && ! -L "$path" ]] || { error "启用目标已存在：${path}"; return 1; }
  nx_transaction nx_move_conf "${path}.bak" "$path" || return 1
  info "已启用通用转发端口配置。"
}

nx_forward_disable() {
  local path
  path="$(nx_forward_conf_path)"
  [[ -f "$path" && ! -L "$path" ]] || { error "通用转发端口配置当前未启用。"; return 1; }
  [[ ! -e "${path}.bak" && ! -L "${path}.bak" ]] || { error "停用目标已存在：${path}.bak"; return 1; }
  nx_transaction nx_move_conf "$path" "${path}.bak" || return 1
  info "已停用通用转发端口配置。"
}

nx_forward_delete() {
  local path
  path="$(nx_forward_conf_path)"
  [[ -e "$path" || -L "$path" || -e "${path}.bak" || -L "${path}.bak" ]] || {
    warn "没有可删除的通用转发端口配置。"; return 0
  }
  confirm "确认删除通用转发端口配置（包含停用副本）？" || return 0
  nx_transaction nx_forward_remove_files "$path" || return 1
  info "已删除通用转发端口配置。"
}

# Interactive create/rebuild. Blank answers keep the values of the existing
# file so a rebuild only needs the parameters the operator wants to change.
nx_forward_wizard() {
  local path meta_path state old="" tmp_input input
  local current_port="" current_entry="" current_protocols=""
  local current_allow="" current_verify="on" current_ca="" current_resolvers=""
  local current_limit="" default_resolvers=""
  local port tls=0 entry protocols allow_list tls_verify tls_ca resolvers body_limit

  require_nginx_installed || return 1
  path="$(nx_forward_conf_path)"
  state="$(nx_forward_state)"
  meta_path="$path"
  if [[ "$state" == disabled ]]; then meta_path="${path}.bak"; fi

  if [[ -f "$meta_path" ]]; then
    current_port="$(nx_forward_meta "$meta_path" forward_port)" || return 1
    current_entry="$(nx_forward_meta "$meta_path" forward_entry)" || return 1
    current_protocols="$(nx_forward_meta "$meta_path" forward_protocols)" || return 1
    current_allow="$(nx_forward_meta "$meta_path" forward_allow)" || return 1
    current_verify="$(nx_forward_meta "$meta_path" forward_verify)" || return 1
    current_ca="$(nx_forward_meta "$meta_path" forward_ca)" || return 1
    current_resolvers="$(nx_forward_meta "$meta_path" forward_resolvers)" || return 1
    current_limit="$(nx_forward_meta "$meta_path" forward_body_limit)" || return 1
    [[ -n "$current_verify" ]] || current_verify=on
  fi

  echo "通用转发端口：单个端口按 /<协议>://<目标域名>[/路径] 转发到任意目标站点。"
  echo "例如 https://proxy.example:33333/https://a.example/x 会转发到 https://a.example/x。"
  if [[ "$state" != absent ]]; then
    warn "已存在配置：${meta_path}（重建会覆盖当前参数）"
  fi
  echo

  read -rp "监听端口${current_port:+（回车保留 ${current_port}）}: " input || return 10
  port="${input:-${current_port:-33333}}"
  valid_port "$port" || { error "监听端口不合法。请输入 1-65535 之间的数字。"; return 1; }

  read -rp "入口域名/证书域名（- 表示仅 HTTP${current_entry:+；回车保留 ${current_entry}}）: " input || return 10
  entry="${input:-$current_entry}"
  if [[ "$entry" == "-" ]]; then
    entry=""
    tls=0
  elif [[ -z "$entry" ]]; then
    tls=0
  else
    if ! valid_server_name_input "$entry"; then
      error "入口域名不合法。请输入可解析域名或 IPv4 地址，或输入 - 只用 HTTP。"
      return 1
    fi
    tls=1
    if [[ ! -f "${SSL_DIR}/${entry}/fullchain.pem" || ! -f "${SSL_DIR}/${entry}/privkey.pem" ]]; then
      warn "未找到 ${entry} 的证书：${SSL_DIR}/${entry}/"
      if valid_domain "$entry" && confirm "是否现在申请证书（ACME）？"; then
        if ! ensure_cert_for_domain_interactive "$entry"; then
          warn "证书申请未完成；将先以 HTTP 创建，证书就绪后重新运行本向导即可启用 HTTPS。"
          tls=0
        fi
      else
        warn "将先以 HTTP 创建；证书就绪后重新运行本向导即可启用 HTTPS。"
        tls=0
      fi
    fi
  fi

  read -rp "目标协议：1) 仅 https（默认） 2) http 和 https${current_protocols:+；回车保留 ${current_protocols}}: " input || return 10
  case "${input:-}" in
    '') protocols="${current_protocols:-https}" ;;
    1|https) protocols=https ;;
    2|both) protocols=both ;;
    *) error "无效的目标协议选择。"; return 1 ;;
  esac
  [[ "$protocols" == https || "$protocols" == both ]] || { error "无效的目标协议选择。"; return 1; }

  echo "目标允许列表：留空表示允许任意目标（等于开放代理）。"
  read -rp "允许的目标域名（逗号分隔，支持 *.example.com${current_allow:+；回车保留 ${current_allow}}）: " input || return 10
  allow_list="${input:-${current_allow:-*}}"
  [[ -n "$allow_list" ]] || allow_list='*'
  if [[ "$allow_list" == '*' ]]; then
    warn "开放代理：任何能访问本端口的人都可以借它访问任意外部站点。"
    confirm "确认允许转发到任意目标？" || { info "已取消。"; return 0; }
  else
    nx_forward_allow_regex "$allow_list" >/dev/null || return 1
  fi

  printf '上游 TLS 校验：on 使用系统 CA，输入 CA PEM 绝对路径使用私有 CA，off 明确关闭（风险）。当前：%s%s\n' \
    "$current_verify" "${current_ca:+ ${current_ca}}"
  read -rp "上游 TLS 校验（回车保留当前）: " input || return 10
  case "$input" in
    '') tls_verify="$current_verify"; tls_ca="$current_ca" ;;
    on|ON) tls_verify=on; tls_ca="" ;;
    off|OFF) tls_verify=off; tls_ca="" ;;
    /*) tls_verify=on; tls_ca="$input" ;;
    *) error "无效的上游 TLS 选择。"; return 1 ;;
  esac

  if [[ -z "$current_resolvers" ]]; then
    default_resolvers="$(nx_forward_default_resolvers 2>/dev/null)" || default_resolvers=""
  else
    default_resolvers="$current_resolvers"
  fi
  read -rp "DNS resolver（空格分隔的 DNS IP，回车=${default_resolvers:-必须填写}）: " input || return 10
  resolvers="${input:-$default_resolvers}"
  if [[ -z "$resolvers" ]]; then
    error "必须提供至少一个 DNS resolver，否则无法解析任意目标域名（可用 223.5.5.5 或 1.1.1.1）。"
    return 1
  fi
  resolvers="$(nx_forward_resolvers_normalize "$resolvers")" || {
    error "DNS resolver 地址不合法（需要 IP，可带端口；最多 4 个）。"
    return 1
  }

  read -rp "最大请求体（默认 ${current_limit:-64m}）: " input || return 10
  body_limit="${input:-${current_limit:-64m}}"
  [[ "$body_limit" =~ ^[1-9][0-9]{0,4}[kKmMgG]?$ ]] || {
    error "请求体上限不合法（例如 64m、10m、1g）。"
    return 1
  }

  if [[ "$tls" == 0 ]] && port_has_ssl_listener "$port"; then
    warn "端口 ${port} 已被其他站点以 HTTPS 监听；同一端口混用 HTTP/HTTPS 会导致 nginx -t 失败。"
    confirm "仍然继续？" || { info "已取消。"; return 0; }
  fi
  if is_port_used_os "$port"; then
    warn "监听端口 ${port} 当前已被其它进程占用；重载可能失败，请确认端口可用。"
  fi

  echo
  echo "================ 配置摘要 ================"
  if [[ "$tls" == 1 ]]; then
    printf '入口：HTTPS（证书 %s）\n' "$entry"
  else
    printf '入口：HTTP%s\n' "${entry:+（server_name ${entry}）}"
  fi
  printf '监听端口：%s\n' "$port"
  printf '目标协议：%s\n' "$([[ "$protocols" == both ]] && echo 'http + https' || echo '仅 https')"
  printf '目标允许：%s\n' "$([[ "$allow_list" == '*' ]] && echo '任意目标（开放代理）' || echo "$allow_list")"
  printf '上游 TLS 校验：%s%s\n' "$tls_verify" "${tls_ca:+ ${tls_ca}}"
  printf 'DNS resolver：%s\n' "$resolvers"
  printf '请求体上限：%s\n' "$body_limit"
  printf '访问示例：%s\n' "$(nx_forward_example_url "$tls" "$entry" "$port")"
  echo "========================================="
  confirm "确认写入并校验重载 Nginx？" || { info "已取消。"; return 0; }

  tmp_input="$(mktemp /tmp/nginxx-forward-XXXXXX)" || return 1
  trap 'rm -f "${tmp_input:-}"' RETURN
  if ! build_forward_proxy_conf "$port" "$tls" "$entry" "$protocols" "$allow_list" \
      "$tls_verify" "$tls_ca" "$resolvers" "$body_limit" "$tmp_input"; then
    rm -f "$tmp_input"
    return 1
  fi
  if [[ -f "$path" ]]; then old="$path"; fi
  if nx_transaction nx_forward_write_files "$tmp_input" "$path" "$old"; then
    info "通用转发端口已生效：${path}"
  else
    rm -f "$tmp_input"
    error "通用转发端口配置未生效；已回滚。"
    return 1
  fi
  rm -f "$tmp_input"
  info "访问示例：$(nx_forward_example_url "$tls" "$entry" "$port")"
}

nx_forward_menu() {
  local choice
  while true; do
    clear
    echo "========== 通用转发端口（一个端口反代任意域名） =========="
    nx_forward_status || warn "无法读取当前通用转发端口状态。"
    echo
    echo "1) 创建/重建（向导）"
    echo "2) 启用"
    echo "3) 停用"
    echo "4) 编辑配置"
    echo "5) 删除"
    echo "0) 返回上级"
    echo "=========================================================="
    read -rp "请选择（0-5）: " choice || return 0
    case "$choice" in
      1) run_menu_action_paused nx_forward_wizard ;;
      2) run_menu_action nx_forward_enable; pause ;;
      3) run_menu_action nx_forward_disable; pause ;;
      4)
        case "$(nx_forward_state)" in
          enabled) run_menu_action edit_conf_manual "$(basename "$(nx_forward_conf_path)")"; pause ;;
          disabled) run_menu_action edit_conf_manual "$(basename "$(nx_forward_conf_path)").bak"; pause ;;
          *) warn "还没有通用转发端口配置。"; pause ;;
        esac
        ;;
      5) run_menu_action nx_forward_delete; pause ;;
      0) return 0 ;;
      *) warn "无效输入。请输入 0-5 之间的菜单编号。"; pause ;;
    esac
  done
}
