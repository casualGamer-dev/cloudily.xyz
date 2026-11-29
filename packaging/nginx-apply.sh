#!/bin/sh
# cloudily agent: root helper that adds or removes the Accelerator include in an nginx server block.
# Started by cloudily-nginx.path when the (unprivileged) agent drops /var/lib/cloudily/nginx/request after a signed command from the dashboard.
#
# The agent can only choose  action (apply|remove), key, domain. All three are validated here, the config text is written by this script, and the
# backend address comes from root-owned /etc/cloudily/agent.env, so a compromised agent cannot make root write anything else.
# Every change is tested with `nginx -t` and undone if the test fails. The result goes to /var/lib/cloudily/nginx/result for the dashboard.
#
# Always exits 0.

D=/var/lib/cloudily/nginx
REQ=$D/request
RES=$D/result
NGX=/etc/nginx
SNIPS=$NGX/snippets
[ -f "$REQ" ] && [ ! -L "$REQ" ] || exit 0

action= key= domain=
while IFS='=' read -r k v; do
  case $k in action) action=$v ;; key) key=$v ;; domain) domain=$v ;; esac
done <<EOF
$(head -c 1024 "$REQ")
EOF
rm -f "$REQ"

T=$(mktemp -d /run/cloudily-nginx.XXXXXX 2>/dev/null) || exit 0     # root-only scratch space: backups never sit where the agent can write
trap 'rm -rf "$T"' EXIT

esc() { printf '%s' "$1" | tr -d '"\\' | tr '\n\r\t' '   ' | cut -c1-"${2:-200}"; }   # whatever the agent sent never breaks the JSON
finish() {   # ok(true|false) detail
  d=$(esc "$2")
  rm -f "$RES"                                                       # O_EXCL below: a symlink planted at this name cannot redirect root's write
  ( set -C; printf '{"action":"%s","key":"%s","domain":"%s","ok":%s,"detail":"%s","ts":%s}\n' "$(esc "$action" 20)" "$(esc "$key" 64)" "$(esc "$domain" 253)" "$1" "$d" "$(date +%s)" > "$RES" ) 2>/dev/null \
    && chown -h cloudily "$RES" 2>/dev/null
  exit 0
}

# ---- validate what the agent asked for
case $action in apply|remove) ;; *) action=bad; finish false "unknown action" ;; esac
case $key in ''|*[!A-Za-z0-9_-]*) key=bad; finish false "invalid site key" ;; esac
[ ${#key} -ge 6 ] && [ ${#key} -le 64 ] || { key=bad; finish false "invalid site key"; }
case $domain in ''|*[!a-z0-9.-]*|.*|-*|*.|*..*) domain=bad; finish false "invalid domain" ;; esac
case $domain in *.*) ;; *) domain=bad; finish false "invalid domain" ;; esac
[ ${#domain} -le 253 ] || { domain=bad; finish false "invalid domain"; }

api=$(sed -n 's/^CLOUDILY_BACKEND=//p' /etc/cloudily/agent.env 2>/dev/null | tail -n 1 | sed 's#/*$##')
case $api in http://*|https://*) ;; *) finish false "no backend address in /etc/cloudily/agent.env" ;; esac
case $api in *[!A-Za-z0-9.:/_-]*) finish false "unusable backend address" ;; esac

NGINX=$(command -v nginx 2>/dev/null)
for p in /usr/sbin/nginx /usr/local/sbin/nginx /usr/local/nginx/sbin/nginx; do [ -z "$NGINX" ] && [ -x "$p" ] && NGINX=$p; done
[ -n "$NGINX" ] || finish false "nginx is not installed"
[ -d "$NGX" ] || finish false "$NGX not found (only the standard layout is supported)"

if [ "$action" = apply ] && ! "$NGINX" -V 2>&1 | grep -q -- '--with-http_sub_module'; then
  finish false "this nginx was built without sub_filter (ngx_http_sub_module), which the Accelerator needs. Debian/Ubuntu: install nginx-full or nginx-extras instead of nginx-light, or use the two-step script tag"
fi
snip=$SNIPS/cloudily-cdn-$key.conf
inc="include snippets/cloudily-cdn-$key.conf;"
: > "$T/changed"

# ---- the server blocks that name this domain (real paths, so a symlink from sites-enabled is edited in place and stays a symlink)
files=$(grep -RlF -- "$domain" "$NGX" 2>/dev/null | while read -r f; do readlink -f "$f"; done | sort -u | grep -v "^$snip\$")

add_include() {   # file: print the file with the include after each server_name line that lists the domain
  awk -v inc="    $inc" -v d="$domain" '
    { print }
    { l = $0; sub(/#.*/, "", l); n = split(l, t, /[ \t;]+/); s = (t[1] == "") ? 2 : 1; ok = 0
      if (t[s] == "server_name") for (i = s + 1; i <= n; i++) if (t[i] == d) ok = 1
      if (ok) print inc }' "$1"
}

restore() {   # put every changed file back, drop the snippet
  while read -r f; do cat "$T/bak.$(printf '%s' "$f" | cksum | cut -d' ' -f1)" > "$f"; done < "$T/changed"
  [ "$action" = apply ] && rm -f "$snip"
}

backup() { cp -p "$1" "$T/bak.$(printf '%s' "$1" | cksum | cut -d' ' -f1)" && echo "$1" >> "$T/changed"; }

if [ "$action" = apply ]; then
  [ -n "$files" ] || finish false "no nginx server block lists $domain as a server_name"
  mkdir -p "$SNIPS"
  cat > "$snip" <<SNIP_EOF
# managed by cloudily (Accelerator for $domain). Remove it from the dashboard, or delete this file and the include line that names it.
proxy_set_header Accept-Encoding "";          # sub_filter cannot rewrite a gzipped upstream response
sub_filter_types text/html;
sub_filter '</head>' '<script async src="$api/cdn/w.js" data-site="$key"></script></head>';
sub_filter_once on;

location = /cdn-sw.js {
    default_type application/javascript;
    add_header Cache-Control "no-cache";
    return 200 'importScripts("$api/cdn/sw.js");';
}
SNIP_EOF
  n=0
  for f in $files; do
    grep -qF -- "$inc" "$f" && continue                             # already installed in this file
    add_include "$f" > "$T/new" 2>/dev/null
    cmp -s "$f" "$T/new" && continue                                # no matching server_name line here
    backup "$f" && cat "$T/new" > "$f" && n=$((n + 1))
  done
  if [ "$n" = 0 ] && ! grep -RqF -- "$inc" "$NGX" 2>/dev/null; then
    rm -f "$snip"; finish false "found $domain in the config, but not on a server_name line"
  fi
else
  rm -f "$snip.gone"
  for f in $(grep -RlF -- "$inc" "$NGX" 2>/dev/null | while read -r f; do readlink -f "$f"; done | sort -u); do
    backup "$f" && grep -vF -- "$inc" "$f" > "$T/new" && cat "$T/new" > "$f"
  done
  mv "$snip" "$snip.gone" 2>/dev/null
fi

if ! out=$("$NGINX" -t 2>&1); then
  restore; [ "$action" = remove ] && mv "$snip.gone" "$snip" 2>/dev/null
  finish false "nginx -t failed, nothing was changed: $(printf '%s' "$out" | grep -i -m1 'emerg\|error' )"
fi
if ! out=$("$NGINX" -s reload 2>&1); then
  restore; [ "$action" = remove ] && mv "$snip.gone" "$snip" 2>/dev/null
  "$NGINX" -s reload >/dev/null 2>&1
  finish false "reload failed, the change was undone: $out"
fi
rm -f "$snip.gone"
[ "$action" = apply ] && finish true "installed and nginx reloaded" || finish true "removed and nginx reloaded"
