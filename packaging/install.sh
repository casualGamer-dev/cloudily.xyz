#!/bin/sh
# cloudily agent installer (Linux, x86_64 or aarch64). One static binary, no runtime, no dependencies.
#
#   curl -fsSL __BACKEND__/install.sh | sudo sh -s -- --token <enrollment token from the dashboard>
#
# Options:
#   --token T       one-time enrollment token (needed the first time only; re-running upgrades in place)
#   --name NAME     node name in the dashboard (default: this machine's hostname)
#   --backend URL   platform URL (default: where this script came from)
#   --no-systemd    install and enroll, but do not create or start a service
#   --no-start      create the service but do not start it
#   --no-verify-signature  skip the release signature check (only for hosts whose OpenSSL is older than 3.0; the checksum is still verified)
#   --uninstall     stop and remove the agent and its firewall table (keeps the enrollment; add --purge to delete that too)
#
# The agent only makes outbound connections: it opens no listening port. It starts in dry-run mode: nothing is blocked until
# you turn enforcement on in the dashboard.
set -eu

BACKEND="${CLOUDILY_BACKEND:-__BACKEND__}"
DL_BASE="${CLOUDILY_DOWNLOAD_URL:-__DOWNLOAD__}"
SIGNING_PUBKEY="${CLOUDILY_SIGNING_PUBKEY:-}"   # path to an ed25519 public key (PEM); default: the release key this platform embeds below. SHA256SUMS must carry a valid signature.
BIN=/usr/local/bin/cloudily-agent
HOME_DIR=/var/lib/cloudily
ETC_DIR=/etc/cloudily
UNIT=/etc/systemd/system/cloudily-agent.service
SVC_USER=cloudily

TOKEN="" NAME="" NO_SYSTEMD=0 NO_START=0 UNINSTALL=0 PURGE=0 NO_VERIFY=0
while [ $# -gt 0 ]; do
  case "$1" in
    --token) TOKEN="$2"; shift 2 ;;
    --name) NAME="$2"; shift 2 ;;
    --backend) BACKEND="$2"; shift 2 ;;
    --no-systemd) NO_SYSTEMD=1; shift ;;
    --no-start) NO_START=1; shift ;;
    --no-verify-signature) NO_VERIFY=1; shift ;;
    --uninstall) UNINSTALL=1; shift ;;
    --purge) PURGE=1; shift ;;
    -h|--help) sed -n '2,18p' "$0" 2>/dev/null || true; exit 0 ;;
    *) echo "unknown option: $1" >&2; exit 2 ;;
  esac
done

say() { printf '%s\n' "$*"; }
die() { printf 'error: %s\n' "$*" >&2; exit 1; }

[ "$(uname -s)" = "Linux" ] || die "the agent runs on Linux only"
[ "$(id -u)" = "0" ] || die "run as root: curl -fsSL $BACKEND/install.sh | sudo sh -s -- --token <token>"
case "$BACKEND$DL_BASE" in *__BACKEND_""_*|*__DOWNLOAD_""_*) die "this is the template: fetch the script from your platform ($BACKEND/install.sh)" ;; esac

have_systemd() { [ "$NO_SYSTEMD" = "0" ] && command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; }

# ---------------------------------------------------------------- uninstall
if [ "$UNINSTALL" = "1" ]; then
  if command -v systemctl >/dev/null 2>&1 && [ -f "$UNIT" ]; then
    systemctl disable --now cloudily-agent >/dev/null 2>&1 || true
    systemctl disable --now cloudily-nginx.path >/dev/null 2>&1 || true
    rm -f "$UNIT" "$(dirname "$UNIT")/cloudily-nginx.service" "$(dirname "$UNIT")/cloudily-nginx.path"; systemctl daemon-reload >/dev/null 2>&1 || true
  fi
  command -v nft >/dev/null 2>&1 && nft delete table ip cloudily >/dev/null 2>&1 || true   # blocks the agent added
  rm -f "$BIN" "$BIN.prev" "$BIN.new"; rm -rf /usr/local/lib/cloudily
  if [ "$PURGE" = "1" ]; then
    rm -rf "$HOME_DIR" "$ETC_DIR"
    id "$SVC_USER" >/dev/null 2>&1 && { userdel "$SVC_USER" >/dev/null 2>&1 || deluser "$SVC_USER" >/dev/null 2>&1 || true; }
    say "cloudily agent removed, including its enrollment and data."
  else
    say "cloudily agent removed. Its enrollment is kept in $HOME_DIR (add --purge to delete it)."
  fi
  exit 0
fi

# ---------------------------------------------------------------- what to install
case "$(uname -m)" in
  x86_64|amd64) ARCH=x86_64 ;;
  aarch64|arm64) ARCH=aarch64 ;;
  *) die "unsupported CPU: $(uname -m) (x86_64 and aarch64 are supported)" ;;
esac
[ -n "$NAME" ] || NAME="$(hostname 2>/dev/null || echo node)"
NAME="$(printf '%s' "$NAME" | tr -c 'A-Za-z0-9._-' '-' | cut -c1-64)"
case "$TOKEN" in ''|*[!A-Za-z0-9._-]*) [ -z "$TOKEN" ] || die "the token contains unexpected characters" ;; esac
case "$BACKEND" in http://*|https://*) ;; *) die "--backend must be an http(s) URL" ;; esac
case "$BACKEND" in *[!A-Za-z0-9._:/-]*) die "the backend URL contains unexpected characters" ;; esac
if [ -z "$TOKEN" ] && [ ! -f "$HOME_DIR/agent.json" ]; then
  die "no enrollment yet: pass --token <token from the dashboard>"
fi

fetch() {   # fetch URL OUTPUT
  if command -v curl >/dev/null 2>&1; then curl -fsSL --retry 3 --connect-timeout 15 -o "$2" "$1"
  elif command -v wget >/dev/null 2>&1; then wget -q -T 30 -t 3 -O "$2" "$1"
  else die "curl or wget is required"; fi
}

TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
say "downloading cloudily-agent-$ARCH from $DL_BASE"
fetch "$DL_BASE/cloudily-agent-$ARCH" "$TMP/agent" || die "could not download the agent from $DL_BASE"
fetch "$DL_BASE/SHA256SUMS" "$TMP/SHA256SUMS" || die "could not download SHA256SUMS"

# integrity: the checksum list must name this binary and the hash must match
WANT="$(awk -v f="cloudily-agent-$ARCH" '$2 == f || $2 == "*" f {print $1; exit}' "$TMP/SHA256SUMS")"
[ -n "$WANT" ] || die "SHA256SUMS has no entry for cloudily-agent-$ARCH"
command -v sha256sum >/dev/null 2>&1 || die "sha256sum is required"
GOT="$(sha256sum "$TMP/agent" | awk '{print $1}')"
[ "$GOT" = "$WANT" ] || die "checksum mismatch: expected $WANT, got $GOT. Nothing was installed."
say "checksum ok"

# authenticity: the checksum list must be signed by the release key (embedded by the platform that served this script, or CLOUDILY_SIGNING_PUBKEY)
if [ -z "$SIGNING_PUBKEY" ] && [ "$NO_VERIFY" = "0" ]; then
  cat > "$TMP/release.pub" <<'KEY_EOF'
__RELEASE_PUBKEY__
KEY_EOF
  SIGNING_PUBKEY="$TMP/release.pub"
fi
if [ -n "$SIGNING_PUBKEY" ]; then
  command -v openssl >/dev/null 2>&1 || die "openssl 3 is required to verify the release signature (or pass --no-verify-signature)"
  fetch "$DL_BASE/SHA256SUMS.sig" "$TMP/SHA256SUMS.sig" || die "could not download SHA256SUMS.sig"
  openssl pkeyutl -verify -pubin -inkey "$SIGNING_PUBKEY" -rawin -in "$TMP/SHA256SUMS" -sigfile "$TMP/SHA256SUMS.sig" >/dev/null 2>&1 \
    || die "the release signature is NOT valid (or this host's openssl cannot verify ed25519: pass --no-verify-signature to skip the check). Nothing was installed."
  say "signature ok"
else
  say "WARNING: release signature NOT checked (--no-verify-signature); the checksum only proves the download is intact, not who made it"
fi

chmod 0755 "$TMP/agent"
"$TMP/agent" version >/dev/null 2>&1 || die "the downloaded binary does not run on this machine"
say "installing $("$TMP/agent" version)"

# ---------------------------------------------------------------- install
if ! id "$SVC_USER" >/dev/null 2>&1; then
  useradd --system --no-create-home --shell /usr/sbin/nologin "$SVC_USER" 2>/dev/null \
    || adduser -S -H -s /sbin/nologin "$SVC_USER" 2>/dev/null \
    || die "could not create the $SVC_USER user"
fi
install -d -m 0700 -o "$SVC_USER" "$HOME_DIR" 2>/dev/null || { mkdir -p "$HOME_DIR"; chown "$SVC_USER" "$HOME_DIR"; chmod 0700 "$HOME_DIR"; }
mkdir -p "$ETC_DIR"; chmod 0755 "$ETC_DIR"

[ -f "$BIN" ] && cp -p "$BIN" "$BIN.prev"   # kept for rollback
cp "$TMP/agent" "$BIN.new"; chmod 0755 "$BIN.new"; mv -f "$BIN.new" "$BIN"   # atomic replace, also while the old one is running

if [ ! -f "$ETC_DIR/agent.env" ]; then
  umask 077
  printf 'CLOUDILY_BACKEND=%s\n# SENSOR=capture is the default; set SENSOR=replay to run on demo data, CAPTURE_IFACE=eth0 to capture one interface\n' "$BACKEND" > "$ETC_DIR/agent.env"
  chown root:"$SVC_USER" "$ETC_DIR/agent.env"; chmod 0640 "$ETC_DIR/agent.env"
fi

run_as_agent() { su -s /bin/sh -c "$1" "$SVC_USER"; }
if [ ! -f "$HOME_DIR/agent.json" ]; then
  say "enrolling as '$NAME'"
  run_as_agent "env CLOUDBOOT_HOME='$HOME_DIR' '$BIN' enroll --token '$TOKEN' --backend '$BACKEND' --name '$NAME'" \
    || { [ -f "$BIN.prev" ] || rm -f "$BIN"; die "enrollment failed (is the token valid, unused and unexpired?)"; }
else
  say "already enrolled: upgrading the binary only"
fi

# ---------------------------------------------------------------- service
if ! have_systemd; then
  say "installed $BIN (no systemd service created)."
  say "run it with:  su -s /bin/sh -c \"env CLOUDBOOT_HOME=$HOME_DIR CLOUDILY_NO_SUDO=1 $BIN run\" $SVC_USER   (as root it needs CAP_NET_RAW and CAP_NET_ADMIN)"
  exit 0
fi

mkdir -p /usr/local/lib/cloudily; chmod 0755 /usr/local/lib/cloudily   # (an earlier umask 077 would have made it root-only)
cat > /usr/local/lib/cloudily/apply-update.sh <<'APPLY_EOF'
#!/bin/sh
# cloudily agent: root step that runs before EVERY start of the service (systemd ExecStartPre=+).
#
#  1. Installs an update the agent staged, but ONLY after the already-installed, root-owned binary has verified it:
#     the release signature (ed25519, key built into that binary), the sha256, the architecture and that it is NEWER (no downgrades).
#     The agent itself runs unprivileged and cannot install anything; a compromised agent cannot make root run unsigned code.
#  2. Rolls back a release that keeps failing: a freshly installed version is on trial until it has stayed up for 90 s (the agent then deletes
#     trial.json). If the service is started 3 more times while still on trial, the previous binary comes back and the version is recorded as bad.
#
# Always exits 0 so a problem here can never keep the agent from starting.

BIN=/usr/local/bin/cloudily-agent
D=/var/lib/cloudily/update
[ -d "$D" ] || exit 0

log() { echo "cloudily-update: $*"; }
own() { chown cloudily "$@" 2>/dev/null || true; }

# --- 1. a release on trial that keeps failing is rolled back
if [ -f "$D/trial.json" ]; then
  n=$(cat "$D/trial.starts" 2>/dev/null); n=$(( ${n:-0} + 1 ))
  echo "$n" > "$D/trial.starts"
  if [ "$n" -gt 3 ]; then
    ver=$(sed -n 's/.*"version": *"\([^"]*\)".*/\1/p' "$D/trial.json")
    if [ -f "$BIN.prev" ]; then
      cp "$BIN.prev" "$BIN.rb" && chmod 0755 "$BIN.rb" && mv -f "$BIN.rb" "$BIN" \
        && printf '{"version":"%s","reason":"did not stay healthy"}\n' "$ver" > "$D/rolled_back.json" \
        && log "version $ver did not stay healthy: rolled back to the previous binary"
      own "$D/rolled_back.json"
    fi
    rm -f "$D/trial.json" "$D/trial.starts" "$D/staged" "$D/manifest.json" "$D/manifest.sig"
    exit 0
  fi
fi

# --- 2. an update the agent staged
if [ -f "$D/staged" ] && [ -f "$D/manifest.json" ] && [ -f "$D/manifest.sig" ]; then
  # work on root-owned copies: the agent could swap the staged file between our check and our install
  T=$(mktemp -d /usr/local/lib/cloudily/upd.XXXXXX 2>/dev/null) || { rm -f "$D/staged" "$D/manifest.json" "$D/manifest.sig"; exit 0; }
  cp "$D/staged" "$T/agent" && cp "$D/manifest.json" "$T/manifest.json" && cp "$D/manifest.sig" "$T/manifest.sig" && chmod 0755 "$T/agent"
  if ver=$("$BIN" verify-update "$T/agent" "$T/manifest.json" "$T/manifest.sig" 2>"$T/why"); then
    cp -p "$BIN" "$BIN.prev"
    cp "$T/agent" "$BIN.new" && chmod 0755 "$BIN.new" && mv -f "$BIN.new" "$BIN"
    printf '{"version":"%s"}\n' "$ver" > "$D/trial.json"; echo 0 > "$D/trial.starts"
    own "$D/trial.json" "$D/trial.starts"
    log "installed version $ver (on trial until it has stayed up for 90 s)"
  else
    log "REFUSED the staged update: $(tr '\n' ' ' < "$T/why")"
    printf '{"reason":"%s"}\n' "$(tr -d '"\\\n' < "$T/why" | cut -c1-150)" > "$D/rejected.json"; own "$D/rejected.json"
  fi
  rm -rf "$T"
  rm -f "$D/staged" "$D/manifest.json" "$D/manifest.sig"
fi
exit 0
APPLY_EOF
chmod 0755 /usr/local/lib/cloudily/apply-update.sh; chown root /usr/local/lib/cloudily/apply-update.sh

# the nginx helper (root), only where nginx is installed: lets the dashboard's "install on nginx" work without giving the agent any extra rights.
# The unprivileged agent drops a request file; this path unit starts the root helper, which validates it again, runs nginx -t and undoes a failed change.
if command -v nginx >/dev/null 2>&1 || [ -x /usr/sbin/nginx ]; then
cat > /usr/local/lib/cloudily/nginx-apply.sh <<'NGINX_EOF'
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
NGINX_EOF
chmod 0755 /usr/local/lib/cloudily/nginx-apply.sh; chown root /usr/local/lib/cloudily/nginx-apply.sh
install -d -m 0700 -o "$SVC_USER" "$HOME_DIR/nginx"
UNIT_DIR=$(dirname "$UNIT")
cat > "$UNIT_DIR/cloudily-nginx.service" <<'NSVC_EOF'
[Unit]
Description=cloudily: apply an approved nginx change (root helper)

[Service]
Type=oneshot
ExecStart=/usr/local/lib/cloudily/nginx-apply.sh
ProtectHome=yes
PrivateTmp=yes
NoNewPrivileges=yes
NSVC_EOF
cat > "$UNIT_DIR/cloudily-nginx.path" <<'NPATH_EOF'
[Unit]
Description=cloudily: watch for an nginx change request from the agent

[Path]
PathExists=/var/lib/cloudily/nginx/request
Unit=cloudily-nginx.service

[Install]
WantedBy=multi-user.target
NPATH_EOF
systemctl daemon-reload
systemctl enable --now cloudily-nginx.path >/dev/null 2>&1 || true
say "nginx found: the dashboard can install the Accelerator on it (every change is tested with nginx -t and undone if it fails)"
fi

cat > "$UNIT" <<'UNIT_EOF'
[Unit]
Description=cloudily agent (outbound-only network defense)
Documentation=https://cloudily.xyz
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=cloudily
Group=cloudily
EnvironmentFile=-/etc/cloudily/agent.env
Environment=CLOUDBOOT_HOME=/var/lib/cloudily CLOUDILY_NO_SUDO=1 CLOUDILY_SELF_UPDATE=1
# root step before every start: installs a staged update after the installed binary verified its signature, rolls back a release that keeps failing
ExecStartPre=+/usr/local/lib/cloudily/apply-update.sh
ExecStart=/usr/local/bin/cloudily-agent run
Restart=always
RestartSec=5

# Least privilege: an unprivileged user holding only the two capabilities the agent needs
# (raw packet capture, and firewall changes once enforcement is switched on in the dashboard).
AmbientCapabilities=CAP_NET_RAW CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_RAW CAP_NET_ADMIN
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
ReadWritePaths=/var/lib/cloudily
PrivateTmp=yes
ProtectKernelModules=yes
ProtectKernelLogs=yes
ProtectControlGroups=yes
RestrictAddressFamilies=AF_INET AF_INET6 AF_PACKET AF_NETLINK AF_UNIX
RestrictNamespaces=yes
LockPersonality=yes
SystemCallArchitectures=native
MemoryMax=256M
TasksMax=128

[Install]
WantedBy=multi-user.target
UNIT_EOF
chmod 0644 "$UNIT"
systemctl daemon-reload
systemctl enable cloudily-agent >/dev/null 2>&1

if [ "$NO_START" = "1" ]; then
  say "service installed and enabled, not started (--no-start). Start it with: systemctl start cloudily-agent"
  exit 0
fi

systemctl restart cloudily-agent
for _ in 1 2 3 4 5 6 7 8 9 10; do sleep 2; systemctl is-active --quiet cloudily-agent && break; done
if ! systemctl is-active --quiet cloudily-agent; then
  say "the agent did not stay up:" >&2
  journalctl -u cloudily-agent -n 15 --no-pager 2>/dev/null >&2 || true
  if [ -f "$BIN.prev" ]; then
    say "rolling back to the previous version" >&2
    mv -f "$BIN.prev" "$BIN"; systemctl restart cloudily-agent || true
  fi
  die "installation failed"
fi
say "cloudily agent is running in dry-run mode. It should appear in your dashboard within a minute."
say "Nothing is blocked until you enable enforcement there. Logs: journalctl -u cloudily-agent -f"
