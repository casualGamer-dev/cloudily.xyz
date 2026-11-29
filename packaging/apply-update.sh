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
