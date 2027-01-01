#!/bin/bash
# Builds the Debian packages (amd64, Debian 13) from already compiled Linux binaries:
#   BINDIR/oneqclient      cargo build --release -p oneq-core --bin oneqclient          (on Debian 13)
#   BINDIR/oneqrelay    CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build  (relay)
#   BINDIR/oneqnode     CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build  (relay/node)
#   packaging/build-debs.sh BINDIR OUTDIR        -> OUTDIR/*.deb   (needs dpkg-deb)
# Each package has the version of its component.
set -euo pipefail
BIN=$(cd "${1:?usage: build-debs.sh BINDIR OUTDIR}" && pwd)
mkdir -p "${2:?}"
OUT=$(cd "$2" && pwd)
SRC=$(cd "$(dirname "$0")/.." && pwd)
WORK=$(mktemp -d)
trap 'rm -rf "$WORK"' EXIT

version() { sed -n "s/^\(const \)\{0,1\}[Vv]ersion *= *\"\([0-9.]*\)\".*/\2/p" "$1" | head -1; }

# package NAME VERSION DEPENDS SUMMARY UNIT   (the unit file is already in $WORK/NAME)
package() {
    local name=$1 ver=$2 depends=$3 summary=$4 unit=$5 root=$WORK/$1
    install -D -m 0755 "$BIN/$name" "$root/usr/bin/$name"
    install -D -m 0644 "$SRC/LICENSE" "$root/usr/share/doc/$name/copyright"
    mkdir -p "$root/DEBIAN"
    cat > "$root/DEBIAN/control" <<EOF
Package: $name
Version: $ver
Architecture: amd64
Maintainer: oneq <k@1q.ro>
Installed-Size: $(du -sk --exclude=DEBIAN "$root" | cut -f1)
Depends: $depends${6:+
Conflicts: $6
Replaces: $6}
Section: net
Priority: optional
Description: $summary
 Installation and configuration: /usr/share/doc/$name/README.Debian
EOF
    # nothing is enabled or started by installing; an upgrade restarts what was already running
    cat > "$root/DEBIAN/postinst" <<EOF
#!/bin/sh
set -e
$(cat "$WORK/$name.migrate" 2>/dev/null)
if [ "\$1" = configure ] && [ -d /run/systemd/system ]; then
    systemctl daemon-reload || true
    if [ -n "\$2" ]; then
        for u in \$(systemctl list-units --plain --no-legend --state=active '$unit' | cut -d' ' -f1); do
            systemctl restart "\$u" || true
        done
    fi
fi
EOF
    cat > "$root/DEBIAN/prerm" <<EOF
#!/bin/sh
set -e
if [ "\$1" = remove ] && [ -d /run/systemd/system ]; then
    for u in \$(systemctl list-units --plain --no-legend --state=active '$unit' | cut -d' ' -f1); do
        systemctl disable --now "\$u" || true
    done
fi
EOF
    find "$root" -type d -exec chmod 0755 {} +
    find "$root" -type f -exec chmod 0644 {} +
    chmod 0755 "$root/usr/bin/$name"
    chmod 0755 "$root/DEBIAN/postinst" "$root/DEBIAN/prerm"
    dpkg-deb --root-owner-group -Zxz -b "$root" "$OUT/${name}_${ver}_amd64.deb" >/dev/null
    echo "built ${name}_${ver}_amd64.deb"
}

unit_dir() { mkdir -p "$WORK/$1/usr/lib/systemd/system" "$WORK/$1/usr/share/doc/$1"; }

# ---------------------------------------------------------------- client
unit_dir oneqclient
cat > "$WORK/oneqclient/usr/lib/systemd/system/oneqclient.service" <<'EOF'
[Unit]
Description=oneq client (node of the post-quantum mesh)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/oneq-client/client.json

[Service]
ExecStart=/usr/bin/oneqclient service run --config /etc/oneq-client/client.json
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
EOF
cat > "$WORK/oneqclient/usr/share/doc/oneqclient/README.Debian" <<'EOF'
Put the account password alone in a file only you can read, then:

  sudo oneqclient service install --relay https://RELAY --community COMMUNITY --user USER \
       --password-file PASSFILE          (more --relay for failover; --cafile, --accept-routes as needed)
  sudo systemctl enable --now oneqclient
  rm PASSFILE

Configuration: /etc/oneq-client/client.json. State: /etc/oneq-client/status.json, journalctl -u oneqclient.
EOF

# ---------------------------------------------------------------- relay
unit_dir oneqrelay
cat > "$WORK/oneqrelay/usr/lib/systemd/system/oneqrelay.service" <<'EOF'
[Unit]
Description=oneqrelay (federated registry and relay of the oneq mesh)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/oneq/relay.env

[Service]
EnvironmentFile=/etc/oneq/relay.env
StateDirectory=oneq/relay
StateDirectoryMode=0700
WorkingDirectory=/var/lib/oneq/relay
ExecStart=/usr/bin/oneqrelay $ONEQRELAY_ARGS
Restart=on-failure
RestartSec=3
NoNewPrivileges=yes
ProtectSystem=strict
ProtectHome=yes
PrivateTmp=yes
UMask=0077

[Install]
WantedBy=multi-user.target
EOF
cat > "$WORK/oneqrelay/usr/share/doc/oneqrelay/README.Debian" <<'EOF'
Create /etc/oneq/relay.env (mode 0600) with the options on one line, for example:

  ONEQRELAY_ARGS=-addr :8443 -origin r1 -community lan/10.10.0.0/24 -tls-cert /etc/oneq/tls.crt -tls-key /etc/oneq/tls.key -stun-port 3478 -require-pop

then: sudo systemctl enable --now oneqrelay
The database and its master key are kept in /var/lib/oneq/relay. All options: oneqrelay -help.
EOF

# relay 0.15 and older kept its settings and database under "relay-go": move them once
cat > "$WORK/oneqrelay.migrate" <<'EOF'
if [ "$1" = configure ]; then
    old=/var/lib/oneq/relay-go new=/var/lib/oneq/relay
    if [ -f /etc/oneq/relay-go.env ] && [ ! -e /etc/oneq/relay.env ]; then
        (umask 077; sed "s#$old#$new#g" /etc/oneq/relay-go.env > /etc/oneq/relay.env)
        mv /etc/oneq/relay-go.env /etc/oneq/relay-go.env.old
    fi
    if [ -f $old/registry.db ] && [ ! -e $new/registry.db ]; then
        running=
        if [ -d /run/systemd/system ] && systemctl is-active --quiet oneqrelay; then running=1; systemctl stop oneqrelay; fi
        mkdir -p -m 0700 $new
        cp -a $old/. $new/
        mv $old $old.old
        if [ -n "$running" ]; then systemctl daemon-reload; systemctl start oneqrelay || true; fi
    fi
fi
EOF

# ---------------------------------------------------------------- node
unit_dir oneqnode
cat > "$WORK/oneqnode/usr/lib/systemd/system/oneqnode@.service" <<'EOF'
[Unit]
Description=oneqnode %i (layer-2 node of the oneq mesh)
After=network-online.target
Wants=network-online.target
ConditionPathExists=/etc/oneq/%i.env

[Service]
EnvironmentFile=/etc/oneq/%i.env
StateDirectory=oneq/node-%i
StateDirectoryMode=0700
WorkingDirectory=/var/lib/oneq/node-%i
ExecStart=/usr/bin/oneqnode -ifname %i -key-file /var/lib/oneq/node-%i/node.key $ONEQNODE_ARGS
Restart=on-failure
RestartSec=3

[Install]
WantedBy=multi-user.target
EOF
cat > "$WORK/oneqnode/usr/share/doc/oneqnode/README.Debian" <<'EOF'
One instance per network; its name is the name of the TAP interface, here oneq0.
Create /etc/oneq/oneq0.env (mode 0600):

  ONEQNODE_ARGS=-relay-url "https://r1.example.org https://r2.example.org" -community lan -user alice -password-file /etc/oneq/oneq0.password

put the password alone in that file (mode 0600), then: sudo systemctl enable --now oneqnode@oneq0
The node key is kept in /var/lib/oneq/node-oneq0. All options: oneqnode -help.
EOF

package oneqclient "$(version "$SRC/client/core/Cargo.toml")" "libc6 (>= 2.39), iproute2, ca-certificates" \
    "client (node) of the oneq post-quantum mesh" oneqclient.service
package oneqrelay "$(version "$SRC/relay/version.go")" "ca-certificates" \
    "federated registry and relay of the oneq post-quantum mesh" oneqrelay.service oneqrelay
package oneqnode "$(version "$SRC/relay/node/version.go")" "iproute2, ca-certificates" \
    "layer-2 (TAP) node of the oneq post-quantum mesh" 'oneqnode@*.service' oneqnode-go
