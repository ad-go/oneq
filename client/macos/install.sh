#!/bin/bash
# Installs the oneq client on macOS WITHOUT Xcode, Command Line Tools or an Apple developer account (a prebuilt `oneqclient` next to this script;
# otherwise Rust is needed to build it).
#   ./install.sh              install (asks for the administrator password once, for the root-owned binary)
#   ./install.sh --user       install for this user only, WITHOUT administrator rights: no root-owned files, no daemon (the TUN node needs root;
#                             `oneqclient proxy` and the browser extension do not)
# What it does:
#   1. oneqclient -> /usr/local/libexec/oneq (root-owned: it runs as root in the launchd service), ad-hoc signed
#   2. ~/Applications/oneq.app (+ an alias on the desktop) and the menu-bar icon (`oneqclient menubar`, same icons as the app)
#   3. starts the icon at login (LaunchAgent)
# The node itself is installed from that page (button Connect) or with `sudo oneqclient service install ...`.
set -euo pipefail
cd "$(dirname "$0")"
HERE=$PWD
USERMODE=0
[ "${1:-}" = "--user" ] && USERMODE=1

[ "$(uname)" = Darwin ] || { echo "this installer is for macOS" >&2; exit 1; }
command -v codesign >/dev/null || { echo "codesign is missing" >&2; exit 1; }
if [ "$USERMODE" = 1 ]; then
    LIBEXEC="$HOME/Library/Application Support/oneq/bin"; LINKDIR="$HOME/.local/bin"
    as_root() { "$@"; }
else
    LIBEXEC=/usr/local/libexec/oneq; LINKDIR=/usr/local/bin
    as_root() { sudo "$@"; }
fi

# 1. oneqclient: a prebuilt binary next to this script, or build it here
CLIENT=""
for c in "$HERE/oneqclient" "$HERE/oneqclient-$(uname -m)" "$HERE/dist/oneqclient-$(uname -m)"; do [ -x "$c" ] && CLIENT=$c && break; done
if [ -z "$CLIENT" ]; then
    command -v cargo >/dev/null || { echo "No prebuilt oneqclient here and Rust is not installed (https://rustup.rs)." >&2; exit 1; }
    echo "== building oneqclient (a few minutes)"
    (cd "$HERE/.." && cargo build --release -p oneq-core --bin oneqclient)
    CLIENT="$HERE/../target/release/oneqclient"
fi
file "$CLIENT" | grep -q "Mach-O" || { echo "$CLIENT is not a macOS binary" >&2; exit 1; }

echo "== installing oneqclient ($([ "$USERMODE" = 1 ] && echo "for this user" || echo "root-owned"), ad-hoc signed)"
TMP=$(mktemp -d); trap 'rm -rf "$TMP"' EXIT
cp "$CLIENT" "$TMP/oneqclient"
xattr -cr "$TMP/oneqclient" 2>/dev/null || true
codesign --force --sign - "$TMP/oneqclient"
as_root mkdir -p "$LIBEXEC" "$LINKDIR"
if [ "$USERMODE" = 1 ]; then install -m 755 "$TMP/oneqclient" "$LIBEXEC/oneqclient"; else sudo install -m 755 -o root -g wheel "$TMP/oneqclient" "$LIBEXEC/oneqclient"; fi
as_root ln -sf "$LIBEXEC/oneqclient" "$LINKDIR/oneqclient"

# the menu-bar icon is `oneqclient menubar` (same icons as the Windows/macOS app; no Swift or Command Line Tools needed)
echo "== menu-bar icon and the oneq app"
ONEQ="$LIBEXEC/oneqclient"
APP="$HOME/Applications/oneq.app"
rm -rf "$APP"; mkdir -p "$APP/Contents/MacOS"
printf '%s\n' '#!/bin/bash' "exec \"$ONEQ\" menubar --open" > "$APP/Contents/MacOS/oneq"
chmod +x "$APP/Contents/MacOS/oneq"
VERSION=$("$ONEQ" --version | awk '{print $2}')
cat > "$APP/Contents/Info.plist" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>CFBundleIdentifier</key><string>ro.1q.oneq.menubar</string>
  <key>CFBundleName</key><string>oneq</string>
  <key>CFBundleExecutable</key><string>oneq</string>
  <key>CFBundlePackageType</key><string>APPL</string>
  <key>CFBundleShortVersionString</key><string>$VERSION</string>
  <key>LSUIElement</key><true/>
</dict></plist>
PLIST
xattr -cr "$APP" 2>/dev/null || true
codesign --force --sign - "$APP" >/dev/null 2>&1 || true
# an alias on the desktop (best effort)
rm -f "$HOME/Desktop/oneq"
osascript -e "tell application \"Finder\" to make new alias file to POSIX file \"$APP\" at desktop with properties {name:\"oneq\"}" >/dev/null 2>&1 || true

echo "== starting the icon at login"
PLIST="$HOME/Library/LaunchAgents/ro.1q.oneq.menubar.plist"
mkdir -p "$HOME/Library/LaunchAgents"
cat > "$PLIST" <<PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>ro.1q.oneq.menubar</string>
  <key>ProgramArguments</key><array><string>$ONEQ</string><string>menubar</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
PLIST
launchctl bootout "gui/$(id -u)" "$PLIST" 2>/dev/null || true
launchctl bootstrap "gui/$(id -u)" "$PLIST"

echo
echo "Done. The oneq icon is in the menu bar (and a oneq alias on the desktop); click the icon and choose \"Open oneq…\" to set up the connection."
[ "$USERMODE" = 1 ] && echo "(installed for this user: make sure $LINKDIR is in your PATH)"
echo "Remove everything with ./uninstall.sh"
