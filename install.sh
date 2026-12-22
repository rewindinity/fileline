#!/usr/bin/env bash
# FileLine installer for Linux and macOS: installs, updates or removes a release from GitHub after
# checking its SHA-256 checksum against the release's SHA256SUMS file.
#
#   curl -fsSL https://sh.rewindinity.dev/fileline.sh | bash
#   ./install.sh [install|update|uninstall|status] [--version vX.Y.Z] [--prefix DIR] [--yes]
#
# Without an action and with a terminal, a menu is shown. Without a terminal (CI, scripts) the
# default action is `install`. Works with bash 3.2 (macOS) and newer.
#
# Source: https://github.com/rewindinity/fileline/blob/main/install.sh
set -euo pipefail

# --- project settings ------------------------------------------------------------------------
APP_NAME="FileLine"
BIN_NAME="fileline"
REPO="rewindinity/fileline"
# Platforms with a release binary, as <os>-<arch> in the asset names (<name>-<os>-<arch>).
PLATFORMS="linux-x86_64 linux-arm64 macos-arm64"
DATA_DIR="/var/lib/fileline"
SERVICE_FILE="/etc/systemd/system/fileline.service"
# --- options ---------------------------------------------------------------------------------
ACTION=""
VERSION=""
PREFIX=""
ASSUME_YES=0

usage() {
	cat <<EOF
$APP_NAME installer

Usage: install.sh [install|update|uninstall|status] [options]

Options:
  --version vX.Y.Z   install this release instead of the latest
  --prefix DIR       install into DIR/bin (default: /usr/local as root, ~/.local otherwise)
  --yes, -y          do not ask questions
  --help, -h         show this help
EOF
}

# --- output ----------------------------------------------------------------------------------
if [ -t 2 ] && [ -z "${NO_COLOR:-}" ]; then
	C_BOLD=$'\033[1m' C_DIM=$'\033[2m' C_RED=$'\033[31m' C_GREEN=$'\033[32m' C_YELLOW=$'\033[33m'
	C_BLUE=$'\033[34m' C_RESET=$'\033[0m'
else
	C_BOLD="" C_DIM="" C_RED="" C_GREEN="" C_YELLOW="" C_BLUE="" C_RESET=""
fi
say() { printf '%s\n' "$*" >&2; }
step() { printf '%s==>%s %s\n' "$C_BLUE$C_BOLD" "$C_RESET" "$*" >&2; }
ok() { printf '%s ok%s %s\n' "$C_GREEN" "$C_RESET" "$*" >&2; }
warn() { printf '%swarning:%s %s\n' "$C_YELLOW" "$C_RESET" "$*" >&2; }
die() {
	printf '%serror:%s %s\n' "$C_RED" "$C_RESET" "$*" >&2
	exit 1
}

# The terminal, even when the script itself arrives on stdin (curl ... | bash).
has_tty() { [ -r /dev/tty ] && [ -w /dev/tty ] && (exec </dev/tty) 2>/dev/null; }

confirm() { # confirm "question" -> 0 for yes
	[ "$ASSUME_YES" = 1 ] && return 0
	has_tty || return 0
	local answer
	printf '%s [Y/n] ' "$1" >/dev/tty
	read -r answer </dev/tty || answer=""
	case "$answer" in [nN]*) return 1 ;; *) return 0 ;; esac
}

# --- platform --------------------------------------------------------------------------------
detect_platform() {
	local os arch
	case "$(uname -s)" in
	Linux) os=linux ;;
	Darwin) os=macos ;;
	*) die "unsupported system $(uname -s); $APP_NAME supports: $PLATFORMS" ;;
	esac
	case "$(uname -m)" in
	x86_64 | amd64) arch=x86_64 ;;
	aarch64 | arm64) arch=arm64 ;;
	armv7l | armv7*) arch=armv7 ;;
	*) arch="$(uname -m)" ;;
	esac
	# Apple Silicon running this shell under Rosetta still prefers the native binary.
	if [ "$os" = macos ] && [ "$arch" = x86_64 ] && [ "$(sysctl -n hw.optional.arm64 2>/dev/null || true)" = 1 ]; then
		arch=arm64
	fi
	PLATFORM="$os-$arch"
	OS="$os"
	case " $PLATFORMS " in
	*" $PLATFORM "*) ;;
	*) die "$APP_NAME has no release for $PLATFORM (available: $PLATFORMS)" ;;
	esac
}

asset_name() { printf '%s-%s' "$BIN_NAME" "$PLATFORM"; }

# --- paths -----------------------------------------------------------------------------------
resolve_prefix() {
	if [ -z "$PREFIX" ]; then
		if [ "$(id -u)" = 0 ]; then PREFIX=/usr/local; else PREFIX="$HOME/.local"; fi
	fi
	BIN_DIR="$PREFIX/bin"
	STATE_DIR="$PREFIX/share/$BIN_NAME"
	BIN_PATH="$BIN_DIR/$BIN_NAME"
}

installed_version() { cat "$STATE_DIR/VERSION" 2>/dev/null || true; }

# --- downloads -------------------------------------------------------------------------------
need() { command -v "$1" >/dev/null 2>&1 || die "$1 is required but not installed"; }

latest_tag() {
	# The /releases/latest page redirects to /releases/tag/<tag>; no API token or rate limit.
	local url
	url=$(curl -fsSLI -o /dev/null -w '%{url_effective}' "https://github.com/$REPO/releases/latest") ||
		die "cannot reach github.com"
	case "$url" in
	*/releases/tag/*) printf '%s' "${url##*/}" ;;
	*) die "$REPO has no published release yet" ;;
	esac
}

download() { # download URL FILE
	curl -fL --retry 3 --proto '=https' --tlsv1.2 -sS -o "$2" "$1" || die "download failed: $1"
}

sha256_of() {
	if command -v sha256sum >/dev/null 2>&1; then
		sha256sum "$1" | cut -d' ' -f1
	else
		shasum -a 256 "$1" | cut -d' ' -f1
	fi
}

verify() { # verify FILE NAME SUMS
	local want got
	want=$(awk -v n="$2" '$2 == n || $2 == "*"n { print $1 }' "$3")
	[ -n "$want" ] || die "$2 is not listed in SHA256SUMS"
	got=$(sha256_of "$1")
	[ "$want" = "$got" ] || die "checksum mismatch for $2 (expected $want, got $got)"
}

WORK_DIR=""
cleanup() { [ -z "$WORK_DIR" ] || rm -rf -- "$WORK_DIR"; }
trap cleanup EXIT

# --- hooks (project specific) ----------------------------------------------------------------
# Linux as root with systemd: run FileLine as a service (user "fileline", data in /var/lib/fileline).
has_systemd() { [ "$(uname -s)" = Linux ] && [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ] && command -v systemctl >/dev/null 2>&1; }
SERVICE_WAS_ACTIVE=0

before_replace() {
	if has_systemd && systemctl is-active --quiet fileline 2>/dev/null; then SERVICE_WAS_ACTIVE=1; fi
}

after_install() {
	has_systemd || return 0
	if [ -f "$SERVICE_FILE" ]; then
		if [ "$SERVICE_WAS_ACTIVE" = 1 ]; then
			systemctl restart fileline && ok "restarted the fileline service"
		fi
		return 0
	fi
	confirm "Set up a systemd service (user fileline, data in $DATA_DIR)?" || return 0
	id -u fileline >/dev/null 2>&1 || useradd -r -s /usr/sbin/nologin -d "$DATA_DIR" fileline ||
		die "could not create the fileline user"
	mkdir -p "$DATA_DIR/data" "$DATA_DIR/uploads" "$DATA_DIR/chunks"
	chown -R fileline:fileline "$DATA_DIR"
	chmod 0750 "$DATA_DIR"
	cat >"$SERVICE_FILE" <<UNIT
[Unit]
Description=FileLine file sharing
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
User=fileline
Group=fileline
WorkingDirectory=$DATA_DIR
ExecStart=$BIN_PATH -config $DATA_DIR/data/config.json
Restart=always
RestartSec=5s
NoNewPrivileges=true
ProtectSystem=strict
ReadWritePaths=$DATA_DIR
ProtectHome=true
PrivateTmp=true
PrivateDevices=true
ProtectKernelTunables=true
ProtectKernelModules=true
ProtectControlGroups=true
RestrictAddressFamilies=AF_INET AF_INET6 AF_UNIX
RestrictSUIDSGID=true
LockPersonality=true
UMask=0077

[Install]
WantedBy=multi-user.target
UNIT
	systemctl daemon-reload
	systemctl enable --now fileline && ok "started the fileline service"
	SERVICE_CREATED=1
}

after_install_message() {
	if [ "${SERVICE_CREATED:-0}" = 1 ]; then
		say "Find the one-time setup token with: journalctl -u fileline -n 50"
		say "Then open http://<this server>:8080/setup (put HTTPS in front: docs/deployment.md)."
	elif [ ! -f "$SERVICE_FILE" ]; then
		say "Start it with: $BIN_NAME   (data goes to ./data, ./uploads and ./chunks)"
		say "The setup token is printed on start; then open http://localhost:8080/setup"
	fi
}

before_uninstall() {
	if has_systemd && [ -f "$SERVICE_FILE" ]; then
		systemctl disable --now fileline 2>/dev/null || true
		rm -f -- "$SERVICE_FILE"
		systemctl daemon-reload
		ok "removed the fileline service"
	fi
}

after_uninstall_message() {
	if [ -d "$DATA_DIR" ]; then
		say "Your data was kept in $DATA_DIR. Delete it (and the fileline user) by hand if you wish."
	fi
}

# --- actions ---------------------------------------------------------------------------------
do_install() {
	need curl
	detect_platform
	resolve_prefix
	local tag asset current
	tag="${VERSION:-$(latest_tag)}"
	asset="$(asset_name)"
	current="$(installed_version)"

	step "Installing $APP_NAME $tag ($PLATFORM) into $BIN_DIR"
	[ -z "$current" ] || say "   currently installed: $current"
	confirm "Continue?" || die "cancelled"

	WORK_DIR=$(mktemp -d)
	download "https://github.com/$REPO/releases/download/$tag/$asset" "$WORK_DIR/$asset"
	download "https://github.com/$REPO/releases/download/$tag/SHA256SUMS" "$WORK_DIR/SHA256SUMS"
	verify "$WORK_DIR/$asset" "$asset" "$WORK_DIR/SHA256SUMS"
	ok "checksum verified"

	mkdir -p "$BIN_DIR" "$STATE_DIR" || die "cannot create $BIN_DIR (try --prefix or sudo)"
	before_replace
	install -m 0755 "$WORK_DIR/$asset" "$BIN_PATH.new"
	mv -f "$BIN_PATH.new" "$BIN_PATH"
	printf '%s\n' "$tag" >"$STATE_DIR/VERSION"
	ok "installed $BIN_PATH"
	after_install "$tag"

	case ":$PATH:" in
	*":$BIN_DIR:"*) ;;
	*) warn "$BIN_DIR is not in your PATH; add it in your shell profile: export PATH=\"$BIN_DIR:\$PATH\"" ;;
	esac
	step "$APP_NAME $tag is ready"
	after_install_message
}

do_update() {
	need curl
	detect_platform
	resolve_prefix
	local current latest
	current="$(installed_version)"
	[ -n "$current" ] || die "$APP_NAME is not installed in $PREFIX (run: install.sh install)"
	latest="${VERSION:-$(latest_tag)}"
	if [ "$current" = "$latest" ]; then
		ok "$APP_NAME $current is the latest release"
		return 0
	fi
	say "Update available: $current -> $latest"
	VERSION="$latest"
	do_install
}

do_uninstall() {
	resolve_prefix
	[ -e "$BIN_PATH" ] || [ -d "$STATE_DIR" ] || die "$APP_NAME is not installed in $PREFIX"
	step "Removing $APP_NAME from $PREFIX"
	confirm "Continue?" || die "cancelled"
	before_uninstall
	rm -f -- "$BIN_PATH"
	rm -rf -- "$STATE_DIR"
	ok "removed $BIN_PATH"
	after_uninstall_message
}

do_status() {
	resolve_prefix
	local current
	current="$(installed_version)"
	if [ -n "$current" ]; then
		say "$APP_NAME $current installed at $BIN_PATH"
	else
		say "$APP_NAME is not installed in $PREFIX"
	fi
}

menu() {
	resolve_prefix
	local current choice
	current="$(installed_version)"
	{
		printf '\n%s%s installer%s\n' "$C_BOLD" "$APP_NAME" "$C_RESET"
		printf '%s%s%s\n\n' "$C_DIM" "https://github.com/$REPO" "$C_RESET"
		if [ -n "$current" ]; then
			printf '  Installed: %s (%s)\n\n' "$current" "$BIN_PATH"
		else
			printf '  Not installed yet.\n\n'
		fi
		printf '  1) Install\n  2) Update\n  3) Uninstall\n  4) Quit\n\n'
		printf 'Choose [1-4]: '
	} >/dev/tty
	read -r choice </dev/tty || choice=4
	case "$choice" in
	1) ACTION=install ;;
	2) ACTION=update ;;
	3) ACTION=uninstall ;;
	*) exit 0 ;;
	esac
}

main() {
	while [ $# -gt 0 ]; do
		case "$1" in
		install | update | uninstall | status) ACTION="$1" ;;
		--uninstall) ACTION=uninstall ;;
		--update) ACTION=update ;;
		--version)
			[ $# -ge 2 ] || die "--version needs a value"
			VERSION="$2"
			shift
			;;
		--version=*) VERSION="${1#*=}" ;;
		--prefix)
			[ $# -ge 2 ] || die "--prefix needs a value"
			PREFIX="$2"
			shift
			;;
		--prefix=*) PREFIX="${1#*=}" ;;
		-y | --yes) ASSUME_YES=1 ;;
		-h | --help)
			usage
			exit 0
			;;
		*) die "unknown argument: $1 (see --help)" ;;
		esac
		shift
	done
	if [ -n "$VERSION" ]; then
		case "$VERSION" in v*) ;; *) VERSION="v$VERSION" ;; esac
	fi
	if [ -z "$ACTION" ]; then
		if [ "$ASSUME_YES" = 0 ] && has_tty; then menu; else ACTION=install; fi
	fi
	case "$ACTION" in
	install) do_install ;;
	update) do_update ;;
	uninstall) do_uninstall ;;
	status) do_status ;;
	esac
}

main "$@"
