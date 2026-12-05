#!/bin/sh
# Install the gripen command on Linux or macOS:
#
#   curl -fsSL https://github.com/Someshwar-S-oss/gripen/releases/latest/download/install.sh | sh
#
# On a Linux server, run it as root (... | sudo sh) and it offers to set up the
# panel too. Environment:
#   GRIPEN_VERSION   a release tag such as v0.7.0 (default: the latest)
#   GRIPEN_DIR       where to put the binary (default: /usr/local/bin, or
#                    ~/.local/bin when that isn't writable)
#   GRIPEN_DOMAIN    set up the panel without asking, on this domain
#                    ("-" for no domain: https://<ip>:2610/admin/)
set -eu

REPO=Someshwar-S-oss/gripen

say() { printf '%s\n' "$*"; }
die() { printf 'gripen install: %s\n' "$*" >&2; exit 1; }

main() {
	case $(uname -s) in
	Linux) os=linux ;;
	Darwin) os=darwin ;;
	*) die "unsupported system $(uname -s); on Windows use install.ps1" ;;
	esac
	case $(uname -m) in
	x86_64 | amd64) arch=amd64 ;;
	aarch64 | arm64) arch=arm64 ;;
	*) die "unsupported CPU $(uname -m)" ;;
	esac

	if [ -n "${GRIPEN_VERSION:-}" ]; then
		base=https://github.com/$REPO/releases/download/$GRIPEN_VERSION
	else
		base=https://github.com/$REPO/releases/latest/download
	fi

	if command -v curl >/dev/null; then
		get() { curl -fsSL --proto '=https' --tlsv1.2 -o "$2" "$1"; }
	elif command -v wget >/dev/null; then
		get() { wget -q --https-only -O "$2" "$1"; }
	else
		die "needs curl or wget"
	fi

	tmp=$(mktemp -d)
	trap 'rm -rf "$tmp"' EXIT
	file=gripen-$os-$arch
	say "Downloading $file"
	get "$base/$file" "$tmp/$file" || die "download failed: $base/$file"
	get "$base/SHA256SUMS" "$tmp/SHA256SUMS" || die "download failed: $base/SHA256SUMS"

	want=$(awk -v f="$file" '$2 == f || $2 == "*" f { print $1 }' "$tmp/SHA256SUMS")
	if command -v sha256sum >/dev/null; then
		got=$(sha256sum "$tmp/$file" | awk '{ print $1 }')
	else
		got=$(shasum -a 256 "$tmp/$file" | awk '{ print $1 }')
	fi
	[ -n "$want" ] && [ "$want" = "$got" ] || die "checksum mismatch for $file; not installing"

	dir=${GRIPEN_DIR:-/usr/local/bin}
	if [ -z "${GRIPEN_DIR:-}" ] && ! { [ -d "$dir" ] && [ -w "$dir" ]; }; then
		dir=$HOME/.local/bin
	fi
	mkdir -p "$dir"
	chmod 755 "$tmp/$file"
	# Rename into place: a running gripen keeps its old file.
	mv -f "$tmp/$file" "$dir/.gripen.new" && mv -f "$dir/.gripen.new" "$dir/gripen"
	say "Installed $("$dir/gripen" version) to $dir/gripen"
	case ":$PATH:" in
	*":$dir:"*) ;;
	*) say "Add $dir to your PATH, e.g.:  echo 'export PATH=\"$dir:\$PATH\"' >> ~/.profile" ;;
	esac

	if [ "$os" = linux ] && [ "$(id -u)" = 0 ] && [ -d /run/systemd/system ]; then
		server "$dir/gripen"
	else
		say ""
		say "Next, in your project folder:  gripen link"
	fi
}

# server sets up the panel on a fresh server, or restarts it after an upgrade.
server() {
	bin=$1
	if [ -f /etc/systemd/system/gripen-root.service ]; then
		[ "$bin" = /usr/local/bin/gripen ] || cp "$bin" /usr/local/bin/gripen
		systemctl restart gripen-root gripen-web
		say "Gripen restarted on the new version."
		return
	fi
	domain=${GRIPEN_DOMAIN:-}
	if [ -z "$domain" ]; then
		if ! { true </dev/tty; } 2>/dev/null; then
			say ""
			say "To set up the panel on this server:  gripen install --domain panel.example.com"
			return
		fi
		printf 'Set up the Gripen panel on this server now? [Y/n] '
		read -r yes </dev/tty || yes=n
		case $yes in [nN]*) say "Later:  gripen install --domain panel.example.com"; return ;; esac
		say "The panel needs a domain whose DNS points at this server, for a trusted"
		say "certificate at https://<domain>/admin/. Leave it empty to use"
		say "https://<server-ip>:2610/admin/ with a self-signed certificate."
		printf 'Domain: '
		read -r domain </dev/tty || domain=
	fi
	case $domain in
	"" | -) "$bin" install ;;
	*) "$bin" install --domain "$domain" ;;
	esac
}

main "$@"
