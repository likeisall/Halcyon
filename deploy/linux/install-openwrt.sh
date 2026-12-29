#!/bin/sh
# POSIX / BusyBox ash installer & uninstaller for Halcyon on OpenWrt (procd).
set -eu

BIN_DST="/usr/bin/halcyon"
DATA_DIR="/etc/halcyon"
INIT_DST="/etc/init.d/halcyon"

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
INIT_SRC="$SCRIPT_DIR/halcyon.init"
BIN_SRC=""
ACTION="install"
TMP_BIN=""
TMP_INIT=""

cleanup() {
	if [ -n "$TMP_BIN" ]; then
		rm -f "$TMP_BIN"
		TMP_BIN=""
	fi
	if [ -n "$TMP_INIT" ]; then
		rm -f "$TMP_INIT"
		TMP_INIT=""
	fi
}
trap cleanup EXIT
trap 'cleanup; exit 129' HUP
trap 'cleanup; exit 130' INT
trap 'cleanup; exit 143' TERM

usage() {
	printf '%s\n' \
		"Usage: sh $0 [--bin <path/to/halcyon>] [--uninstall] [-h|--help]" \
		"" \
		"Options:" \
		"  --bin <path>   Explicit path to the halcyon binary (default: auto-detect)" \
		"  --uninstall    Stop, disable, and remove halcyon binary & init script (keeps $DATA_DIR)" \
		"  -h, --help     Show this help message"
}

while [ $# -gt 0 ]; do
	case "$1" in
		--uninstall)
			ACTION="uninstall"
			shift
			;;
		--bin)
			if [ $# -lt 2 ]; then
				printf 'Error: --bin requires a path argument.\n' >&2
				exit 2
			fi
			BIN_SRC="$2"
			shift 2
			;;
		-h|--help)
			usage
			exit 0
			;;
		*)
			printf 'Error: unknown argument: %s\n' "$1" >&2
			usage >&2
			exit 2
			;;
	esac
done

if [ "$(id -u)" -ne 0 ]; then
	printf 'Error: please run as root.\n' >&2
	exit 1
fi

do_uninstall() {
	if [ -x "$INIT_DST" ]; then
		"$INIT_DST" stop >/dev/null 2>&1 || true
		"$INIT_DST" disable >/dev/null 2>&1 || true
	fi

	rm -f "$INIT_DST"
	rm -f "$BIN_DST"

	printf '%s\n' \
		"[OK] Halcyon binary and OpenWrt init script removed." \
		"     Config and accounts were preserved in: $DATA_DIR" \
		"     To remove all stored data as well, run: rm -rf $DATA_DIR"
}

find_binary() {
	if [ -n "$BIN_SRC" ]; then
		if [ ! -f "$BIN_SRC" ]; then
			printf 'Error: specified binary not found: %s\n' "$BIN_SRC" >&2
			exit 1
		fi
		return 0
	fi

	for candidate in \
		"$SCRIPT_DIR/../halcyon" \
		"$SCRIPT_DIR/halcyon" \
		"./halcyon"
	do
		if [ -f "$candidate" ]; then
			BIN_SRC="$candidate"
			return 0
		fi
	done

	printf 'Error: could not locate halcyon binary. Extract the release tarball or pass --bin <path>.\n' >&2
	exit 1
}

do_install() {
	find_binary

	if [ ! -f "$INIT_SRC" ]; then
		printf 'Error: OpenWrt init script template not found: %s\n' "$INIT_SRC" >&2
		exit 1
	fi

	WAS_RUNNING=0
	if [ -x "$INIT_DST" ] && "$INIT_DST" running >/dev/null 2>&1; then
		WAS_RUNNING=1
		printf 'Stopping running halcyon service for upgrade...\n'
		"$INIT_DST" stop || true
	fi

	mkdir -p /usr/bin
	TMP_BIN="${BIN_DST}.tmp.$$"
	rm -f "$TMP_BIN"
	cp "$BIN_SRC" "$TMP_BIN"
	chmod 755 "$TMP_BIN"
	mv -f "$TMP_BIN" "$BIN_DST"
	TMP_BIN=""

	( umask 077 && mkdir -p "$DATA_DIR" && chmod 700 "$DATA_DIR" )

	mkdir -p /etc/init.d
	TMP_INIT="${INIT_DST}.tmp.$$"
	rm -f "$TMP_INIT"
	cp "$INIT_SRC" "$TMP_INIT"
	chmod 755 "$TMP_INIT"
	mv -f "$TMP_INIT" "$INIT_DST"
	TMP_INIT=""

	if [ "$WAS_RUNNING" -eq 1 ]; then
		"$INIT_DST" start
	fi

	printf '%s\n' \
		"" \
		"[OK] Installed Halcyon for OpenWrt:" \
		"     Binary:  $BIN_DST" \
		"     Init:    $INIT_DST" \
		"     DataDir: $DATA_DIR (mode 700)"

	if [ "$WAS_RUNNING" -eq 1 ]; then
		printf '\n[OK] Existing halcyon service has been upgraded and restarted.\n'
	else
		printf '%s\n' \
			"" \
			"Next steps:" \
			"  1. Add campus account:" \
			"     halcyon accounts add <student_id> <password> [carrier] [label]" \
			"  2. Auto-detect portal and apply settings:" \
			"     halcyon discover --apply" \
			"  3. (Optional) Enable LAN-only Web management panel:" \
			"     halcyon web passwd" \
			"     halcyon web enable 192.168.1.1:17890" \
			"     (Replace 192.168.1.1 with your router LAN IP; NEVER open port 17890 on WAN firewall!)" \
			"  4. Enable and start service:" \
			"     /etc/init.d/halcyon enable && /etc/init.d/halcyon start" \
			"  5. Inspect status & logs:" \
			"     halcyon status" \
			"     logread -e halcyon"
	fi
}

if [ "$ACTION" = "uninstall" ]; then
	do_uninstall
else
	do_install
fi
