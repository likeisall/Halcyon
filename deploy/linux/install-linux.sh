#!/bin/sh
# POSIX installer / uninstaller for Halcyon on systemd-based Linux systems.
set -eu

BIN_DST="/usr/local/bin/halcyon"
DATA_DIR="/etc/halcyon"
SERVICE_DST="/etc/systemd/system/halcyon.service"

SCRIPT_DIR=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
SERVICE_SRC="$SCRIPT_DIR/halcyon.service"
BIN_SRC=""
ACTION="install"
TMP_BIN=""
TMP_UNIT=""

cleanup() {
	if [ -n "$TMP_BIN" ]; then
		rm -f "$TMP_BIN"
		TMP_BIN=""
	fi
	if [ -n "$TMP_UNIT" ]; then
		rm -f "$TMP_UNIT"
		TMP_UNIT=""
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
		"  --uninstall    Stop, disable, and remove halcyon binary & systemd unit (keeps $DATA_DIR)" \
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
	printf 'Error: please run as root (e.g. sudo sh %s).\n' "$0" >&2
	exit 1
fi

has_systemctl() {
	command -v systemctl >/dev/null 2>&1
}

do_uninstall() {
	if has_systemctl; then
		systemctl stop halcyon >/dev/null 2>&1 || true
		systemctl disable halcyon >/dev/null 2>&1 || true
	fi

	rm -f "$SERVICE_DST"
	rm -f "$BIN_DST"

	if has_systemctl; then
		systemctl daemon-reload >/dev/null 2>&1 || true
	fi

	printf '%s\n' \
		"[OK] Halcyon binary and systemd unit removed." \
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

	if [ ! -f "$SERVICE_SRC" ]; then
		printf 'Error: systemd unit template not found: %s\n' "$SERVICE_SRC" >&2
		exit 1
	fi

	WAS_ACTIVE=0
	if has_systemctl && systemctl is-active --quiet halcyon 2>/dev/null; then
		WAS_ACTIVE=1
		printf 'Stopping running halcyon service for upgrade...\n'
		systemctl stop halcyon
	fi

	mkdir -p /usr/local/bin
	TMP_BIN="${BIN_DST}.tmp.$$"
	rm -f "$TMP_BIN"
	cp "$BIN_SRC" "$TMP_BIN"
	chmod 755 "$TMP_BIN"
	mv -f "$TMP_BIN" "$BIN_DST"
	TMP_BIN=""

	( umask 077 && mkdir -p "$DATA_DIR" && chmod 700 "$DATA_DIR" )

	mkdir -p /etc/systemd/system
	TMP_UNIT="${SERVICE_DST}.tmp.$$"
	rm -f "$TMP_UNIT"
	cp "$SERVICE_SRC" "$TMP_UNIT"
	chmod 644 "$TMP_UNIT"
	mv -f "$TMP_UNIT" "$SERVICE_DST"
	TMP_UNIT=""

	if has_systemctl; then
		systemctl daemon-reload
		if [ "$WAS_ACTIVE" -eq 1 ]; then
			systemctl start halcyon
		fi
	fi

	printf '%s\n' \
		"" \
		"[OK] Installed Halcyon:" \
		"     Binary:  $BIN_DST" \
		"     Service: $SERVICE_DST" \
		"     DataDir: $DATA_DIR (mode 700)"

	if [ "$WAS_ACTIVE" -eq 1 ]; then
		printf '\n[OK] Existing halcyon service has been upgraded and restarted.\n'
	else
		printf '%s\n' \
			"" \
			"Next steps (run as root, default data dir is $DATA_DIR):" \
			"  1. Add campus account:" \
			"     halcyon accounts add <student_id> <password> [carrier] [label]" \
			"  2. Auto-detect portal and apply settings:" \
			"     halcyon discover --apply" \
			"  3. (Optional) Enable LAN Web management panel:" \
			"     halcyon web passwd" \
			"     halcyon web enable 0.0.0.0:17890" \
			"     (Tip: prefer binding a LAN IP e.g. 192.168.1.10:17890 and block port 17890 on WAN)" \
			"  4. Enable and start the daemon:" \
			"     systemctl enable --now halcyon" \
			"  5. Check status & logs:" \
			"     halcyon status" \
			"     journalctl -u halcyon -f"
	fi
}

if [ "$ACTION" = "uninstall" ]; then
	do_uninstall
else
	do_install
fi
