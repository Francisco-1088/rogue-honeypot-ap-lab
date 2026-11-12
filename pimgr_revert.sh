#!/usr/bin/env bash
# Pi Script Manager fault revert. Idempotent: safe to run any number of times, including after a
# reboot (the unit and /run are gone then; the interface is handed back to NetworkManager).
set -uo pipefail
. "$(dirname "$0")/pimgr_common.sh"

systemctl stop "$UNIT" 2>/dev/null || true
# Belt and braces in case anything escaped the unit.
pkill -f "hostapd .*${RUN_DIR}" 2>/dev/null || true
pkill -f "dnsmasq -C ${RUN_DIR}" 2>/dev/null || true
mkdir -p "$RUN_DIR"
mapfile -t envs < <(ap_env)
env "${envs[@]}" bash "$HERE/rogue-honeypot-ap.sh" stop
fw_close

# Summary of what the detection targets attracted.
assoc=$(cat "$LOG_DIR"/hostapd-*.log 2>/dev/null | grep -c 'AP-STA-CONNECTED' || true)
leases=$(cat "$LOG_DIR"/dnsmasq-*.log 2>/dev/null | grep -c 'DHCPACK' || true)
echo "Reverted: $PARAM_IFACE released to NetworkManager. Client associations: ${assoc:-0}, DHCP leases: ${leases:-0}"
exit 0
