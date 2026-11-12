#!/usr/bin/env bash
# Pi Script Manager fault apply: start the AP cycle as its own systemd unit and return.
# The agent has already armed the revert (timer + watchdog) before this runs.
set -euo pipefail
. "$(dirname "$0")/pimgr_common.sh"

die() { echo "ERROR: $*" >&2; exit 1; }
[[ -d /sys/class/net/$PARAM_IFACE/wireless || -e /sys/class/net/$PARAM_IFACE/phy80211 ]] \
  || die "$PARAM_IFACE is not a Wi-Fi interface"
[[ $PARAM_COUNTRY =~ ^[A-Z]{2}$ ]] || die "country must be a two-letter code like US"
for v in "$PARAM_ROGUE_SSID" "$PARAM_HONEYPOT_SSID"; do
  (( ${#v} >= 1 && ${#v} <= 32 )) || die "SSIDs must be 1-32 characters"
done
if [[ -n $PARAM_HONEYPOT_BSSID ]]; then
  [[ $PARAM_HONEYPOT_BSSID =~ ^[0-9a-fA-F]{2}(:[0-9a-fA-F]{2}){5}$ ]] || die "honeypot_bssid must look like de:ad:be:ef:00:66"
  (( (16#${PARAM_HONEYPOT_BSSID:0:2} & 1) == 0 )) || die "honeypot_bssid must be a unicast address (even first byte)"
fi
systemctl is-active --quiet hostapd 2>/dev/null && die "the system hostapd service is running; disable it first"

find /var/log/rogue-honeypot-ap -mindepth 1 -maxdepth 1 -type d -mtime +7 -exec rm -rf {} + 2>/dev/null || true
mkdir -p "$LOG_DIR" "$RUN_DIR"
rfkill unblock wlan || true
iw reg set "$PARAM_COUNTRY" || true
fw_open

# Own unit, so the cycle outlives this apply step and revert can stop it (and every hostapd /
# dnsmasq it started) in one go. KillSignal=SIGKILL: revert does the teardown, not the trap.
# RuntimeMaxSec is a last-resort cap; the agent's revert fires at the deadline first.
mapfile -t envs < <(ap_env)
setenv=(); for e in "${envs[@]}"; do setenv+=(--setenv="${e//%/%%}"); done   # % is a unit specifier
systemd-run --quiet --unit="$UNIT" --collect --property=KillSignal=SIGKILL \
  --property=RuntimeMaxSec=$((PARAM_DURATION_S + 120)) "${setenv[@]}" \
  /bin/bash "$HERE/rogue-honeypot-ap.sh" cycle

# Give the first AP a moment, then make sure it actually came up.
for _ in $(seq 1 10); do
  sleep 1
  pgrep -f "hostapd .*${RUN_DIR}" >/dev/null && break
done
if ! systemctl is-active --quiet "$UNIT" || ! pgrep -f "hostapd .*${RUN_DIR}" >/dev/null; then
  echo "The AP did not start. Last lines:" >&2
  journalctl -u "$UNIT" -n 20 --no-pager 2>/dev/null >&2 || true
  tail -n 20 "$LOG_DIR"/hostapd-*.log 2>/dev/null >&2 || true
  exit 1
fi
export LOG_DIR
echo "AP cycle running on $PARAM_IFACE (unit $UNIT, mode $PARAM_MODE) for ${PARAM_DURATION_S}s"
python3 -c 'import json, os; e = os.environ.get
print("PIMGR_RESULT " + json.dumps({"mode": e("PARAM_MODE"), "rogue_ssid": e("PARAM_ROGUE_SSID"),
      "honeypot_ssid": e("PARAM_HONEYPOT_SSID"), "honeypot_bssid": e("PARAM_HONEYPOT_BSSID"), "logs": e("LOG_DIR")}))'
