#!/usr/bin/env bash
#
# rogue-honeypot-ap.sh — Lab simulator for a ROGUE AP and a HONEYPOT (evil-twin) AP
# on a Raspberry Pi 4, for exercising rogue/honeypot detection in a WIDS or the
# Meter observability client.
#
# WHAT IT DOES
#   * ROGUE AP     — an unauthorized open SSID that has no business on your network.
#                    Detection signal: an unknown BSSID/SSID appearing on-channel.
#   * HONEYPOT AP  — an "evil twin" that clones a legitimate SSID on a spoofed BSSID.
#                    Detection signal: a known SSID advertised by an unexpected BSSID.
#   Both beacon normally and run DHCP so a test client can associate. Associations
#   and DHCP leases are logged so you can confirm what a lured client looks like.
#
#   This is a DETECTION TARGET. It intentionally does NOT run a captive portal,
#   credential form, upstream NAT, or any client MITM. It only produces the RF and
#   DHCP signals a detector should catch.
#
# AUTHORIZED USE ONLY
#   Run this only on RF spectrum and networks you own or are explicitly authorized
#   to test, in an isolated lab. Broadcasting a clone of an SSID you don't control,
#   or transmitting where you lack authorization, is illegal in most jurisdictions.
#   Keep TX power low and the lab physically contained.
#
# HARDWARE
#   Raspberry Pi 4 (Raspberry Pi OS / Debian bookworm).
#   Two independent APs work best with two radios:
#     - wlan0 : built-in Broadcom (rogue)
#     - wlan1 : USB adapter in AP mode (honeypot)   [recommended]
#   With a single radio the script falls back to multi-BSS (both SSIDs on one PHY,
#   same channel, BSSIDs differing in the locally-administered bits). Multi-BSS
#   support depends on the driver; the built-in Broadcom handles a few virtual APs.
#
# USAGE
#   sudo ./rogue-honeypot-ap.sh start        # bring both APs up
#   sudo ./rogue-honeypot-ap.sh stop         # tear everything down, restore Wi-Fi
#   sudo ./rogue-honeypot-ap.sh status       # show interfaces / leases / associated
#   sudo ./rogue-honeypot-ap.sh watch        # live tail of associations + leases
#
# CONFIG: override any of the variables below via the environment, e.g.
#   sudo HONEYPOT_SSID="Corp-WiFi" ROGUE_CHANNEL=6 ./rogue-honeypot-ap.sh start
#
set -euo pipefail

# ----------------------------------------------------------------------------- #
# Configuration                                                                 #
# ----------------------------------------------------------------------------- #
COUNTRY="${COUNTRY:-US}"                       # regulatory domain — set to yours

# --- Rogue AP ---------------------------------------------------------------- #
ROGUE_IFACE="${ROGUE_IFACE:-wlan0}"
ROGUE_SSID="${ROGUE_SSID:-FreeWiFi-Rogue}"
ROGUE_CHANNEL="${ROGUE_CHANNEL:-1}"
ROGUE_SUBNET="${ROGUE_SUBNET:-10.13.37}"       # /24; AP takes .1
ROGUE_BSSID="${ROGUE_BSSID:-}"                 # optional explicit MAC

# --- Honeypot / evil-twin AP ------------------------------------------------- #
# Clone a legitimate SSID you control. To be a convincing twin it should match
# the real network's SSID (and usually its channel). Open auth maximizes the
# chance a misconfigured client will associate, making the lure observable.
HONEYPOT_IFACE="${HONEYPOT_IFACE:-wlan1}"
HONEYPOT_SSID="${HONEYPOT_SSID:-Corp-Guest}"
HONEYPOT_CHANNEL="${HONEYPOT_CHANNEL:-6}"
HONEYPOT_SUBNET="${HONEYPOT_SUBNET:-10.66.66}"
HONEYPOT_BSSID="${HONEYPOT_BSSID:-}"           # spoofed BSSID of the "twin"

# --- Runtime paths ----------------------------------------------------------- #
RUN_DIR="${RUN_DIR:-/run/rogue-honeypot-ap}"
LOG_DIR="${LOG_DIR:-/var/log/rogue-honeypot-ap}"

# ----------------------------------------------------------------------------- #
# Helpers                                                                        #
# ----------------------------------------------------------------------------- #
log()  { printf '\033[1;36m[*]\033[0m %s\n' "$*"; }
ok()   { printf '\033[1;32m[+]\033[0m %s\n' "$*"; }
warn() { printf '\033[1;33m[!]\033[0m %s\n' "$*"; }
die()  { printf '\033[1;31m[x]\033[0m %s\n' "$*" >&2; exit 1; }

require_root() { [ "$(id -u)" -eq 0 ] || die "Run as root (sudo)."; }

need() { command -v "$1" >/dev/null 2>&1 || die "Missing '$1'. Install: apt install $2"; }

check_deps() {
  need hostapd hostapd
  need dnsmasq dnsmasq
  need iw     iw
  need ip     iproute2
  need rfkill rfkill
}

iface_exists() { ip link show "$1" >/dev/null 2>&1; }

# Local-admin BSSID derived from the PHY's own MAC, so multi-BSS variants are
# valid: keep octets 2-5, force the locally-administered bit in octet 1, and
# stamp a distinguishing last octet.
derive_bssid() {
  local base="$1" last_octet="$2"
  local mac; mac="$(cat "/sys/class/net/${base}/address" 2>/dev/null || echo "00:00:00:00:00:00")"
  IFS=':' read -r _ o2 o3 o4 o5 _ <<< "$mac"
  printf '02:%s:%s:%s:%s:%s\n' "$o2" "$o3" "$o4" "$o5" "$last_octet"
}

# ----------------------------------------------------------------------------- #
# Config generation                                                              #
# ----------------------------------------------------------------------------- #
write_hostapd_conf() {
  # $1 path  $2 iface  $3 ssid  $4 channel  $5 bssid(optional)  $6 extra-bss-block
  local path="$1" iface="$2" ssid="$3" channel="$4" bssid="$5" extra="${6:-}"
  {
    echo "interface=${iface}"
    echo "driver=nl80211"
    echo "country_code=${COUNTRY}"
    echo "ieee80211d=1"
    echo "hw_mode=g"
    echo "channel=${channel}"
    echo "ssid=${ssid}"
    echo "auth_algs=1"
    echo "wmm_enabled=1"
    echo "macaddr_acl=0"
    echo "ignore_broadcast_ssid=0"
    [ -n "$bssid" ] && echo "bssid=${bssid}"
    # Open network on purpose: the lure must be trivially joinable so the
    # association is observable. No WPA block.
    [ -n "$extra" ] && printf '%s\n' "$extra"
  } > "$path"
}

write_dnsmasq_conf() {
  # $1 path  $2 iface  $3 subnet(a.b.c)
  local path="$1" iface="$2" net="$3"
  cat > "$path" <<EOF
interface=${iface}
bind-interfaces
except-interface=lo
dhcp-range=${net}.50,${net}.150,255.255.255.0,12h
dhcp-option=3,${net}.1
dhcp-option=6,${net}.1
# Sinkhole DNS: resolve everything to the AP so the client stays contained.
address=/#/${net}.1
log-dhcp
log-queries
dhcp-leasefile=${RUN_DIR}/${iface}.leases
pid-file=${RUN_DIR}/dnsmasq-${iface}.pid
EOF
}

# ----------------------------------------------------------------------------- #
# Interface bring-up                                                             #
# ----------------------------------------------------------------------------- #
free_iface() {
  local iface="$1"
  # Stop NetworkManager / wpa_supplicant from managing this iface.
  if command -v nmcli >/dev/null 2>&1; then
    nmcli dev set "$iface" managed no >/dev/null 2>&1 || true
  fi
  systemctl stop "wpa_supplicant@${iface}.service" >/dev/null 2>&1 || true
  pkill -f "wpa_supplicant.*${iface}" >/dev/null 2>&1 || true
}

configure_iface() {
  local iface="$1" net="$2"
  ip link set "$iface" down
  ip addr flush dev "$iface"
  ip link set "$iface" up
  ip addr add "${net}.1/24" dev "$iface"
}

start_ap() {
  # $1 tag  $2 iface  $3 ssid  $4 channel  $5 subnet  $6 bssid
  local tag="$1" iface="$2" ssid="$3" channel="$4" net="$5" bssid="$6"
  local hconf="${RUN_DIR}/hostapd-${tag}.conf"
  local dconf="${RUN_DIR}/dnsmasq-${tag}.conf"

  free_iface "$iface"
  configure_iface "$iface" "$net"

  write_hostapd_conf "$hconf" "$iface" "$ssid" "$channel" "$bssid"
  write_dnsmasq_conf "$dconf" "$iface" "$net"

  log "[$tag] hostapd  → SSID='${ssid}' ch=${channel} iface=${iface} ${bssid:+bssid=$bssid}"
  hostapd -B -P "${RUN_DIR}/hostapd-${tag}.pid" -f "${LOG_DIR}/hostapd-${tag}.log" "$hconf" \
    || die "[$tag] hostapd failed — see ${LOG_DIR}/hostapd-${tag}.log"

  log "[$tag] dnsmasq  → DHCP ${net}.50-150 gw ${net}.1"
  dnsmasq -C "$dconf" --log-facility="${LOG_DIR}/dnsmasq-${tag}.log" \
    || die "[$tag] dnsmasq failed"

  ok "[$tag] up."
}

# ----------------------------------------------------------------------------- #
# Commands                                                                       #
# ----------------------------------------------------------------------------- #
cmd_start() {
  require_root
  check_deps
  mkdir -p "$RUN_DIR" "$LOG_DIR"

  rfkill unblock wlan || true
  iw reg set "$COUNTRY" || true

  iface_exists "$ROGUE_IFACE" || die "Rogue iface '$ROGUE_IFACE' not found."

  local single=0
  if ! iface_exists "$HONEYPOT_IFACE" || [ "$HONEYPOT_IFACE" = "$ROGUE_IFACE" ]; then
    single=1
    warn "Only one radio available — running both SSIDs as multi-BSS on ${ROGUE_IFACE}."
    warn "Both APs will share channel ${ROGUE_CHANNEL}."
  fi

  if [ "$single" -eq 0 ]; then
    start_ap rogue    "$ROGUE_IFACE"    "$ROGUE_SSID"    "$ROGUE_CHANNEL"    "$ROGUE_SUBNET"    "$ROGUE_BSSID"
    start_ap honeypot "$HONEYPOT_IFACE" "$HONEYPOT_SSID" "$HONEYPOT_CHANNEL" "$HONEYPOT_SUBNET" "$HONEYPOT_BSSID"
  else
    # Multi-BSS: rogue is the primary BSS, honeypot is a bss= block on the same PHY.
    free_iface "$ROGUE_IFACE"
    configure_iface "$ROGUE_IFACE" "$ROGUE_SUBNET"
    local vif="${ROGUE_IFACE}_1"
    local hp_bssid="${HONEYPOT_BSSID:-$(derive_bssid "$ROGUE_IFACE" ff)}"
    local extra
    extra="$(cat <<EOF
bss=${vif}
ssid=${HONEYPOT_SSID}
bssid=${hp_bssid}
ignore_broadcast_ssid=0
EOF
)"
    local hconf="${RUN_DIR}/hostapd-multi.conf"
    write_hostapd_conf "$hconf" "$ROGUE_IFACE" "$ROGUE_SSID" "$ROGUE_CHANNEL" "$ROGUE_BSSID" "$extra"

    log "[multi] hostapd → rogue='${ROGUE_SSID}' + honeypot='${HONEYPOT_SSID}' ch=${ROGUE_CHANNEL}"
    hostapd -B -P "${RUN_DIR}/hostapd-multi.pid" -f "${LOG_DIR}/hostapd-multi.log" "$hconf" \
      || die "[multi] hostapd failed — see ${LOG_DIR}/hostapd-multi.log"

    # honeypot vif gets its own subnet + DHCP once hostapd creates it
    sleep 1
    ip addr add "${HONEYPOT_SUBNET}.1/24" dev "$vif" 2>/dev/null || true
    write_dnsmasq_conf "${RUN_DIR}/dnsmasq-rogue.conf"    "$ROGUE_IFACE" "$ROGUE_SUBNET"
    write_dnsmasq_conf "${RUN_DIR}/dnsmasq-honeypot.conf" "$vif"         "$HONEYPOT_SUBNET"
    dnsmasq -C "${RUN_DIR}/dnsmasq-rogue.conf"    --log-facility="${LOG_DIR}/dnsmasq-rogue.log"
    dnsmasq -C "${RUN_DIR}/dnsmasq-honeypot.conf" --log-facility="${LOG_DIR}/dnsmasq-honeypot.log"
    ok "[multi] up."
  fi

  echo
  ok "APs are live. Detection targets:"
  echo "    ROGUE     SSID='${ROGUE_SSID}'    (unauthorized SSID on ch ${ROGUE_CHANNEL})"
  echo "    HONEYPOT  SSID='${HONEYPOT_SSID}' (evil twin${HONEYPOT_BSSID:+, spoofed BSSID $HONEYPOT_BSSID})"
  echo
  echo "  Watch lures:   sudo $0 watch"
  echo "  Tear down:     sudo $0 stop"
}

cmd_stop() {
  require_root
  log "Stopping hostapd / dnsmasq…"
  if [ -d "$RUN_DIR" ]; then
    for pf in "$RUN_DIR"/*.pid; do
      [ -e "$pf" ] || continue
      kill "$(cat "$pf")" >/dev/null 2>&1 || true
    done
  fi
  pkill -f "hostapd .*${RUN_DIR}" >/dev/null 2>&1 || true
  pkill -f "dnsmasq -C ${RUN_DIR}" >/dev/null 2>&1 || true

  for iface in "$ROGUE_IFACE" "$HONEYPOT_IFACE"; do
    iface_exists "$iface" || continue
    ip addr flush dev "$iface" 2>/dev/null || true
    ip link set "$iface" down 2>/dev/null || true
    if command -v nmcli >/dev/null 2>&1; then
      nmcli dev set "$iface" managed yes >/dev/null 2>&1 || true
    fi
  done
  ok "Stopped. Wi-Fi interfaces released back to the OS."
}

cmd_status() {
  require_root
  echo "== hostapd / dnsmasq =="
  pgrep -af 'hostapd|dnsmasq' | grep -E "$RUN_DIR" || echo "  (none running)"
  echo
  echo "== Interfaces =="
  for iface in "$ROGUE_IFACE" "$HONEYPOT_IFACE" "${ROGUE_IFACE}_1"; do
    iface_exists "$iface" && ip -br addr show "$iface"
  done
  echo
  echo "== Associated stations =="
  for iface in "$ROGUE_IFACE" "$HONEYPOT_IFACE" "${ROGUE_IFACE}_1"; do
    iface_exists "$iface" || continue
    local n; n="$(iw dev "$iface" station dump 2>/dev/null | grep -c '^Station' || true)"
    printf '  %-10s %s station(s)\n' "$iface" "${n:-0}"
  done
  echo
  echo "== DHCP leases =="
  cat "$RUN_DIR"/*.leases 2>/dev/null || echo "  (none yet)"
}

cmd_watch() {
  require_root
  log "Tailing associations + DHCP leases (Ctrl-C to stop)…"
  tail -F "$LOG_DIR"/hostapd-*.log "$LOG_DIR"/dnsmasq-*.log 2>/dev/null \
    | grep --line-buffered -Ei 'associat|authenticat|deauth|disassoc|DHCP(ACK|DISCOVER|REQUEST)|leased'
}

# ----------------------------------------------------------------------------- #
main() {
  case "${1:-}" in
    start)  cmd_start  ;;
    stop)   cmd_stop   ;;
    status) cmd_status ;;
    watch)  cmd_watch  ;;
    *) cat >&2 <<EOF
rogue-honeypot-ap.sh — lab rogue + honeypot AP simulator (Raspberry Pi 4)

Usage: sudo $0 {start|stop|status|watch}

  start   Bring up the rogue and honeypot APs
  stop    Tear down and restore Wi-Fi to the OS
  status  Show interfaces, associated stations, DHCP leases
  watch   Live tail of associations and DHCP activity

Configure via env vars (see top of script), e.g.:
  sudo HONEYPOT_SSID="Corp-WiFi" HONEYPOT_CHANNEL=6 $0 start
EOF
      exit 1 ;;
  esac
}
main "$@"
