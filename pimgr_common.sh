# Shared by pimgr_apply.sh and pimgr_revert.sh (Pi Script Manager). Sourced, not run.
UNIT="pimgr-rogueap-${PIMGR_JOB_ID}"
LOG_DIR="/var/log/rogue-honeypot-ap/${PIMGR_JOB_ID}"
RUN_DIR="/run/rogue-honeypot-ap"
FW_TAG="pimgr-rogueap"
HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# The Manager's host firewall (table inet pimgr) drops inbound traffic by default; the test AP
# needs DHCP and DNS from its clients on the AP interface for the duration of the fault.
fw_open() {
  nft list table inet pimgr >/dev/null 2>&1 || return 0          # no Manager firewall on this Pi
  local rules=("iifname \"$PARAM_IFACE\" udp dport { 53, 67 } accept" "iifname \"$PARAM_IFACE\" tcp dport 53 accept")
  if nft list chain inet pimgr fault_input >/dev/null 2>&1; then
    for r in "${rules[@]}"; do nft add rule inet pimgr fault_input $r comment "\"$FW_TAG\""; done
  else                                                          # older setup without fault_input
    for r in "${rules[@]}"; do nft insert rule inet pimgr input $r comment "\"$FW_TAG\""; done
  fi
}

fw_close() {
  nft list table inet pimgr >/dev/null 2>&1 || return 0
  local chain h
  for chain in fault_input input; do
    nft -a list chain inet pimgr "$chain" 2>/dev/null \
      | awk -v tag="\"$FW_TAG\"" '$0 ~ tag {print $NF}' \
      | while read -r h; do nft delete rule inet pimgr "$chain" handle "$h" 2>/dev/null || true; done
  done
}

# Environment for rogue-honeypot-ap.sh: one radio, so both APs live on PARAM_IFACE.
ap_env() {
  local rs="$PARAM_ROGUE_SSID" rc="$PARAM_ROGUE_CHANNEL" rb=""
  local hs="$PARAM_HONEYPOT_SSID" hc="$PARAM_HONEYPOT_CHANNEL" hb="$PARAM_HONEYPOT_BSSID"
  local dwell="$PARAM_DWELL_S"
  case "$PARAM_MODE" in
    rogue)    hs="$rs" hc="$rc" hb=""; dwell=$((PARAM_DURATION_S + 300)) ;;   # one AP, no switching
    honeypot) rs="$hs" rc="$hc" rb="$hb"; dwell=$((PARAM_DURATION_S + 300)) ;;
  esac
  printf '%s\n' "COUNTRY=$PARAM_COUNTRY" "ROGUE_IFACE=$PARAM_IFACE" "HONEYPOT_IFACE=$PARAM_IFACE" \
    "ROGUE_SSID=$rs" "ROGUE_CHANNEL=$rc" "ROGUE_BSSID=$rb" \
    "HONEYPOT_SSID=$hs" "HONEYPOT_CHANNEL=$hc" "HONEYPOT_BSSID=$hb" \
    "DWELL=$dwell" "RUN_DIR=$RUN_DIR" "LOG_DIR=$LOG_DIR"
}
