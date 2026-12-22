#!/bin/bash
# Update-safe Active-Standby Ethernet -> Wi-Fi failover daemon for NanoKVM Pro
#
# Behavior:
#   - Only ONE interface holds the IP at a time (zero ARP flux / zero asymmetric routing).
#   - Primary:  eth0 (uses static IP/gateway from /boot/eth.nodhcp if present, else DHCP).
#   - Failover: wlan0 automatically associates using saved wpa_supplicant credentials
#               and takes over the EXACT same static IP (or DHCP if no /boot/eth.nodhcp)
#               when eth0 loses link for >= FAILOVER_DOWN_CHECKS polls (~6s).
#   - Failback: When eth0 regains link, wlan0 is cleanly parked and eth0 retakes the IP
#               + default route + broadcasts Gratuitous ARP for immediate LAN/router update.
#   - Respects NanoKVM Wi-Fi AP hotspot mode (hostapd) and manual wifi.sh connects.
#
# Install on NanoKVM Pro:
#   /root/kvm/kvm-net-failover.sh
#   /etc/systemd/system/kvm-net-failover.service

set -u

ETH_IFACE="${ETH_IFACE:-eth0}"
WIFI_IFACE="${WIFI_IFACE:-wlan0}"
POLL_INTERVAL="${POLL_INTERVAL:-3}"
FAILOVER_DOWN_CHECKS="${FAILOVER_DOWN_CHECKS:-2}"
FAILBACK_UP_CHECKS="${FAILBACK_UP_CHECKS:-2}"
NODHCP_FILE="${NODHCP_FILE:-/boot/eth.nodhcp}"
WPA_CONF="${WPA_CONF:-/etc/wpa_supplicant/wpa_supplicant.conf}"
WPA_PID_FILE="${WPA_PID_FILE:-/dev/shm/tmp/wifi/wpa.pid}"

STATIC_CIDR=""
STATIC_IP=""
STATIC_GW=""
ACTIVE_MODE=""
ETH_DOWN_STREAK=0
ETH_UP_STREAK=0
SAVED_DNS=""

log() {
  echo "$(date '+%Y-%m-%d %H:%M:%S') [kvm-failover] $*"
}

clean_line() {
  printf '%s' "$1" | sed 's/^[[:space:]]*//;s/[[:space:]]*$//;s/\r//g'
}

calc_gw() {
  local addr="$1"
  local netid="$2"
  local a b c d ipnum mask gwnum
  IFS=. read -r a b c d <<EOF
$addr
EOF
  ipnum=$(( (a << 24) + (b << 16) + (c << 8) + d ))
  if [ "$netid" -eq 0 ]; then
    mask=0
  else
    mask=$(( (0xFFFFFFFF << (32 - netid)) & 0xFFFFFFFF ))
  fi
  gwnum=$(( (ipnum & mask) | 1 ))
  printf '%d.%d.%d.%d\n' \
    $(( (gwnum >> 24) & 255 )) \
    $(( (gwnum >> 16) & 255 )) \
    $(( (gwnum >> 8) & 255 )) \
    $(( gwnum & 255 ))
}

load_static_config() {
  STATIC_CIDR=""
  STATIC_IP=""
  STATIC_GW=""
  [ -f "$NODHCP_FILE" ] || return 0

  local raw line inet gw addr netid
  while IFS= read -r raw || [ -n "$raw" ]; do
    line="$(clean_line "$raw")"
    [ -z "$line" ] && continue
    case "$line" in \#*) continue ;; esac
    # shellcheck disable=SC2086
    set -- $line
    inet="${1:-}"
    gw="${2:-}"
    [ -z "$inet" ] && continue
    case "$inet" in
      */*)
        addr="${inet%/*}"
        netid="${inet#*/}"
        ;;
      *)
        continue
        ;;
    esac
    [ -z "$gw" ] && gw="$(calc_gw "$addr" "$netid")"
    STATIC_CIDR="$inet"
    STATIC_IP="$addr"
    STATIC_GW="$gw"
    return 0
  done < "$NODHCP_FILE"
}

capture_dns_hint() {
  if [ -n "$SAVED_DNS" ]; then
    return 0
  fi
  if command -v resolvectl >/dev/null 2>&1; then
    local found
    found="$(resolvectl dns 2>/dev/null | grep -oE '([0-9]{1,3}\.){3}[0-9]{1,3}' | grep -vE '^127\.' | head -n 2 | tr '\n' ' ' | sed 's/ *$//')"
    if [ -n "$found" ]; then
      SAVED_DNS="$found"
      return 0
    fi
  fi
  if [ -f /etc/resolv.conf ]; then
    local found
    found="$(awk '/^nameserver[ \t]+/{print $2}' /etc/resolv.conf | grep -vE '^127\.' | head -n 2 | tr '\n' ' ' | sed 's/ *$//')"
    if [ -n "$found" ]; then
      SAVED_DNS="$found"
    fi
  fi
}

apply_arp_sysctls() {
  local iface
  for iface in all default "$ETH_IFACE" "$WIFI_IFACE"; do
    [ -w "/proc/sys/net/ipv4/conf/$iface/arp_ignore" ] && echo 1 > "/proc/sys/net/ipv4/conf/$iface/arp_ignore" 2>/dev/null || true
    [ -w "/proc/sys/net/ipv4/conf/$iface/arp_announce" ] && echo 2 > "/proc/sys/net/ipv4/conf/$iface/arp_announce" 2>/dev/null || true
  done
}

is_hotspot_active() {
  pgrep -x hostapd >/dev/null 2>&1
}

is_manual_wifi_busy() {
  pgrep -f 'wifi\.sh.*(connect_start|enterprise_connect|ap_start)' >/dev/null 2>&1
}

eth_has_carrier() {
  [ -d "/sys/class/net/$ETH_IFACE" ] || return 1
  local flags
  flags="$(cat "/sys/class/net/$ETH_IFACE/flags" 2>/dev/null || echo 0)"
  if [ $(( flags & 1 )) -eq 0 ]; then
    # Keep interface administratively UP so the PHY continues detecting cable plug-in
    ip link set dev "$ETH_IFACE" up 2>/dev/null || true
    sleep 0.2
  fi
  [ "$(cat "/sys/class/net/$ETH_IFACE/carrier" 2>/dev/null || echo 0)" = "1" ]
}

iface_ipv4s() {
  ip -4 -o addr show dev "$1" 2>/dev/null | awk '{print $4}'
}

iface_has_exact_cidr() {
  local iface="$1"
  local want="$2"
  local addrs
  addrs="$(iface_ipv4s "$iface")"
  [ "$addrs" = "$want" ]
}

default_route_dev() {
  ip -4 route show default 2>/dev/null | awk '/^default/{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}'
}

send_garp() {
  local iface="$1"
  local ip_addr="$2"
  local gw="$3"
  [ -n "$ip_addr" ] || return 0
  if command -v arping >/dev/null 2>&1; then
    # Thomas Habets arping (NanoKVM Pro): -U unsolicited request, -P -U unsolicited reply
    arping -i "$iface" -U -c 2 -W 0.2 -S "$ip_addr" "$ip_addr" >/dev/null 2>&1 || true
    arping -i "$iface" -P -U -c 2 -W 0.2 -S "$ip_addr" "$ip_addr" >/dev/null 2>&1 || true
  fi
  if [ -n "$gw" ]; then
    ping -I "$iface" -c 1 -W 1 "$gw" >/dev/null 2>&1 || true
  fi
}

apply_dns_for_iface() {
  local iface="$1"
  local dns_list="${SAVED_DNS:-$STATIC_GW}"
  [ -n "$dns_list" ] || return 0
  if command -v resolvectl >/dev/null 2>&1; then
    # shellcheck disable=SC2086
    resolvectl dns "$iface" $dns_list >/dev/null 2>&1 || true
  fi
}

kill_dhcp_for() {
  local iface="$1"
  pkill -f "udhcpc.*$iface" 2>/dev/null || true
  pkill -f "dhclient.*$iface" 2>/dev/null || true
}

park_wifi() {
  [ -d "/sys/class/net/$WIFI_IFACE" ] || return 0
  if is_hotspot_active || is_manual_wifi_busy; then
    return 0
  fi

  local need_action=0
  if [ -n "$(iface_ipv4s "$WIFI_IFACE")" ]; then
    need_action=1
  fi
  if [ -S "/run/wpa_supplicant/$WIFI_IFACE" ]; then
    local st
    st="$(wpa_cli -i "$WIFI_IFACE" status 2>/dev/null | awk -F= '/^wpa_state=/{print $2}')"
    if [ -n "$st" ] && [ "$st" != "DISCONNECTED" ] && [ "$st" != "INACTIVE" ] && [ "$st" != "INTERFACE_DISABLED" ]; then
      need_action=1
    fi
  fi
  if [ "$(default_route_dev)" = "$WIFI_IFACE" ]; then
    need_action=1
  fi

  [ "$need_action" -eq 0 ] && return 0

  log "Parking $WIFI_IFACE (standby while $ETH_IFACE is active)"
  kill_dhcp_for "$WIFI_IFACE"
  if [ -S "/run/wpa_supplicant/$WIFI_IFACE" ]; then
    # Disconnect WITHOUT disabling/removing saved networks so failover can reconnect immediately
    wpa_cli -i "$WIFI_IFACE" disconnect >/dev/null 2>&1 || true
  fi
  ip -4 route del default dev "$WIFI_IFACE" 2>/dev/null || true
  ip -4 addr flush dev "$WIFI_IFACE" 2>/dev/null || true
  return 0
}

ensure_eth_active() {
  local force_garp="${1:-0}"
  local changed=0

  apply_arp_sysctls
  park_wifi
  ip link set dev "$ETH_IFACE" up 2>/dev/null || true

  if [ -n "$STATIC_CIDR" ]; then
    kill_dhcp_for "$ETH_IFACE"
    if ! iface_has_exact_cidr "$ETH_IFACE" "$STATIC_CIDR"; then
      log "Assigning $STATIC_CIDR to $ETH_IFACE"
      ip -4 addr flush dev "$ETH_IFACE" 2>/dev/null || true
      ip -4 addr add "$STATIC_CIDR" brd + dev "$ETH_IFACE" 2>/dev/null || true
      changed=1
    fi
    if [ -n "$STATIC_GW" ] && [ "$(default_route_dev)" != "$ETH_IFACE" ]; then
      log "Setting default route via $STATIC_GW dev $ETH_IFACE"
      ip -4 route replace default via "$STATIC_GW" dev "$ETH_IFACE" 2>/dev/null || true
      changed=1
    fi
    if [ "$changed" -eq 1 ] || [ "$force_garp" -eq 1 ]; then
      apply_dns_for_iface "$ETH_IFACE"
      send_garp "$ETH_IFACE" "$STATIC_IP" "$STATIC_GW"
    fi
  else
    # DHCP fallback if /boot/eth.nodhcp is absent
    if [ -z "$(iface_ipv4s "$ETH_IFACE")" ]; then
      log "Requesting DHCP lease on $ETH_IFACE"
      dhclient -1 "$ETH_IFACE" >/dev/null 2>&1 || true
      changed=1
    fi
    if [ "$changed" -eq 1 ] || [ "$force_garp" -eq 1 ]; then
      local cur_ip cur_gw
      cur_ip="$(iface_ipv4s "$ETH_IFACE" | head -n 1 | cut -d/ -f1)"
      cur_gw="$(ip -4 route show default dev "$ETH_IFACE" 2>/dev/null | awk '{print $3; exit}')"
      send_garp "$ETH_IFACE" "$cur_ip" "$cur_gw"
    fi
  fi
}

ensure_wpa_running() {
  [ -d "/sys/class/net/$WIFI_IFACE" ] || return 1
  ip link set dev "$WIFI_IFACE" up 2>/dev/null || true
  if [ -S "/run/wpa_supplicant/$WIFI_IFACE" ]; then
    return 0
  fi
  [ -s "$WPA_CONF" ] || return 1
  mkdir -p /run/wpa_supplicant "$(dirname "$WPA_PID_FILE")"
  log "Starting wpa_supplicant on $WIFI_IFACE"
  wpa_supplicant -D nl80211 -i "$WIFI_IFACE" -c "$WPA_CONF" -B -P "$WPA_PID_FILE" >/dev/null 2>&1 || return 1
  sleep 1
  [ -S "/run/wpa_supplicant/$WIFI_IFACE" ]
}

ensure_wifi_active() {
  local force_garp="${1:-0}"
  local changed=0

  apply_arp_sysctls

  # Ensure eth0 does not hold an IP or default route while on Wi-Fi failover
  if [ -n "$(iface_ipv4s "$ETH_IFACE")" ] || [ "$(default_route_dev)" = "$ETH_IFACE" ]; then
    log "Flushing IPv4/routes from $ETH_IFACE for Wi-Fi failover"
    kill_dhcp_for "$ETH_IFACE"
    ip -4 route del default dev "$ETH_IFACE" 2>/dev/null || true
    ip -4 addr flush dev "$ETH_IFACE" 2>/dev/null || true
  fi

  if is_hotspot_active; then
    return 0
  fi

  if ! ensure_wpa_running; then
    log "Cannot start $WIFI_IFACE failover (no driver or no $WPA_CONF)"
    return 1
  fi

  local st
  st="$(wpa_cli -i "$WIFI_IFACE" status 2>/dev/null | awk -F= '/^wpa_state=/{print $2}')"
  if [ "$st" != "COMPLETED" ]; then
    log "Connecting $WIFI_IFACE for failover..."
    wpa_cli -i "$WIFI_IFACE" enable_network all >/dev/null 2>&1 || true
    wpa_cli -i "$WIFI_IFACE" reconnect >/dev/null 2>&1 || true
    local i=0
    while [ "$i" -lt 20 ]; do
      if eth_has_carrier; then
        log "$ETH_IFACE link returned while waiting for $WIFI_IFACE; aborting failover"
        return 2
      fi
      st="$(wpa_cli -i "$WIFI_IFACE" status 2>/dev/null | awk -F= '/^wpa_state=/{print $2}')"
      if [ "$st" = "COMPLETED" ]; then
        changed=1
        break
      fi
      sleep 1
      i=$(( i + 1 ))
    done
    if [ "$st" != "COMPLETED" ]; then
      log "$WIFI_IFACE did not associate yet (state=${st:-unknown}); will retry"
      return 1
    fi
    log "$WIFI_IFACE associated"
  fi

  if [ -n "$STATIC_CIDR" ]; then
    kill_dhcp_for "$WIFI_IFACE"
    if ! iface_has_exact_cidr "$WIFI_IFACE" "$STATIC_CIDR"; then
      log "Assigning failover IP $STATIC_CIDR to $WIFI_IFACE"
      ip -4 addr flush dev "$WIFI_IFACE" 2>/dev/null || true
      ip -4 addr add "$STATIC_CIDR" brd + dev "$WIFI_IFACE" 2>/dev/null || true
      changed=1
    fi
    if [ -n "$STATIC_GW" ] && [ "$(default_route_dev)" != "$WIFI_IFACE" ]; then
      log "Setting failover default route via $STATIC_GW dev $WIFI_IFACE"
      ip -4 route replace default via "$STATIC_GW" dev "$WIFI_IFACE" 2>/dev/null || true
      changed=1
    fi
    if [ "$changed" -eq 1 ] || [ "$force_garp" -eq 1 ]; then
      apply_dns_for_iface "$WIFI_IFACE"
      send_garp "$WIFI_IFACE" "$STATIC_IP" "$STATIC_GW"
    fi
  else
    # DHCP fallback if /boot/eth.nodhcp is absent
    if [ -z "$(iface_ipv4s "$WIFI_IFACE")" ]; then
      log "Requesting DHCP lease on $WIFI_IFACE"
      udhcpc -n -q -i "$WIFI_IFACE" -s /kvmcomm/scripts/udhcpc.script >/dev/null 2>&1 || true
      changed=1
    fi
    if [ "$changed" -eq 1 ] || [ "$force_garp" -eq 1 ]; then
      local cur_ip cur_gw
      cur_ip="$(iface_ipv4s "$WIFI_IFACE" | head -n 1 | cut -d/ -f1)"
      cur_gw="$(ip -4 route show default dev "$WIFI_IFACE" 2>/dev/null | awk '{print $3; exit}')"
      send_garp "$WIFI_IFACE" "$cur_ip" "$cur_gw"
    fi
  fi
  return 0
}

print_status() {
  load_static_config
  echo "Static config ($NODHCP_FILE): CIDR=${STATIC_CIDR:-<dhcp>} GW=${STATIC_GW:-<auto>}"
  echo "eth0 carrier:  $(cat "/sys/class/net/$ETH_IFACE/carrier" 2>/dev/null || echo n/a)"
  echo "eth0 IPv4:     $(iface_ipv4s "$ETH_IFACE" | tr '\n' ' ')"
  echo "wlan0 IPv4:    $(iface_ipv4s "$WIFI_IFACE" | tr '\n' ' ')"
  if [ -S "/run/wpa_supplicant/$WIFI_IFACE" ]; then
    echo "wlan0 wpa:     $(wpa_cli -i "$WIFI_IFACE" status 2>/dev/null | grep -E '^(wpa_state|ssid)=' | tr '\n' ' ')"
  else
    echo "wlan0 wpa:     stopped"
  fi
  echo "Routes:"
  ip -4 route show
}

if [ "${1:-}" = "--status" ]; then
  print_status
  exit 0
fi

trap 'log "Stopping failover daemon"; exit 0' INT TERM

load_static_config
capture_dns_hint
apply_arp_sysctls
log "Started (eth=$ETH_IFACE wifi=$WIFI_IFACE static=${STATIC_CIDR:-dhcp} gw=${STATIC_GW:-auto} dns=${SAVED_DNS:-auto})"

while true; do
  load_static_config
  capture_dns_hint

  if eth_has_carrier; then
    ETH_DOWN_STREAK=0
    ETH_UP_STREAK=$(( ETH_UP_STREAK + 1 ))
    if [ "$ACTIVE_MODE" != "eth" ]; then
      if [ -z "$ACTIVE_MODE" ] || [ "$ETH_UP_STREAK" -ge "$FAILBACK_UP_CHECKS" ]; then
        log "Switching active interface -> $ETH_IFACE"
        ACTIVE_MODE="eth"
        ensure_eth_active 1
      fi
    else
      ensure_eth_active 0
    fi
  else
    ETH_UP_STREAK=0
    ETH_DOWN_STREAK=$(( ETH_DOWN_STREAK + 1 ))
    if [ "$ACTIVE_MODE" != "wifi" ]; then
      if [ "$ETH_DOWN_STREAK" -ge "$FAILOVER_DOWN_CHECKS" ]; then
        log "$ETH_IFACE link down for $(( ETH_DOWN_STREAK * POLL_INTERVAL ))s -> failing over to $WIFI_IFACE"
        if ensure_wifi_active 1; then
          ACTIVE_MODE="wifi"
        fi
      fi
    else
      ensure_wifi_active 0 || true
    fi
  fi

  sleep "$POLL_INTERVAL"
done
