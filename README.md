# Rogue + Honeypot AP simulator (Raspberry Pi 4)

A lab harness that stands up two **detection targets** so you can exercise
rogue/honeypot-AP detection in a WIDS or in the Meter observability client:

| AP | What it is | Signal your detector should catch |
|----|------------|-----------------------------------|
| **Rogue** | An unauthorized open SSID (`FreeWiFi-Rogue`) that has no business on the network | An unknown BSSID/SSID beaconing on-channel |
| **Honeypot** | An **evil twin** cloning a legitimate SSID (`Corp-Guest`) on a spoofed BSSID | A *known* SSID advertised by an *unexpected* BSSID |

Both APs beacon normally and hand out DHCP so a test client can associate.
Associations and leases are logged so you can see exactly what a lured client
looks like on the wire.

> This is a **target**, not an attack tool. It deliberately has **no** captive
> portal, credential form, upstream NAT, or client MITM. It only emits the RF
> and DHCP signals a detector is supposed to notice. DNS is sinkholed to the AP
> so any client that joins stays contained.

## ⚠️ Authorized use only

Run this only on RF spectrum and networks you own or are explicitly authorized
to test, in an **isolated lab**. Broadcasting a clone of an SSID you don't
control, or transmitting where you lack authorization, is illegal in most
jurisdictions. Keep TX power low and the lab physically contained.

## Hardware

- Raspberry Pi 4, Raspberry Pi OS / Debian **bookworm**.
- **Recommended: two radios** so each AP gets a clean interface:
  - `wlan0` — built-in Broadcom → rogue
  - `wlan1` — USB adapter that supports **AP / master mode** → honeypot
    (verify with `iw list | grep -A10 'Supported interface modes'` → look for `* AP`)
- **One radio also works, with a caveat**: the Pi's built-in Broadcom driver
  (`brcmfmac`) **cannot run two APs at the same time** — attempting it fails with
  `Failed to create interface wlan0_1: -16 (Device or resource busy)`. So on a
  single radio the script **alternates** the two SSIDs on a timer (`DWELL`
  seconds each, default 45). A WIDS that scans/sweeps still observes both APs
  over time; a client only ever sees one at any instant. For truly simultaneous
  APs, add a USB adapter.

## Install deps

```bash
sudo apt update
sudo apt install -y hostapd dnsmasq iw rfkill iproute2 ethtool
# hostapd/dnsmasq ship masked; we run them directly, so leave the services off:
sudo systemctl disable --now hostapd dnsmasq 2>/dev/null || true
```

(`ethtool` is optional — used to restore the hardware MAC after BSSID spoofing.)

## Run

```bash
sudo ./rogue-honeypot-ap.sh start     # two radios → simultaneous; one radio → alternating
sudo ./rogue-honeypot-ap.sh watch     # live tail of associations + DHCP (run in a 2nd shell)
sudo ./rogue-honeypot-ap.sh status    # interfaces, associated stations, leases
sudo ./rogue-honeypot-ap.sh stop      # tear down, restore Wi-Fi to the OS
sudo DWELL=30 ./rogue-honeypot-ap.sh cycle   # force single-radio alternating, 30s each
```

> On a single radio, `start`/`cycle` run in the **foreground** (they hold the
> terminal to alternate the two SSIDs). Run `watch` from a second shell, and
> `stop` from a third — or just Ctrl-C the cycle, which tears down cleanly.

### Make the honeypot a convincing twin

To clone one of your own networks, match its SSID (and usually its channel), and
optionally spoof the BSSID:

```bash
sudo HONEYPOT_SSID="Meter-Corp" \
     HONEYPOT_CHANNEL=6 \
     HONEYPOT_BSSID="de:ad:be:ef:00:66" \
     ./rogue-honeypot-ap.sh start
```

## Configuration (env vars)

| Var | Default | Meaning |
|-----|---------|---------|
| `COUNTRY` | `US` | Regulatory domain — **set to yours** |
| `ROGUE_IFACE` / `ROGUE_SSID` / `ROGUE_CHANNEL` | `wlan0` / `FreeWiFi-Rogue` / `1` | Rogue AP |
| `ROGUE_SUBNET` | `10.13.37` | /24, AP takes `.1` |
| `HONEYPOT_IFACE` / `HONEYPOT_SSID` / `HONEYPOT_CHANNEL` | `wlan1` / `Corp-Guest` / `6` | Honeypot AP |
| `HONEYPOT_BSSID` | *(auto)* | Spoofed BSSID of the twin |
| `HONEYPOT_SUBNET` | `10.66.66` | /24, AP takes `.1` |

## What to look for in your observability client

- **Rogue**: a beacon whose BSSID isn't in your known-AP inventory. Match on
  SSID *not* in the sanctioned list, or BSSID OUI/allowlist misses.
- **Honeypot / evil twin**: a sanctioned SSID appearing on a BSSID (or channel,
  or with weaker/open security) that doesn't match your inventory for that SSID —
  the classic same-name / different-BSSID mismatch.
- **Lure confirmation**: a station association in `hostapd-*.log` followed by a
  `DHCPACK` in `dnsmasq-*.log` = a client actually joined the fake AP.

Logs live in `/var/log/rogue-honeypot-ap/`, runtime state in `/run/rogue-honeypot-ap/`.

## Troubleshooting

- **`hostapd failed`** — read `/var/log/rogue-honeypot-ap/hostapd-*.log`. Common
  causes: interface doesn't support AP mode, wrong `COUNTRY`, or `rfkill` soft
  block (`sudo rfkill unblock wlan`).
- **Interface won't come up** — NetworkManager may still own it. The script tries
  `nmcli dev set <iface> managed no`; confirm with `nmcli dev status`.
- **No client can join** — check the channel is legal for your `COUNTRY` and the
  client is in range; open auth means no password is needed.

## Pi Script Manager

This repo is also a single-script *source* for the Pi Script Manager (`manifest.json` at the
root, script `rogue-honeypot-ap`, category *fault*, admin-only). The Manager runs it as a fault,
so it always reverts on time: from the Manager, by the Pi's own timer, after 120 s without the
Manager, or at boot.

- `pimgr_apply.sh` starts `rogue-honeypot-ap.sh cycle` as its own systemd unit
  (`pimgr-rogueap-<job>`) and returns once the first AP is up.
- `pimgr_revert.sh` stops that unit, runs `rogue-honeypot-ap.sh stop` (restores the MAC and hands
  the interface back to NetworkManager) and reports client associations and DHCP leases.
- `mode`: `alternate` (rogue and honeypot take turns every `dwell_s`), `rogue` or `honeypot` only.
- While it runs, the Manager's host firewall lets DHCP/DNS in on the AP interface; revert closes it.
- Logs per job: `/var/log/rogue-honeypot-ap/<job id>/`.
- Needs `hostapd` and `dnsmasq-base` (the Manager's `fault-injector` profile installs them).
