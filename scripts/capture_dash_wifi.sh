#!/usr/bin/env bash
# Record the Wi-Fi between the phone and the dash, from a Linux laptop (Zorin/Ubuntu, iwlwifi).
#
# Passive: the laptop only listens (monitor mode) on the dash's channel. It never joins the dash
# network. Decrypt later with the QR's password (WPA2-PSK); that needs the 4-way handshake, so
# START THIS BEFORE THE PHONE CONNECTS and connect the phone afresh for each app.
#
# Once, with internet:  sudo apt update && sudo apt install -y iw tcpdump tshark
# In the garage:        sudo bash capture_dash_wifi.sh [SSID] [output folder]
# Test option:          sudo env FORCE_WIDTH=HT20|HT40+|HT40- bash capture_dash_wifi.sh ...
# Stop with Ctrl+C: the Wi-Fi card goes back to normal by itself.
#
# v3 (11 Dec 2026): the garage run found the dash on channel 36 from the scan list but then heard
# nothing. So: flush the scan cache, scan afresh, and before recording check that the dash's own
# beacons are actually heard on that channel; if not, scan again (the Wi-Fi Direct group can move).
set -u

SSID="${1:-DIRECT-VOGE-009936}"
OUT_DIR="${2:-$HOME/dash-capture}"
if [ -n "${SUDO_USER:-}" ] && [ -z "${2:-}" ]; then
    OUT_DIR="$(getent passwd "$SUDO_USER" | cut -d: -f6)/dash-capture"
fi
ATTEMPTS=5

say() { printf '\n>>> %s\n' "$*"; }
die() { printf '\n!!! %s\n' "$*" >&2; exit 1; }

[ "$(id -u)" -eq 0 ] || die "Run it with sudo:  sudo bash $0"
for tool in iw tcpdump ip timeout; do
    command -v "$tool" >/dev/null || die "Missing $tool. Install once with internet:  sudo apt install -y iw tcpdump tshark"
done

IF="$(iw dev | awk '$1=="Interface"{print $2; exit}')"
[ -n "$IF" ] || die "No Wi-Fi card found (iw dev shows nothing)."
PHY="$(iw dev | awk -v want="$IF" '/^phy#/{p=$1} $1=="Interface" && $2==want {sub("#","",p); print p; exit}')"
MON=mon0
say "Wi-Fi card: $IF ($PHY), monitor interface: $MON"

restore() {
    say "Putting the Wi-Fi card back to normal..."
    iw dev "$MON" del 2>/dev/null
    ip link set "$IF" down 2>/dev/null
    iw dev "$IF" set type managed 2>/dev/null
    ip link set "$IF" up 2>/dev/null
    systemctl start wpa_supplicant NetworkManager 2>/dev/null
    sleep 2
    command -v nmcli >/dev/null && nmcli device set "$IF" managed yes >/dev/null 2>&1
}
trap restore EXIT

# Nothing else may drive the card (otherwise it scans/hops and monitor hears nothing).
say "Stopping NetworkManager and wpa_supplicant (no internet until Ctrl+C)"
systemctl stop NetworkManager wpa_supplicant 2>/dev/null
pkill -x wpa_supplicant 2>/dev/null
sleep 1

to_managed() {
    iw dev "$MON" del 2>/dev/null
    ip link set "$IF" down 2>/dev/null
    iw dev "$IF" set type managed 2>/dev/null
    ip link set "$IF" up 2>/dev/null
}

# Fresh scan (cache flushed). Sets FREQ BSSID WIDTH_ARGS SIGNAL, or returns 1.
find_dash() {
    to_managed
    local scan="" try
    for try in 1 2 3 4; do
        scan="$(iw dev "$IF" scan flush 2>/dev/null | awk -v ssid="$SSID" '
            /^BSS /            { if (hit) exit; block = "" }
            { block = block "\n" $0 }
            $1=="SSID:" && $2==ssid { hit = 1 }
            END { if (hit) print block }')"
        [ -n "$scan" ] && break
        echo "   $SSID not seen yet (scan $try/4)..."
        sleep 2
    done
    [ -n "$scan" ] || return 1
    FREQ="$(printf '%s\n' "$scan" | awk '$1=="freq:"{print int($2); exit}')"
    BSSID="$(printf '%s\n' "$scan" | awk '/^BSS /{sub(/\(.*/,"",$2); print $2; exit}')"
    SIGNAL="$(printf '%s\n' "$scan" | awk '$1=="signal:"{print $2" "$3; exit}')"
    local sec vhtw vhtc
    sec="$(printf '%s\n' "$scan" | awk -F': ' '/secondary channel offset/{print $2; exit}')"
    vhtw="$(printf '%s\n' "$scan" | awk -F': ' '/\* channel width: [0-9] \(/{print $2; exit}')"
    vhtc="$(printf '%s\n' "$scan" | awk -F': ' '/center freq segment 1/{print $2; exit}')"
    WIDTH_ARGS=""
    case "$vhtw" in
        1*) if [ -n "$vhtc" ] && [ "$vhtc" != "0" ]; then WIDTH_ARGS="80 $((5000 + 5 * vhtc))"; fi ;;
    esac
    if [ -z "$WIDTH_ARGS" ]; then
        case "$sec" in
            above) WIDTH_ARGS="HT40+" ;;
            below) WIDTH_ARGS="HT40-" ;;
            *)     WIDTH_ARGS="HT20" ;;
        esac
    fi
    [ -n "${FORCE_WIDTH:-}" ] && WIDTH_ARGS="$FORCE_WIDTH"
    say "Dash: BSSID $BSSID  freq $FREQ MHz  signal ${SIGNAL:-?}  width $WIDTH_ARGS"
    return 0
}

# v4: a separate monitor interface (airmon-ng style). Turning wlo1 itself into monitor left the
# radio on its old channel (home ch 52 worked, ch 36 / 149 heard 1 frame) whatever "iw info" said.
to_monitor() {
    ip link set "$IF" down || return 1
    iw dev "$MON" del 2>/dev/null
    iw phy "$PHY" interface add "$MON" type monitor || die "This card refused a monitor interface."
    ip link set "$MON" up || return 1
    # shellcheck disable=SC2086
    iw dev "$MON" set freq "$FREQ" $WIDTH_ARGS 2>/dev/null \
        || { echo "   $WIDTH_ARGS refused, using HT20"; iw dev "$MON" set freq "$FREQ" HT20; }
}

# Which frequencies do the frames we hear really come from? (radiotap; tells a radio left elsewhere)
heard_freqs() {
    timeout 3 tcpdump -i "$MON" -nn -c 200 2>/dev/null | grep -oE '[0-9]{4} MHz' | sort | uniq -c | sort -rn | head -4 \
        | awk '{print "      " $1 " frames on " $2 " MHz"}'
}

# How many frames sent by the dash do we hear in 4 s? (beacons alone are ~40; under 5 = not really hearing it)
dash_frames() {
    timeout 4 tcpdump -i "$MON" -nn -c 20 "wlan addr2 $BSSID" 2>/dev/null | wc -l
}

OK=""
for attempt in $(seq 1 $ATTEMPTS); do
    say "Attempt $attempt/$ATTEMPTS: looking for $SSID (dash on, ignition on)"
    if ! find_dash; then
        echo "   $SSID not found."
        continue
    fi
    to_monitor || continue
    iw dev "$MON" info | awk '/type|channel/{print "   " $0}'
    echo "   all frames heard in 3 s, by frequency:"
    F="$(heard_freqs)"; echo "${F:-      none at all}"
    HEARD="$(dash_frames)"
    echo "   frames from the dash heard in 4 s: $HEARD"
    if [ "${HEARD:-0}" -ge 5 ]; then OK=1; break; fi
    # Same channel at 40 MHz before giving up on this scan (some drivers dislike HT20 monitor).
    if [ "$WIDTH_ARGS" = "HT20" ]; then
        for w in HT40+ HT40-; do
            iw dev "$MON" set freq "$FREQ" "$w" 2>/dev/null || continue
            HEARD="$(dash_frames)"
            echo "   at $w: $HEARD"
            if [ "${HEARD:-0}" -ge 5 ]; then WIDTH_ARGS="$w"; OK=1; break; fi
        done
        [ -n "$OK" ] && break
    fi
    echo "   nothing from the dash on $FREQ MHz, scanning again..."
done
[ -n "$OK" ] || die "Could not hear the dash after $ATTEMPTS attempts. Send Claude this whole screen."
say "Hearing the dash on $FREQ MHz ($WIDTH_ARGS)"

# Record everything on the channel (no filter; the dash is $BSSID, we filter when reading).
mkdir -p "$OUT_DIR"
FILE="$OUT_DIR/dash-$(date +%Y%m%d-%H%M%S).pcap"
cat <<EOF

=====================================================================
 RECORDING to $FILE
 (dash $BSSID on $FREQ MHz)

 Now, in this order:
   1. Phone: Carbit -> connect to the bike. Photo. Wait 30 s. Disconnect.
   2. Phone: RideScreen -> Connect. Photo after 30 s. Disconnect.
   3. Here: press Ctrl+C.
=====================================================================

EOF
tcpdump -i "$MON" -s 0 -U -w "$FILE" &
TCPDUMP=$!
( sleep 8
  echo; echo ">>> still recording: $(stat -c %s "$FILE" 2>/dev/null || echo 0) bytes so far" ) &
trap 'kill -INT $TCPDUMP 2>/dev/null' INT
wait $TCPDUMP
trap - INT

[ -n "${SUDO_USER:-}" ] && chown -R "$SUDO_USER": "$OUT_DIR"
SIZE="$(du -h "$FILE" | cut -f1)"
say "Saved $FILE ($SIZE)"
if command -v tshark >/dev/null; then
    EAPOL="$(tshark -r "$FILE" -Y eapol 2>/dev/null | wc -l)"
    DASH="$(tshark -r "$FILE" -Y "wlan.addr == $BSSID" 2>/dev/null | wc -l)"
    echo "   frames to/from the dash: $DASH"
    echo "   handshake frames (EAPOL): $EAPOL  (need 4 per connection, so 8 or more for Carbit + RideScreen)"
fi
echo "   Tell Claude it is done."
