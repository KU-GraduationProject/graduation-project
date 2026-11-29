#!/bin/sh
# Follow business subnet AND link identity across ISOLATE / RECONNECT.
# Empty capture-interface means unavailable; never fall back to management NIC.
# ZEEK_EXIT_ON_NETNS_LOSS=1 (split compose only): assume the backend netns
# was replaced if no non-loopback NIC is up for ZEEK_NETNS_LOSS_SEC.
# Exit non-zero so `restart: unless-stopped` can rejoin the backend netns.
set -eu
OBSERVE_SUBNET="${OBSERVE_SUBNET:-10.210.0.0}"
LOG_DIR="${ZEEK_LOG_DIR:-/zeek-logs}"
ZEEK_SCRIPT="${ZEEK_SCRIPT:-/opt/observer/local.zeek}"
IFACE_FILE="${ZEEK_CAPTURE_IFACE_FILE:-$LOG_DIR/capture-interface}"
ROUTE_FILE="${ZEEK_ROUTE_FILE:-/proc/net/route}"
SYS_NET="${ZEEK_SYS_NET:-/sys/class/net}"
INTERVAL="${ZEEK_RECHECK_SEC:-2}"
EXIT_ON_LOSS="${ZEEK_EXIT_ON_NETNS_LOSS:-0}"
LOSS_SEC="${ZEEK_NETNS_LOSS_SEC:-10}"
pid=""
lost_since=""
identity=""
publish() { printf '%s\n' "$1" > "$IFACE_FILE.tmp"; mv "$IFACE_FILE.tmp" "$IFACE_FILE"; }
stop_capture() {
    if [ -n "$pid" ]; then
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    fi
    pid=""
    identity=""
    publish ""
}
has_up_non_loopback_nic() {
    for flags_file in "$SYS_NET"/*/flags; do
        [ "$flags_file" = "$SYS_NET/lo/flags" ] && continue
        IFS= read -r flags 2>/dev/null < "$flags_file" || continue
        # IFF_UP is bit 0 of the hexadecimal flag mask.
        case "$flags" in
            0x*[13579bBdDfF]) return 0 ;;
        esac
    done
    return 1
}
trap 'stop_capture; exit 0' TERM INT
cd "$LOG_DIR"
publish ""
while :; do
    iface=$(awk -v subnet="$OBSERVE_SUBNET" '
        BEGIN { split(subnet, o, "."); target=sprintf("%02X%02X%02X%02X",o[4],o[3],o[2],o[1]) }
        $2 == target && $8 == "00FFFFFF" { print $1; exit }
    ' "$ROUTE_FILE")
    next=""
    # A NIC can disappear after the route lookup, including during this read.
    if [ -n "$iface" ] &&
        ifindex=$(cat "$SYS_NET/$iface/ifindex" 2>/dev/null) &&
        [ -n "$ifindex" ]; then
        next="$iface:$ifindex"
    fi
    if [ "$next" != "$identity" ] || { [ -n "$pid" ] && ! kill -0 "$pid" 2>/dev/null; }; then
        stop_capture
    fi
    if [ "$EXIT_ON_LOSS" = 1 ]; then
        if has_up_non_loopback_nic; then
            lost_since=""
        elif [ -z "$lost_since" ]; then
            lost_since=$(date +%s)
        elif [ $(( $(date +%s) - lost_since )) -ge "$LOSS_SEC" ]; then
            echo "[start-zeek] possible netns lost (no active non-loopback NIC for ${LOSS_SEC}s); exiting for restart" >&2
            stop_capture
            exit 1
        fi
    fi
    if [ -n "$next" ] && [ -z "$pid" ]; then
        echo "[start-zeek] capture=$next subnet=$OBSERVE_SUBNET"
        zeek -C -i "$iface" "$ZEEK_SCRIPT" &
        pid=$!
        identity="$next"
        publish "$iface"
    fi
    sleep "$INTERVAL" &
    wait $! || true
done
