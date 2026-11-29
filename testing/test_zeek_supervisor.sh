#!/bin/sh
# No Docker, real Zeek, real route table or network calls. Only temporary fixtures.
set -eu
ROOT=$(cd "$(dirname "$0")/.." && pwd)
fixture=$(mktemp -d)
pid=""
cleanup() {
    if [ -n "$pid" ]; then kill "$pid" 2>/dev/null || true; wait "$pid" || true; fi
    # mktemp is the only source of this path; never delete workspace paths.
    rm -rf "$fixture"
}
trap cleanup EXIT
mkdir -p "$fixture/bin" "$fixture/sys/eth1" "$fixture/sys/eth2"
cat > "$fixture/bin/zeek" <<'EOF'
#!/bin/sh
echo "$*" >> "$ZEEK_LOG_DIR/starts"
trap 'exit 0' TERM INT
while :; do sleep .1; done
EOF
cat > "$fixture/bin/cat" <<'EOF'
#!/bin/sh
# Drop the NIC at read time while its route still exists.
if [ "$1" = "$ZEEK_SYS_NET/eth2/ifindex" ] && [ -f "$ZEEK_LOG_DIR/drop-ifindex" ]; then
    rm "$ZEEK_SYS_NET/eth2/ifindex" "$ZEEK_LOG_DIR/drop-ifindex"
    : > "$ZEEK_LOG_DIR/ifindex-dropped"
fi
exec "$REAL_CAT" "$@"
EOF
export REAL_CAT="$(command -v cat)"
chmod +x "$fixture/bin/zeek" "$fixture/bin/cat"
export PATH="$fixture/bin:$PATH"
export ZEEK_LOG_DIR="$fixture" ZEEK_ROUTE_FILE="$fixture/routes" ZEEK_SYS_NET="$fixture/sys"
export ZEEK_RECHECK_SEC=.1
echo 4 > "$fixture/sys/eth1/ifindex"
echo 5 > "$fixture/sys/eth2/ifindex"
echo 'eth1 0000D20A 0 0 0 0 0 00FFFFFF' > "$fixture/routes"
sh "$ROOT/aiops/network-observer/zeek/start-zeek.sh" > "$fixture/output" 2>&1 &
pid=$!
wait_value() {
    count=0
    while [ "$(cat "$fixture/capture-interface" 2>/dev/null || true)" != "$1" ]; do
        count=$((count+1)); [ "$count" -lt 100 ] || { cat "$fixture/output"; exit 1; }
        sleep .1
    done
}
# Publish precedes the fake zeek's own write; wait for it before killing it.
wait_starts() {
    count=0
    while [ "$(cat "$fixture/starts" 2>/dev/null | wc -l)" -lt "$1" ]; do
        count=$((count+1)); [ "$count" -lt 100 ] || { cat "$fixture/output"; exit 1; }
        sleep .1
    done
}
wait_value eth1
wait_starts 1
: > "$fixture/routes"
wait_value ''
echo 'eth2 0000D20A 0 0 0 0 0 00FFFFFF' > "$fixture/routes"
wait_value eth2
wait_starts 2
# Same NIC name, new ifindex: must restart capture too.
echo 6 > "$fixture/sys/eth2/ifindex"
wait_starts 3
echo 'PASS: subnet loss, reconnect NIC change, same-name ifindex replacement'

# The route still selects eth2 when its ifindex disappears during cat.
: > "$fixture/drop-ifindex"
wait_value ''
[ -f "$fixture/ifindex-dropped" ] || exit 1
echo 7 > "$fixture/sys/eth2/ifindex"
wait_value eth2
wait_starts 4
echo 'PASS: ifindex read race clears capture and retries under default settings'

# Default (all-in-one): every NIC but lo gone must NOT exit the supervisor.
export ZEEK_NETNS_LOSS_SEC=1
: > "$fixture/routes"
wait_value ''
rm -rf "$fixture/sys/eth1" "$fixture/sys/eth2"; mkdir -p "$fixture/sys/lo"
echo 0x9 > "$fixture/sys/lo/flags"
sleep 2
kill -0 "$pid" || { cat "$fixture/output"; exit 1; }
kill "$pid"; wait "$pid" || true; pid=""
echo 'PASS: default keeps running when only lo remains'

# Split (ZEEK_EXIT_ON_NETNS_LOSS=1): pick NIC by subnet, then exit 1 on netns loss.
mkdir -p "$fixture/sys/eth3" "$fixture/sys/tunl0"
echo 7 > "$fixture/sys/eth3/ifindex"
echo 0x1003 > "$fixture/sys/eth3/flags"
# These stick around in the old namespace on a Docker backend restart.
echo 0x80 > "$fixture/sys/tunl0/flags"
: > "$fixture/sys/bonding_masters"
echo 'eth3 0000D20A 0 0 0 0 0 00FFFFFF' > "$fixture/routes"
ZEEK_EXIT_ON_NETNS_LOSS=1 ZEEK_NETNS_LOSS_SEC=3 sh "$ROOT/aiops/network-observer/zeek/start-zeek.sh" > "$fixture/output" 2>&1 &
pid=$!
wait_value eth3
wait_starts 5
tail -1 "$fixture/starts" | grep -q -- '-i eth3' || exit 1
# Brief NIC-less blip shorter than ZEEK_NETNS_LOSS_SEC must not exit.
: > "$fixture/routes"; wait_value ''; rm -rf "$fixture/sys/eth3"
sleep .3
mkdir -p "$fixture/sys/eth3"; echo 8 > "$fixture/sys/eth3/ifindex"
echo 0x1003 > "$fixture/sys/eth3/flags"
echo 'eth3 0000D20A 0 0 0 0 0 00FFFFFF' > "$fixture/routes"
wait_value eth3
wait_starts 6
kill -0 "$pid" || { cat "$fixture/output"; exit 1; }

# An up management NIC keeps the supervisor alive without capturing its subnet.
mkdir -p "$fixture/sys/eth4"
echo 9 > "$fixture/sys/eth4/ifindex"
echo 0x1003 > "$fixture/sys/eth4/flags"
echo 'eth4 0000A8C0 0 0 0 0 0 00FFFFFF' > "$fixture/routes"
wait_value ''; rm -rf "$fixture/sys/eth3"
sleep 4
kill -0 "$pid" && [ "$(wc -l < "$fixture/starts")" -eq 6 ] || { cat "$fixture/output"; exit 1; }
echo 'PASS: active management NIC keeps split supervisor alive without capture'

# Backend restarted: only lo, inactive tunnels, and sysfs attributes remain.
: > "$fixture/routes"; rm -rf "$fixture/sys/eth4"
count=0
while kill -0 "$pid" 2>/dev/null; do
    count=$((count+1)); [ "$count" -lt 100 ] || { echo 'expected split supervisor to exit'; cat "$fixture/output"; exit 1; }
    sleep .1
done
status=0; wait "$pid" || status=$?; pid=""
[ "$status" -eq 1 ] || { echo "expected exit 1, got $status"; cat "$fixture/output"; exit 1; }
[ "$(cat "$fixture/capture-interface")" = '' ] || exit 1
grep -q 'netns lost' "$fixture/output" || exit 1
echo 'PASS: split subnet pick, short blip tolerated, no active non-loopback NIC exits 1'
