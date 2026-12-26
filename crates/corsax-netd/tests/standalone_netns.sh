#!/usr/bin/env bash
# Standalone verification for corsax-netd inside an isolated network namespace.
# All network operations happen in `unshare -rn`; the host network is untouched.
set -uo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../../.." && pwd)"
DAEMON="$ROOT/target/debug/corsax-netd"
CLIENT="$ROOT/target/debug/examples/netd_client"
TABLE=520
PRIORITY=1000
FWMARK=0x00c0ffee
IFNAME=corsax0
TUN_PREFIX=10.20.30.1/24

PASS=0
FAIL=0
DAEMON_PID=""
CLIENT_PID=""
EXTRA_PIDS=()
TMP=""

pass() { echo "PASS: $1"; PASS=$((PASS + 1)); }
fail() { echo "FAIL: $1"; FAIL=$((FAIL + 1)); }
assert_eq() {
    local label="$1" want="$2" got="$3"
    if [[ "$got" == "$want" ]]; then pass "$label"; else fail "$label (want='$want', got='$got')"; fi
}
assert_contains() {
    local label="$1" haystack="$2" needle="$3"
    if [[ "$haystack" == *"$needle"* ]]; then pass "$label"; else fail "$label (missing '$needle')"; fi
}
wait_for_tries() {
    local label="$1" tries="$2"; shift 2
    for _ in $(seq 1 "$tries"); do
        if "$@"; then return 0; fi
        sleep 0.05
    done
    echo "TIMEOUT waiting for: $label" >&2
    return 1
}
wait_for() { wait_for_tries "$1" 40 "${@:2}"; }
pid_gone() { ! kill -0 "$1" 2>/dev/null; }

cleanup() {
    for pid in "$DAEMON_PID" "$CLIENT_PID" "${EXTRA_PIDS[@]}"; do
        if [[ -n "$pid" ]]; then kill -9 "$pid" 2>/dev/null || true; fi
    done
    if [[ -n "$TMP" ]]; then
        exec 3>&- 2>/dev/null || true
        rm -rf "$TMP"
    fi
}
trap cleanup EXIT INT TERM

start_daemon() {
    local sock="$1" state="$2"; shift 2
    "$DAEMON" --socket "$sock" --state "$state" "$@" 3>&- >"$TMP/daemon.log" 2>&1 &
    DAEMON_PID=$!
    if ! wait_for "daemon socket $sock" test -S "$sock"; then
        echo "--- daemon.log ---"; cat "$TMP/daemon.log"
        return 1
    fi
    sleep 0.05
}

start_client_common() {
    local sock="$1" out="$2" err="$3"; shift 3
    "$CLIENT" --socket "$sock" --table "$TABLE" --priority "$PRIORITY" \
        --fwmark "$FWMARK" --ifname "$IFNAME" --tun-prefix "$TUN_PREFIX" \
        "$@" <"$FIFO" 3>&- >"$out" 2>"$err" &
    CLIENT_PID=$!
}

start_client() {
    local out="$1" err="$2"; shift 2
    start_client_common "$SOCK" "$out" "$err" "$@"
}

wait_ready() {
    local out="$1"
    wait_for "client READY" grep -q '^READY ' "$out"
}

daemon_resources_gone() {
    local state="${1:-$STATE}"
    [[ ! -e "$state" ]] \
        && ! ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ "$(ip rule | grep -cE '^(1000|1001|1002):')" == "0" ]] \
        && [[ "$(ip -6 rule | grep -cE '^(1000|1001|1002):')" == "0" ]] \
        && [[ "$(ip route show table "$TABLE" 2>/dev/null | grep -c "default dev $IFNAME")" == "0" ]] \
        && [[ "$(ip -6 route show table "$TABLE" 2>/dev/null | grep -c 'unreachable default')" == "0" ]]
}
leftovers_gone() {
    local state="${1:-$STATE}"
    daemon_resources_gone "$state" \
        && [[ -z "$(ip route show table "$TABLE" 2>/dev/null)" ]] \
        && [[ -z "$(ip -6 route show table "$TABLE" 2>/dev/null)" ]]
}
stall_timeout_logged() {
    tail -n +"$((STALL_LOG_BEFORE + 1))" "$TMP/daemon.log" | grep -q "invalid request"
}

run_inside() {
    TMP="$(mktemp -d "${TMPDIR:-/tmp}/corsax-netd-netns.XXXXXX")"
    SOCK="$TMP/netd.sock"
    STATE="$TMP/state.json"
    FIFO="$TMP/stdin.fifo"
    CLIENT_OUT="$TMP/client.out"
    CLIENT_ERR="$TMP/client.err"
    mkfifo "$FIFO"
    exec 3<>"$FIFO"

    echo "=== isolated netns $(uname -r) ==="

    # Safe stand-in for "normal internet": main default via veth peer.
    ip link set lo up
    ip link add veth0 type veth peer name veth1
    ip addr add 192.0.2.1/24 dev veth0
    ip addr add 192.0.2.2/24 dev veth1
    ip link set veth0 up
    ip link set veth1 up
    ip route add default via 192.0.2.2 dev veth0
    if ping -c1 -W1 192.0.2.2 >/dev/null 2>&1; then
        pass "baseline: main routing reaches veth peer 192.0.2.2"
    else
        fail "baseline: main routing reaches veth peer 192.0.2.2"
    fi

    # ---- Source hygiene: daemon never spawns external CLI tools ----
    if grep -RInE 'std::process::Command|Command::new|exec' "$ROOT/crates/corsax-netd/src" >/dev/null 2>&1; then
        fail "crates/corsax-netd/src contains external process/exec usage"
    else
        pass "crates/corsax-netd/src has zero external CLI/process/exec usage"
    fi

    # ---- Non-socket --socket path is refused and never unlinked ----
    BAD_PATH="$TMP/not-a-socket"
    printf 'keep' >"$BAD_PATH"
    if "$DAEMON" --socket "$BAD_PATH" --state "$TMP/bad-path-state.json" \
        3>&- >"$TMP/bad-path.log" 2>&1; then
        fail "daemon refuses non-socket --socket path"
    else
        if [[ "$(cat "$BAD_PATH")" == "keep" ]]; then
            pass "daemon refuses non-socket --socket path without unlinking it"
        else
            fail "daemon refuses non-socket --socket path without unlinking it"
        fi
        assert_contains "non-socket refusal names the path error" \
            "$(cat "$TMP/bad-path.log")" "exists and is not a socket"
    fi

    start_daemon "$SOCK" "$STATE" || { fail "daemon startup"; return 1; }
    assert_eq "socket mode is 0660" "660" "$(stat -c %a "$SOCK")"

    # SO_PEERCRED: a daemon allowing only uid 4242 rejects our uid 0 peer.
    ALT_SOCK="$TMP/alt.sock"
    "$DAEMON" --socket "$ALT_SOCK" --state "$TMP/alt-state.json" --client-uid 4242 \
        3>&- >"$TMP/alt-daemon.log" 2>&1 &
    ALT_DAEMON_PID=$!
    EXTRA_PIDS+=("$ALT_DAEMON_PID")
    wait_for "alt daemon socket" test -S "$ALT_SOCK" || { fail "alt daemon startup"; return 1; }
    ALT_OUT="$("$CLIENT" --socket "$ALT_SOCK" --expect-error unauthorized 2>&1)"
    assert_contains "SO_PEERCRED rejects unauthorized uid" "$ALT_OUT" "ERROR_OK code=Unauthorized"
    kill -9 "$ALT_DAEMON_PID"; wait "$ALT_DAEMON_PID" 2>/dev/null || true

    # If the userns maps uid/gid 65534, also verify setpriv's nobody peer directly.
    if setpriv --reuid=65534 --regid=65534 --clear-groups id >/dev/null 2>&1; then
        chmod 666 "$SOCK"
        NOBODY_OUT="$(setpriv --reuid=65534 --regid=65534 --clear-groups \
            "$CLIENT" --socket "$SOCK" --expect-error unauthorized 2>&1)"
        assert_contains "SO_PEERCRED rejects nobody (setpriv)" "$NOBODY_OUT" "ERROR_OK code=Unauthorized"
    else
        echo "NOTE: uid 65534 unmapped in userns; verified SO_PEERCRED via --client-uid 4242 instead"
    fi

    BAD_OUT="$("$CLIENT" --socket "$SOCK" --bad-request --expect-error invalid_request 2>&1)"
    assert_contains "bad request (nonzero reserved) rejected" "$BAD_OUT" "ERROR_OK code=InvalidRequest"
    TRAIL_OUT="$("$CLIENT" --socket "$SOCK" --trailing --expect-error invalid_request 2>&1)"
    assert_contains "trailing bytes rejected" "$TRAIL_OUT" "ERROR_OK code=InvalidRequest"
    if [[ ! -e "$STATE" ]] && ! ip link show "$IFNAME" >/dev/null 2>&1; then
        pass "rejected requests leave no TUN or state"
    else
        fail "rejected requests leave no TUN or state"
    fi

    # ---- Stalled authorized client: bounded read, daemon stays responsive ----
    STALL_LOG_BEFORE="$(wc -l <"$TMP/daemon.log" 2>/dev/null || echo 0)"
    "$CLIENT" --socket "$SOCK" --stall-ms 8000 3>&- >"$TMP/stall.out" 2>&1 &
    STALL_PID=$!
    EXTRA_PIDS+=("$STALL_PID")
    if wait_for_tries "stalled request timeout" 160 stall_timeout_logged; then
        pass "stalled authorized client times out instead of blocking daemon"
    else
        fail "stalled authorized client times out instead of blocking daemon"
    fi
    if kill -0 "$DAEMON_PID" 2>/dev/null; then
        pass "daemon stays alive after stalled-client timeout"
    else
        fail "daemon stays alive after stalled-client timeout"
    fi
    kill -9 "$STALL_PID" 2>/dev/null || true
    wait "$STALL_PID" 2>/dev/null || true

    STALL_SOCK="$TMP/stall-signal.sock"
    STALL_STATE="$TMP/stall-signal-state.json"
    "$DAEMON" --socket "$STALL_SOCK" --state "$STALL_STATE" \
        3>&- >"$TMP/stall-daemon.log" 2>&1 &
    STALL_DAEMON_PID=$!
    EXTRA_PIDS+=("$STALL_DAEMON_PID")
    wait_for "stall-signal daemon socket" test -S "$STALL_SOCK" \
        || { fail "stall-signal daemon startup"; return 1; }
    "$CLIENT" --socket "$STALL_SOCK" --stall-ms 10000 3>&- >"$TMP/stall2.out" 2>&1 &
    STALL_CLIENT2_PID=$!
    EXTRA_PIDS+=("$STALL_CLIENT2_PID")
    sleep 0.2
    kill -TERM "$STALL_DAEMON_PID"
    if wait_for_tries "stalled daemon SIGTERM exit" 160 pid_gone "$STALL_DAEMON_PID"; then
        pass "SIGTERM during stalled read exits within bounded timeout"
    else
        fail "SIGTERM during stalled read exits within bounded timeout"
    fi
    wait "$STALL_DAEMON_PID" 2>/dev/null || true
    kill -9 "$STALL_CLIENT2_PID" 2>/dev/null || true
    wait "$STALL_CLIENT2_PID" 2>/dev/null || true
    if [[ ! -e "$STALL_SOCK" ]]; then
        pass "stalled-read daemon removes socket on SIGTERM"
    else
        fail "stalled-read daemon removes socket on SIGTERM"
    fi

    # ---- Unmapped --client-gid tolerance ----
    UNMAPPED_GID=65534
    if setpriv --regid="$UNMAPPED_GID" --clear-groups true 2>/dev/null; then
        echo "NOTE: gid $UNMAPPED_GID is mapped; skipping unmapped-gid tolerance check"
    else
        UNMAPPED_SOCK="$TMP/unmapped-gid.sock"
        UNMAPPED_STATE="$TMP/unmapped-gid-state.json"
        "$DAEMON" --socket "$UNMAPPED_SOCK" --state "$UNMAPPED_STATE" \
            --client-gid "$UNMAPPED_GID" 3>&- >"$TMP/unmapped-gid.log" 2>&1 &
        UNMAPPED_PID=$!
        EXTRA_PIDS+=("$UNMAPPED_PID")
        wait_for "unmapped-gid daemon socket" test -S "$UNMAPPED_SOCK" \
            || { fail "unmapped --client-gid daemon startup"; return 1; }
        sleep 0.05
        assert_contains "unmapped --client-gid warning logged" \
            "$(cat "$TMP/unmapped-gid.log")" "chown to gid $UNMAPPED_GID failed"
        if kill -0 "$UNMAPPED_PID" 2>/dev/null; then
            pass "unmapped --client-gid daemon stays alive"
        else
            fail "unmapped --client-gid daemon stays alive"
        fi
        assert_eq "unmapped-gid socket still mode 0660" "660" "$(stat -c %a "$UNMAPPED_SOCK")"
        UNMAPPED_OUT="$("$CLIENT" --socket "$UNMAPPED_SOCK" --expect-error unauthorized 2>&1)"
        assert_contains "unmapped-gid daemon still enforces SO_PEERCRED denial" \
            "$UNMAPPED_OUT" "ERROR_OK code=Unauthorized"
        kill -TERM "$UNMAPPED_PID"; wait "$UNMAPPED_PID" 2>/dev/null || true
    fi

    # ---- Priority conflict: pre-existing unrelated rules at base 1000 ----
    ip rule add priority 1000 from 203.0.113.1 lookup 100
    ip -6 rule add priority 1000 from 2001:db8::1 lookup 100
    CONFLICT_OUT="$("$CLIENT" --socket "$SOCK" --expect-error system_failure 2>&1)"
    assert_contains "priority conflict refused with SystemFailure" \
        "$CONFLICT_OUT" "ERROR_OK code=SystemFailure"
    if ! ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ -z "$(ip route show table "$TABLE" 2>/dev/null)" ]] \
        && [[ -z "$(ip -6 route show table "$TABLE" 2>/dev/null)" ]] \
        && [[ ! -e "$STATE" ]] \
        && [[ "$(ip rule | grep -cE '^(1001|1002):')" == "0" ]] \
        && [[ "$(ip -6 rule | grep -cE '^(1001|1002):')" == "0" ]] \
        && [[ "$(ip rule | grep -cE '^1000:')" == "1" ]] \
        && [[ "$(ip -6 rule | grep -cE '^1000:')" == "1" ]]; then
        pass "priority conflict leaves no corsax0, custom routes, state, or daemon rules"
    else
        fail "priority conflict leaves no corsax0, custom routes, state, or daemon rules"
    fi
    assert_contains "pre-existing IPv4 rule at 1000 preserved" \
        "$(ip rule)" "1000:	from 203.0.113.1 lookup 100"
    assert_contains "pre-existing IPv6 rule at 1000 preserved" \
        "$(ip -6 rule)" "1000:	from 2001:db8::1 lookup 100"
    if kill -0 "$DAEMON_PID" 2>/dev/null; then
        pass "daemon stays alive after priority conflict"
    else
        fail "daemon stays alive after priority conflict"
    fi
    ip rule del priority 1000 from 203.0.113.1 lookup 100
    ip -6 rule del priority 1000 from 2001:db8::1 lookup 100
    start_client "$CLIENT_OUT" "$CLIENT_ERR"
    if wait_ready "$CLIENT_OUT"; then
        pass "client succeeds after priority conflict removed"
    else
        cat "$CLIENT_ERR"; cat "$TMP/daemon.log"
        fail "client succeeds after priority conflict removed"
        return 1
    fi
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
    if wait_for "cleanup after conflict-removal session" leftovers_gone; then
        pass "conflict-removal session tears down cleanly"
    else
        fail "conflict-removal session tears down cleanly"
    fi

    # ---- Partial apply failure: pre-existing routes in the custom table survive ----
    ip route add default dev veth0 table "$TABLE"
    PRE_V4_OUT="$("$CLIENT" --socket "$SOCK" --expect-error system_failure 2>&1)"
    assert_contains "pre-existing IPv4 default causes SystemFailure" \
        "$PRE_V4_OUT" "ERROR_OK code=SystemFailure"
    assert_contains "pre-existing IPv4 default in custom table survives failed setup" \
        "$(ip route show table "$TABLE")" "default dev veth0"
    if [[ ! -e "$STATE" ]] \
        && ! ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ "$(ip rule | grep -cE '^(1000|1001|1002):')" == "0" ]] \
        && [[ "$(ip -6 rule | grep -cE '^(1000|1001|1002):')" == "0" ]]; then
        pass "failed IPv4 route setup rolls back rules and TUN"
    else
        fail "failed IPv4 route setup rolls back rules and TUN"
    fi
    ip route del default dev veth0 table "$TABLE"

    ip -6 route add unreachable default table "$TABLE"
    PRE_V6_OUT="$("$CLIENT" --socket "$SOCK" --expect-error system_failure 2>&1)"
    assert_contains "pre-existing IPv6 unreachable default causes SystemFailure" \
        "$PRE_V6_OUT" "ERROR_OK code=SystemFailure"
    assert_contains "pre-existing IPv6 default in custom table survives failed setup" \
        "$(ip -6 route show table "$TABLE")" "unreachable default"
    if [[ ! -e "$STATE" ]] \
        && ! ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ "$(ip rule | grep -cE '^(1000|1001|1002):')" == "0" ]] \
        && [[ "$(ip -6 rule | grep -cE '^(1000|1001|1002):')" == "0" ]] \
        && [[ -z "$(ip route show table "$TABLE" 2>/dev/null)" ]]; then
        pass "partial IPv6 route failure rolls back IPv4 custom route and rules"
    else
        fail "partial IPv6 route failure rolls back IPv4 custom route and rules"
    fi
    if kill -0 "$DAEMON_PID" 2>/dev/null; then
        pass "daemon stays alive after partial route failures"
    else
        fail "daemon stays alive after partial route failures"
    fi
    ip -6 route del unreachable default table "$TABLE"

    # ---- Corrupt state file: warn, never crash or delete unrelated resources ----
    OTHER_IF="othertun0"
    ip tuntap add dev "$OTHER_IF" mode tun
    ip rule add priority 1500 from 203.0.113.9 lookup 100
    ip -6 rule add priority 1500 from 2001:db8::9 lookup 100
    CORRUPT_SOCK="$TMP/corrupt.sock"
    CORRUPT_STATE="$TMP/corrupt-state.json"
    printf '{not valid json' >"$CORRUPT_STATE"
    "$DAEMON" --socket "$CORRUPT_SOCK" --state "$CORRUPT_STATE" \
        3>&- >"$TMP/corrupt-daemon.log" 2>&1 &
    CORRUPT_DAEMON_PID=$!
    EXTRA_PIDS+=("$CORRUPT_DAEMON_PID")
    wait_for "corrupt-state daemon socket" test -S "$CORRUPT_SOCK" \
        || { fail "corrupt-state daemon startup"; return 1; }
    sleep 0.05
    CORRUPT_LOG="$(cat "$TMP/corrupt-daemon.log")"
    assert_contains "corrupt state logs warning" "$CORRUPT_LOG" "warning: corrupt state file"
    assert_contains "corrupt state warning keeps system untouched" \
        "$CORRUPT_LOG" "leaving system rules and TUN untouched"
    if kill -0 "$CORRUPT_DAEMON_PID" 2>/dev/null; then
        pass "daemon does not crash on corrupt state"
    else
        fail "daemon does not crash on corrupt state"
    fi
    assert_eq "corrupt state file left untouched before client" \
        "{not valid json" "$(cat "$CORRUPT_STATE")"
    if ip link show "$OTHER_IF" >/dev/null 2>&1 && ip link show veth0 >/dev/null 2>&1; then
        pass "unrelated TUN/link survives corrupt state startup"
    else
        fail "unrelated TUN/link survives corrupt state startup"
    fi
    assert_contains "unrelated IPv4 rule survives corrupt state startup" \
        "$(ip rule)" "1500:	from 203.0.113.9 lookup 100"
    assert_contains "unrelated IPv6 rule survives corrupt state startup" \
        "$(ip -6 rule)" "1500:	from 2001:db8::9 lookup 100"
    # A failing client must not delete the pre-existing corrupt state file.
    ip rule add priority 1000 from 203.0.113.50 lookup 100
    FAIL_CLIENT_OUT="$("$CLIENT" --socket "$CORRUPT_SOCK" --expect-error system_failure 2>&1)"
    assert_contains "failing client against corrupt-state daemon returns SystemFailure" \
        "$FAIL_CLIENT_OUT" "ERROR_OK code=SystemFailure"
    assert_eq "corrupt state file untouched after failing client" \
        "{not valid json" "$(cat "$CORRUPT_STATE")"
    if ! ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ -z "$(ip route show table "$TABLE" 2>/dev/null)" ]] \
        && [[ -z "$(ip -6 route show table "$TABLE" 2>/dev/null)" ]] \
        && [[ "$(ip rule | grep -cE '^(1001|1002):')" == "0" ]] \
        && [[ "$(ip -6 rule | grep -cE '^(1001|1002):')" == "0" ]]; then
        pass "failing client on corrupt-state daemon leaves no daemon resources"
    else
        fail "failing client on corrupt-state daemon leaves no daemon resources"
    fi
    ip rule del priority 1000 from 203.0.113.50 lookup 100
    CORRUPT_OUT="$TMP/corrupt-client.out"
    CORRUPT_ERR="$TMP/corrupt-client.err"
    start_client_common "$CORRUPT_SOCK" "$CORRUPT_OUT" "$CORRUPT_ERR"
    if wait_ready "$CORRUPT_OUT"; then
        assert_contains "valid client succeeds with pre-existing corrupt state" \
            "$(head -n 1 "$CORRUPT_OUT")" "ifname=$IFNAME"
    else
        cat "$CORRUPT_ERR"; cat "$TMP/corrupt-daemon.log"
        fail "valid client succeeds with pre-existing corrupt state"
        return 1
    fi
    assert_contains "valid client replaces corrupt state file" \
        "$(cat "$CORRUPT_STATE")" '"ifname": "corsax0"'
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
    if wait_for "corrupt-state client teardown" leftovers_gone "$CORRUPT_STATE"; then
        pass "corrupt-state client session tears down cleanly"
    else
        fail "corrupt-state client session tears down cleanly"
    fi
    kill -TERM "$CORRUPT_DAEMON_PID"; wait "$CORRUPT_DAEMON_PID" 2>/dev/null || true
    ip rule del priority 1500 from 203.0.113.9 lookup 100
    ip -6 rule del priority 1500 from 2001:db8::9 lookup 100
    ip tuntap del dev "$OTHER_IF" mode tun

    # ---- Active session with a pre-existing non-default route in the custom table ----
    ip route add 203.0.113.0/24 dev veth0 table "$TABLE"
    start_client "$CLIENT_OUT" "$CLIENT_ERR"
    wait_ready "$CLIENT_OUT" || { cat "$CLIENT_ERR"; cat "$TMP/daemon.log"; return 1; }
    READY="$(head -n 1 "$CLIENT_OUT")"
    echo "  $READY"
    assert_contains "client READY ifname" "$READY" "ifname=$IFNAME"
    assert_contains "client READY table" "$READY" "table=$TABLE"
    assert_contains "client READY priorities" "$READY" "priorities=1000/1001/1002"
    assert_contains "client READY fd" "$READY" "fd="
    assert_contains "client READY json" "$READY" '"priorities":[1000,1001,1002]'

    LINK="$(ip link show "$IFNAME" 2>&1)"
    assert_contains "TUN $IFNAME exists and is UP" "$LINK" "UP"
    ADDR="$(ip addr show "$IFNAME" 2>&1)"
    assert_contains "TUN IPv4 prefix $TUN_PREFIX" "$ADDR" "10.20.30.1/24"

    for fam in 4 6; do
        if [[ "$fam" == 4 ]]; then RULES="$(ip rule)"; else RULES="$(ip -6 rule)"; fi
        assert_eq "IPv$fam rule count at 1000/1001/1002" "3" "$(printf '%s\n' "$RULES" | grep -cE '^(1000|1001|1002):')"
        assert_contains "IPv$fam tier 1000 fwmark -> main" "$RULES" "1000:	from all fwmark 0xc0ffee lookup main"
        assert_contains "IPv$fam tier 1001 suppress_prefixlength 0" "$RULES" "1001:	from all lookup main suppress_prefixlength 0"
        assert_contains "IPv$fam tier 1002 -> table $TABLE" "$RULES" "1002:	from all lookup $TABLE"
    done
    assert_contains "IPv4 custom table default dev $IFNAME" "$(ip route show table "$TABLE")" "default dev $IFNAME"
    assert_contains "pre-existing non-default route stays while session active" \
        "$(ip route show table "$TABLE")" "203.0.113.0/24 dev veth0"
    assert_contains "IPv6 custom table unreachable default" "$(ip -6 route show table "$TABLE")" "unreachable default"
    assert_contains "state file records ifname" "$(cat "$STATE")" '"ifname": "corsax0"'
    assert_contains "state file records clean_all" "$(cat "$STATE")" '"teardown_policy": "clean_all"'

    assert_contains "default traffic routes to TUN" "$(ip route get 198.51.100.1)" "dev $IFNAME"
    assert_contains "fwmark bypass routes to main" "$(ip route get 198.51.100.1 mark 0xc0ffee)" "dev veth0"
    if ping -c1 -W1 192.0.2.2 >/dev/null 2>&1; then
        pass "connected route to 192.0.2.2 preserved while TUN active"
    else
        fail "connected route to 192.0.2.2 preserved while TUN active"
    fi

    BUSY_OUT="$("$CLIENT" --socket "$SOCK" --expect-error busy 2>&1)"
    assert_contains "second concurrent client receives Busy" "$BUSY_OUT" "ERROR_OK code=Busy"

    # ---- kill -9 client -> immediate teardown ----
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
    if wait_for "teardown after kill -9 with pre-existing table route" daemon_resources_gone; then
        pass "kill -9 client removes daemon default route even with another route in custom table"
    else
        fail "kill -9 client removes daemon default route even with another route in custom table"
    fi
    assert_contains "pre-existing non-default route survives teardown" \
        "$(ip route show table "$TABLE")" "203.0.113.0/24 dev veth0"
    ip route del 203.0.113.0/24 dev veth0 table "$TABLE"
    if leftovers_gone; then
        pass "kill -9 client removes TUN, IPv4+IPv6 rules, custom routes, and state within ~2s"
    else
        fail "kill -9 client removes TUN, IPv4+IPv6 rules, custom routes, and state within ~2s"
    fi
    assert_contains "main default route intact" "$(ip route show table main)" "default via 192.0.2.2 dev veth0"
    if ping -c1 -W1 192.0.2.2 >/dev/null 2>&1; then
        pass "main routing works after teardown"
    else
        fail "main routing works after teardown"
    fi

    # ---- Simulated crash: kill -9 daemon while client/TUN active ----
    start_client "$CLIENT_OUT" "$CLIENT_ERR"
    wait_ready "$CLIENT_OUT" || { fail "second session READY"; return 1; }
    if [[ -e "$STATE" ]] && ip link show "$IFNAME" >/dev/null 2>&1; then
        pass "stale scenario: active session before daemon crash"
    else
        fail "stale scenario: active session before daemon crash"
    fi
    kill -9 "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null || true
    DAEMON_PID=""
    if [[ -e "$STATE" ]] && ip link show "$IFNAME" >/dev/null 2>&1 \
        && [[ "$(ip rule | grep -cE '^(1000|1001|1002):')" == "3" ]]; then
        pass "stale state left behind by kill -9 daemon"
    else
        fail "stale state left behind by kill -9 daemon"
    fi

    start_daemon "$SOCK" "$STATE" || { fail "daemon restart after stale state"; return 1; }
    if wait_for "stale recovery before listening" leftovers_gone; then
        pass "restarted daemon cleaned stale TUN, rules, routes, and state before listening"
    else
        fail "restarted daemon cleaned stale TUN, rules, routes, and state before listening"
    fi
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""

    # ---- Fresh client after recovery, then clean stdin EOF ----
    start_client "$CLIENT_OUT" "$CLIENT_ERR"
    wait_ready "$CLIENT_OUT" || { fail "fresh client after recovery"; return 1; }
    if ip link show "$IFNAME" >/dev/null 2>&1 && [[ -e "$STATE" ]]; then
        pass "fresh client can connect after stale recovery"
    else
        fail "fresh client can connect after stale recovery"
    fi
    exec 3>&-
    if wait_for "clean stdin EOF teardown" leftovers_gone; then
        pass "stdin EOF triggers clean teardown"
    else
        fail "stdin EOF triggers clean teardown"
    fi
    exec 3<>"$FIFO"

    # ---- SIGTERM daemon while session active ----
    start_client "$CLIENT_OUT" "$CLIENT_ERR"
    wait_ready "$CLIENT_OUT" || { fail "session before SIGTERM"; return 1; }
    kill -TERM "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null || true
    DAEMON_PID=""
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
    if leftovers_gone; then
        pass "SIGTERM daemon tears down active session"
    else
        fail "SIGTERM daemon tears down active session"
    fi
    if ping -c1 -W1 192.0.2.2 >/dev/null 2>&1; then
        pass "main routing still works at end of test"
    else
        fail "main routing still works at end of test"
    fi

    echo "=== SUMMARY: PASS=$PASS FAIL=$FAIL ==="
    return $((FAIL > 0))
}

run_inside_gid() {
    TMP="$(mktemp -d "${TMPDIR:-/tmp}/corsax-netd-gid.XXXXXX")"
    chmod 755 "$TMP"
    SOCK="$TMP/netd.sock"
    STATE="$TMP/state.json"
    FIFO="$TMP/stdin.fifo"
    CLIENT_OUT="$TMP/client.out"
    CLIENT_ERR="$TMP/client.err"
    CLIENT_BIN="$TMP/netd_client"
    cp "$CLIENT" "$CLIENT_BIN"
    chmod 755 "$CLIENT_BIN"
    mkfifo "$FIFO"
    exec 3<>"$FIFO"

    echo "=== isolated netns group authorization (uid 1 / gid 1 mapped) ==="

    ip link set lo up

    FIRST_SEEN="$TMP/first-seen"
    (
        while [[ ! -e "$SOCK" ]]; do :; done
        stat -c '%a:%g' "$SOCK" >"$FIRST_SEEN"
    ) &
    OBS_PID=$!
    EXTRA_PIDS+=("$OBS_PID")

    # Run with umask 000 to prove the daemon itself enforces 0660 and group.
    ( umask 000; exec "$DAEMON" --socket "$SOCK" --state "$STATE" --client-gid 1 ) \
        3>&- >"$TMP/daemon.log" 2>&1 &
    DAEMON_PID=$!
    if ! wait_for "gid daemon socket" test -S "$SOCK"; then
        cat "$TMP/daemon.log"
        fail "gid daemon startup"
        return 1
    fi
    wait "$OBS_PID" 2>/dev/null || true
    assert_eq "socket is 0660:1 at first appearance" \
        "660:1" "$(cat "$FIRST_SEEN" 2>/dev/null || true)"
    assert_eq "socket mode is 0660 despite umask 000" "660" "$(stat -c %a "$SOCK")"
    assert_eq "socket group ownership set to mapped gid 1" "1" "$(stat -c %g "$SOCK")"
    if [[ "$(find "$TMP" -maxdepth 1 -name 'netd.sock.tmp.*' | wc -l)" == "0" ]]; then
        pass "no temporary socket left behind after rename"
    else
        fail "no temporary socket left behind after rename"
    fi

    DENIED_OUT="$("$CLIENT" --socket "$SOCK" --expect-error unauthorized 2>&1)"
    assert_contains "group-only daemon rejects peer with gid 0" \
        "$DENIED_OUT" "ERROR_OK code=Unauthorized"

    setpriv --reuid=1 --regid=1 --clear-groups \
        "$CLIENT_BIN" --socket "$SOCK" --table "$TABLE" --priority "$PRIORITY" \
        --fwmark "$FWMARK" --ifname "$IFNAME" --tun-prefix "$TUN_PREFIX" \
        <"$FIFO" 3>&- >"$CLIENT_OUT" 2>"$CLIENT_ERR" &
    CLIENT_PID=$!
    if wait_ready "$CLIENT_OUT"; then
        pass "gid-authorized client connects through group-writable 0660 socket"
    else
        cat "$CLIENT_ERR"; cat "$TMP/daemon.log"
        fail "gid-authorized client connects through group-writable 0660 socket"
        return 1
    fi
    assert_contains "gid-authorized client receives TUN" \
        "$(head -n 1 "$CLIENT_OUT")" "ifname=$IFNAME"
    if ip link show "$IFNAME" >/dev/null 2>&1 && [[ -e "$STATE" ]]; then
        pass "gid-authorized session creates TUN and state"
    else
        fail "gid-authorized session creates TUN and state"
    fi
    kill -9 "$CLIENT_PID"; wait "$CLIENT_PID" 2>/dev/null || true
    CLIENT_PID=""
    if wait_for "gid session teardown" leftovers_gone; then
        pass "gid-authorized session tears down cleanly"
    else
        fail "gid-authorized session tears down cleanly"
    fi
    kill -TERM "$DAEMON_PID"; wait "$DAEMON_PID" 2>/dev/null || true
    DAEMON_PID=""
    if [[ ! -e "$SOCK" ]]; then
        pass "socket removed on SIGTERM"
    else
        fail "socket removed on SIGTERM"
    fi

    echo "=== GID SUMMARY: PASS=$PASS FAIL=$FAIL ==="
    return $((FAIL > 0))
}

if [[ "${1:-}" == "--inside" ]]; then
    run_inside
    exit $?
fi

if [[ "${1:-}" == "--inside-gid" ]]; then
    run_inside_gid
    exit $?
fi

echo "=== building corsax-netd daemon + client harness ==="
if ! cargo build -q -p corsax-netd --bin corsax-netd --example netd_client; then
    echo "FAIL: build"
    exit 1
fi
echo "PASS: build"

MAIN_RC=0
unshare -rn bash "$0" --inside || MAIN_RC=$?

GID_RC=0
SUBUID_START="$(awk -F: -v u="$(id -un)" '$1 == u { print $2; exit }' /etc/subuid 2>/dev/null || true)"
SUBGID_START="$(awk -F: -v u="$(id -un)" '$1 == u { print $2; exit }' /etc/subgid 2>/dev/null || true)"
if [[ -n "$SUBUID_START" && -n "$SUBGID_START" ]] \
    && command -v newuidmap >/dev/null 2>&1 \
    && command -v newgidmap >/dev/null 2>&1; then
    unshare -n \
        --map-users "0:$(id -u):1" \
        --map-users "1:$SUBUID_START:1" \
        --map-groups "0:$(id -g):1" \
        --map-groups "1:$SUBGID_START:1" \
        bash "$0" --inside-gid || GID_RC=$?
else
    echo "NOTE: cannot map a second uid/gid (newuidmap/newgidmap or /etc/subuid subgid unavailable); skipping group authorization checks"
fi

if (( MAIN_RC != 0 || GID_RC != 0 )); then
    exit 1
fi
