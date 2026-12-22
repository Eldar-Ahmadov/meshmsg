#!/usr/bin/env bash
# A bootstrap node whose invite lists only itself is restarted while the peers
# it bootstrapped keep running: first killed with SIGKILL and started again at
# once, then stopped and started. Each time it must end up online with both
# peers, and they with it, without restarting them. Then `join --force` with
# the node's own invite must be refused without touching its state.
set -euo pipefail

BIN=${1:-target/debug/meshmsg}
BIN=$(realpath "$BIN")
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/meshmsg-bootstrap-restart.XXXXXX")
# After a SIGKILL the peers may hold the dead node in their Gossip views until
# its connections time out, about 30 to 100 s, and they re-dial it 65 to 75 s
# after they last heard its presence. Measured: 45 to 115 s.
RECONNECT_DEADLINE=${MESHMSG_RECONNECT_DEADLINE:-180}
# Deadlines below add up to at most 3 * 80 (startup) + 120 (mesh)
# + 2 * (30 (stop) + 80 (startup) + 180 (reconnect) + 60 (peers)) + 30 (stop)
# = 1090 s, within the 1200 s budget in linux-integration-inventory.tsv.
declare -A PIDS=()
unset MESHMSG_STATE_DIR

cleanup() {
  set +e
  for node in "${!PIDS[@]}"; do
    "$BIN" --state-dir "$ROOT/$node" stop >/dev/null 2>&1
  done
  sleep 0.2
  for pid in "${PIDS[@]}"; do pkill -P "$pid" >/dev/null 2>&1; kill "$pid" >/dev/null 2>&1; done
  for pid in "${PIDS[@]}"; do wait "$pid" >/dev/null 2>&1; done
  if [[ ${KEEP_MESHMSG_TEST_STATE:-0} != 1 ]]; then rm -rf "$ROOT"; else echo "kept test state: $ROOT"; fi
}
trap cleanup EXIT INT TERM

brief() {
  "$BIN" --state-dir "$ROOT/$1" --json status 2>&1 | python3 -c '
import json, sys
try:
    v = json.load(sys.stdin)
    print("endpoint_online=%s topic_joined=%s neighbors=%s" % (v["endpoint_online"], v["topic_joined"], v["neighbors"]))
except Exception:
    print("no status")
'
}
# The state is removed on exit unless KEEP_MESHMSG_TEST_STATE=1, so a failure
# prints what explains it first.
fail() {
  echo "integration failure: $*" >&2
  for node in a b c; do
    echo "--- $node: $(brief "$node")" >&2
    echo "--- $node stderr:" >&2
    tail -n 5 "$ROOT/$node.daemon.err" >&2 2>/dev/null || true
  done
  if [[ ${KEEP_MESHMSG_TEST_STATE:-0} == 1 ]]; then
    echo "artifacts: $ROOT" >&2
  else
    echo "rerun with KEEP_MESHMSG_TEST_STATE=1 to keep the state and logs" >&2
  fi
  exit 1
}
wait_for() {
  local seconds=$1 description=$2; shift 2
  local end=$((SECONDS + seconds))
  until "$@" >/dev/null 2>&1; do
    (( SECONDS < end )) || fail "timeout after ${seconds}s waiting for $description"
    sleep 0.5
  done
}
online() {
  "$BIN" --state-dir "$ROOT/$1" --json peers | python3 -c 'import json,sys; assert json.load(sys.stdin)["self"]["online"]'
}
status_ok() { "$BIN" --state-dir "$ROOT/$1" --json status | grep -q '"type":"status"'; }
peer_of() { "$BIN" --state-dir "$ROOT/$1" --json doctor | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer"])'; }
# Online, and the peer directory holds exactly the given public keys.
sees() {
  local node=$1; shift
  "$BIN" --state-dir "$ROOT/$node" --json peers | python3 -c '
import json, sys
value = json.load(sys.stdin)
assert value["type"] == "peers_snapshot" and value["self"]["online"], value["self"]
assert sorted(peer["public_key"] for peer in value["peers"]) == sorted(sys.argv[1:])
' "$@"
}
start_node() {
  local node=$1
  timeout 1200 "$BIN" --state-dir "$ROOT/$node" daemon >"$ROOT/$node.daemon.log" 2>>"$ROOT/$node.daemon.err" &
  PIDS[$node]=$!
  # Startup allows 45 s to join the topic and 30 s for the endpoint to go online.
  wait_for 80 "$node daemon" status_ok "$node"
}
exited() { ! kill -0 "$1" 2>/dev/null; }
stop_node() {
  local node=$1
  "$BIN" --state-dir "$ROOT/$node" --json stop | grep -q '"type":"stopping"'
  wait_for 30 "$node daemon to exit" exited "${PIDS[$node]}"
  wait "${PIDS[$node]}" || true
  unset 'PIDS[$node]'
}
# SIGKILL the daemon itself, not the `timeout` that runs it.
kill_node() {
  local node=$1 daemon
  daemon=$(pgrep -P "${PIDS[$node]}") || fail "no $node daemon process to kill"
  kill -KILL "$daemon"
  wait "${PIDS[$node]}" 2>/dev/null || true
  unset 'PIDS[$node]'
}
# Restart a with $1 (kill_node or stop_node); b and c keep running.
restart_bootstrap() {
  local how=$1 restarted
  "$how" a
  start_node a
  restarted=$SECONDS
  wait_for "$RECONNECT_DEADLINE" "the bootstrap node to be online after $how" online a
  echo "after $how: the bootstrap node is online in $((SECONDS - restarted))s"
  wait_for "$((RECONNECT_DEADLINE - (SECONDS - restarted)))" "the bootstrap node to see its peers after $how" sees a "$B" "$C"
  echo "after $how: the bootstrap node sees both peers in $((SECONDS - restarted))s"
  wait_for 60 "b to see the bootstrap node after $how" sees b "$A" "$C"
  wait_for 60 "c to see the bootstrap node after $how" sees c "$A" "$B"
}
# The files that make up a node's identity and topic, byte for byte.
state_digest() {
  (cd "$ROOT/$1" && sha256sum config.json alias.json .secret-*.key)
}

"$BIN" --state-dir "$ROOT/a" --json init --no-default-alias >/dev/null
start_node a
"$BIN" --state-dir "$ROOT/a" --json invite | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"], end="")' >"$ROOT/a.invite"
"$BIN" --state-dir "$ROOT/a" --json doctor | python3 -c 'import json,sys; v=json.load(sys.stdin); assert v["bootstrap_peer_count"] == 1 and v["self_advertised"]' \
  || fail "the bootstrap invite does not list only the bootstrap node"
for node in b c; do
  "$BIN" --state-dir "$ROOT/$node" join --no-default-alias --token-file "$ROOT/a.invite" >/dev/null
  start_node "$node"
done
A=$(peer_of a); B=$(peer_of b); C=$(peer_of c)
wait_for 120 "a to see b and c" sees a "$B" "$C"
wait_for 120 "b to see a and c" sees b "$A" "$C"
wait_for 120 "c to see a and b" sees c "$A" "$B"

# A killed node leaves its peers holding dead connections, which delay their
# re-dials; a stopped one closes them.
restart_bootstrap kill_node
restart_bootstrap stop_node
# Re-dialing writes nothing: each daemon's stderr holds its startup line only.
for node in a b c; do
  if grep -v '^daemon running as ' "$ROOT/$node.daemon.err"; then
    fail "$node daemon wrote unexpected stderr output"
  fi
done

# A node that re-joins with its own invite would replace the only identity
# the invite lists. It is refused, and nothing in its state changes.
stop_node a
before=$(state_digest a)
if "$BIN" --state-dir "$ROOT/a" join --force --no-default-alias --token-file "$ROOT/a.invite" \
  >"$ROOT/own-join.out" 2>"$ROOT/own-join.err"; then
  fail "join --force with the node's own invite was accepted"
fi
grep -q "only lists this node's own current identity" "$ROOT/own-join.err" || fail "own-invite refusal was not actionable: $(cat "$ROOT/own-join.err")"
grep -q 'meshmsg daemon' "$ROOT/own-join.err" || fail "own-invite refusal did not say what to do instead"
[[ "$(state_digest a)" == "$before" ]] || fail "refused join changed the node's state files"
[[ "$(peer_of a)" == "$A" ]] || fail "refused join changed the node's identity"
# Without --force the existing refusal is unchanged.
if "$BIN" --state-dir "$ROOT/a" join --no-default-alias --token-file "$ROOT/a.invite" \
  >/dev/null 2>"$ROOT/own-join-unforced.err"; then
  fail "join without --force replaced existing state"
fi
grep -q 'state already exists (use --force to replace it)' "$ROOT/own-join-unforced.err" \
  || fail "join without --force changed its refusal: $(cat "$ROOT/own-join-unforced.err")"

echo "PASS: a sole bootstrap node killed or stopped and restarted gets both peers back without their restart, and join --force with its own invite is refused without changing its state"
