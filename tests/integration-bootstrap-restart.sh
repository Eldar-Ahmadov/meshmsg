#!/usr/bin/env bash
# A bootstrap node whose invite lists only itself is restarted while the peers
# it bootstrapped keep running. They must dial it again on their own, without
# being restarted, so that it gets its peers back. Then `join --force` with the
# node's own invite must be refused without touching its state.
set -euo pipefail

BIN=${1:-target/debug/meshmsg}
BIN=$(realpath "$BIN")
ROOT=$(mktemp -d "${TMPDIR:-/tmp}/meshmsg-bootstrap-restart.XXXXXX")
# The peers re-dial a bootstrap node 65 s after they last heard its presence,
# which it announces every 30 s, on a 5 s tick. Allow for a slow relay on top.
RECONNECT_DEADLINE=${MESHMSG_RECONNECT_DEADLINE:-120}
declare -A PIDS=()
unset MESHMSG_STATE_DIR

cleanup() {
  set +e
  for node in "${!PIDS[@]}"; do
    "$BIN" --state-dir "$ROOT/$node" stop >/dev/null 2>&1
  done
  sleep 0.2
  for pid in "${PIDS[@]}"; do kill "$pid" >/dev/null 2>&1; done
  for pid in "${PIDS[@]}"; do wait "$pid" >/dev/null 2>&1; done
  if [[ ${KEEP_MESHMSG_TEST_STATE:-0} != 1 ]]; then rm -rf "$ROOT"; else echo "kept test state: $ROOT"; fi
}
trap cleanup EXIT INT TERM

fail() { echo "integration failure: $* (artifacts: $ROOT)" >&2; exit 1; }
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
  timeout 900 "$BIN" --state-dir "$ROOT/$node" daemon >"$ROOT/$node.daemon.log" 2>>"$ROOT/$node.daemon.err" &
  PIDS[$node]=$!
  # Startup allows 45 s to join the topic and 30 s for the endpoint to go online.
  wait_for 80 "$node daemon" status_ok "$node"
}
stop_node() {
  local node=$1
  "$BIN" --state-dir "$ROOT/$node" --json stop | grep -q '"type":"stopping"'
  wait "${PIDS[$node]}" || true
  unset 'PIDS[$node]'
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

# Restart the bootstrap node; b and c keep running.
stop_node a
start_node a
restarted=$SECONDS
wait_for "$RECONNECT_DEADLINE" "the restarted bootstrap node to be online" online a
echo "restarted bootstrap node is online after $((SECONDS - restarted))s"
wait_for "$((RECONNECT_DEADLINE - (SECONDS - restarted)))" "the restarted bootstrap node to see its peers" sees a "$B" "$C"
echo "restarted bootstrap node sees both peers after $((SECONDS - restarted))s"
wait_for 60 "b to see the restarted a" sees b "$A" "$C"
wait_for 60 "c to see the restarted a" sees c "$A" "$B"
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

echo "PASS: a restarted single-bootstrap node is re-dialed by running peers, and join --force with a node's own invite is refused without changing its state"
