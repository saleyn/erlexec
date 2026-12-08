#!/bin/bash

# Improved test using proper process group handling
# This creates the same scenario as the failing Erlang test

echo "=== Testing Background Process Signal Delivery ==="
echo ""

TEST_DIR="/tmp/signal_test_$$"
mkdir -p "$TEST_DIR"
PID_FILE="$TEST_DIR/bg.pid"
OUT_FILE="$TEST_DIR/output.log"

cleanup() {
  # Kill the entire process group
  if [ -n "$PGID" ]; then
    kill -KILL -$PGID 2>/dev/null || true
  fi
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT

# Start the process group and capture both PID and PGID
# Using setsid to ensure it creates a new session (like exec:run does with {group, 0})
echo "Starting process group with background child..."
setsid bash -c "
  sh -c 'echo \$BASHPID > $PID_FILE; (while true; do echo spam; sleep 0.02; done) &' &
  while [ ! -s $PID_FILE ]; do sleep 0.02; done
  echo ready
  read line
  exit 0
" > "$OUT_FILE" 2>&1 &

MGMT_PID=$!
sleep 0.5

BG_PID=$(cat "$PID_FILE" 2>/dev/null)
PGID=$(ps -o pgid= -p $MGMT_PID 2>/dev/null | tr -d ' ')

echo "Management PID: $MGMT_PID"
echo "Background PID: $BG_PID"
echo "Process Group: $PGID"
echo ""

if [ -z "$PGID" ] || [ -z "$BG_PID" ]; then
  echo "ERROR: Could not get PGID or BG_PID"
  exit 1
fi

# Verify both processes are running
echo "Verifying processes are alive before signals..."
ps -p $MGMT_PID > /dev/null 2>&1 && echo "  ✓ Management process running" || echo "  ✗ Management process not found"
ps -p $BG_PID > /dev/null 2>&1 && echo "  ✓ Background process running" || echo "  ✗ Background process not found"
ps -p $PGID > /dev/null 2>&1 && echo "  ✓ Process group has members" || echo "  ✗ Process group appears empty"

echo ""
echo "Sending stdin EOF to management process (should exit normally)..."
# Close stdin to trigger parent exit
exec 3>&-
sleep 0.2

if ps -p $MGMT_PID > /dev/null 2>&1; then
  echo "  Management process still running, sending it SIGTERM"
  kill -TERM $MGMT_PID 2>/dev/null || true
  sleep 0.2
fi

echo "  Background process check: $(ps -p $BG_PID > /dev/null 2>&1 && echo 'ALIVE' || echo 'DEAD')"

echo ""
echo "Sending SIGTERM to process group -$PGID..."
kill -TERM -$PGID 2>/dev/null || true
sleep 0.5

BG_ALIVE=$(ps -p $BG_PID > /dev/null 2>&1 && echo "YES" || echo "NO")
echo "  Background process after SIGTERM: $BG_ALIVE"

if [ "$BG_ALIVE" = "YES" ]; then
  echo ""
  echo "Sending SIGKILL to process group -$PGID..."
  kill -KILL -$PGID 2>/dev/null || true
  sleep 0.5

  BG_ALIVE=$(ps -p $BG_PID > /dev/null 2>&1 && echo "YES" || echo "NO")
  echo "  Background process after SIGKILL: $BG_ALIVE"

  if [ "$BG_ALIVE" = "YES" ]; then
    echo ""
    echo "⚠️  BACKGROUND PROCESS SURVIVED SIGKILL!"
    echo ""
    echo "This reproduces the Docker issue where group_exit never arrives."
    echo "Process state:"
    ps aux | grep "$BG_PID" | grep -v grep
  else
    echo ""
    echo "✓ Background process killed successfully"
  fi
fi

echo ""
echo "Process group liveness check using kill(-(pgid), 0)..."
if kill -0 -$PGID 2>/dev/null; then
  echo "  ✗ Group is ALIVE (kill -0 succeeded)"
else
  echo "  ✓ Group is DEAD (kill -0 failed with ESRCH)"
fi
