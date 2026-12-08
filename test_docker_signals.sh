#!/bin/bash

# Standalone test to verify that background shell processes survive SIGKILL in containers
# Run this locally: bash test_docker_signals.sh

set -e

echo "=== Docker Signal Delivery Test ==="
echo ""
echo "This test verifies whether a background shell process can be killed with SIGKILL"
echo "in a Docker/Podman container. If it survives SIGKILL, that explains the Docker"
echo "group_exit timeout issue."
echo ""

# Create temp directory for PID file
TEST_DIR="/tmp/docker_signal_test_$$"
mkdir -p "$TEST_DIR"
PID_FILE="$TEST_DIR/bg_process.pid"
LOG_FILE="$TEST_DIR/output.log"

cleanup() {
  rm -rf "$TEST_DIR"
}
trap cleanup EXIT

echo "Test 1: Running on native system (baseline)"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"

# Run in background to get process group
bash -c "
  sh -c 'echo \$\$ > $PID_FILE; while true; do echo spam; sleep 0.02; done' &
  while [ ! -s $PID_FILE ]; do sleep 0.02; done
  echo ready
  read done
  exit 0
" > "$LOG_FILE" 2>&1 &

MAIN_PID=$!
sleep 0.5  # Let it start

if [ -f "$PID_FILE" ]; then
  BG_PID=$(cat "$PID_FILE")
  PGID=$(ps -o pgid= -p $MAIN_PID | tr -d ' ')

  echo "Main process PID: $MAIN_PID"
  echo "Background process PID: $BG_PID"
  echo "Process group: $PGID"

  # Send "done" to trigger parent exit
  echo "done" | timeout 1 bash -c "cat > /proc/$MAIN_PID/fd/0" 2>/dev/null || true
  sleep 0.2

  echo ""
  echo "After parent exits, checking if background process is alive..."
  if ps -p $BG_PID > /dev/null 2>&1; then
    echo "✓ Background process ALIVE: $(ps -o comm= -p $BG_PID)"
  else
    echo "✗ Background process DEAD"
  fi

  # Send SIGTERM to process group
  echo ""
  echo "Sending SIGTERM to process group $PGID..."
  kill -TERM -$PGID 2>/dev/null || true
  sleep 0.5

  if ps -p $BG_PID > /dev/null 2>&1; then
    echo "✓ After SIGTERM: Background process STILL ALIVE"

    # Send SIGKILL to process group
    echo ""
    echo "Sending SIGKILL to process group $PGID..."
    kill -KILL -$PGID 2>/dev/null || true
    sleep 0.5

    if ps -p $BG_PID > /dev/null 2>&1; then
      echo "✗ After SIGKILL: Background process STILL ALIVE (THIS IS THE DOCKER BUG)"
      echo ""
      echo "Process state:"
      ps aux | grep $BG_PID | grep -v grep || echo "  (not found in ps aux)"
    else
      echo "✓ After SIGKILL: Background process DEAD (expected)"
    fi
  else
    echo "✓ After SIGTERM: Background process DEAD (killed by SIGTERM)"
  fi

  # Cleanup
  kill -KILL -$PGID 2>/dev/null || true
  wait 2>/dev/null || true
fi

echo ""
echo ""
echo "Test 2: Running in Docker container"
echo "━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━"
echo ""

# Check if docker/podman available
if command -v docker &> /dev/null; then
  CONTAINER_CMD="docker"
elif command -v podman &> /dev/null; then
  CONTAINER_CMD="podman"
else
  echo "Docker/Podman not available, skipping container test"
  exit 0
fi

echo "Using: $CONTAINER_CMD"
echo ""

# Create test script inside container
TEST_SCRIPT="$TEST_DIR/test.sh"
cat > "$TEST_SCRIPT" << 'SCRIPT'
#!/bin/bash
set -e

TEST_DIR="/tmp/test_$$"
mkdir -p "$TEST_DIR"
PID_FILE="$TEST_DIR/bg_process.pid"

# Run the same command as the failing test
bash -c "
  sh -c 'echo \$\$ > $PID_FILE; while true; do echo spam; sleep 0.02; done' &
  while [ ! -s $PID_FILE ]; do sleep 0.02; done
  echo ready
  read done
  exit 0
" > /tmp/output.log 2>&1 &

MAIN_PID=$!
sleep 0.5

BG_PID=$(cat "$PID_FILE" 2>/dev/null || echo "")
PGID=$(ps -o pgid= -p $MAIN_PID 2>/dev/null | tr -d ' ' || echo "")

echo "Container test:"
echo "  Main PID: $MAIN_PID"
echo "  Background PID: $BG_PID"
echo "  Process group: $PGID"

# Send "done" to trigger parent exit
echo "done" | timeout 1 bash -c "cat > /proc/$MAIN_PID/fd/0" 2>/dev/null || true
sleep 0.2

echo "After parent exit:"
if [ -n "$BG_PID" ] && ps -p $BG_PID > /dev/null 2>&1; then
  echo "  ✓ Background ALIVE"

  echo "Sending SIGKILL to group -$PGID..."
  kill -KILL -$PGID 2>/dev/null || true
  sleep 0.5

  if ps -p $BG_PID > /dev/null 2>&1; then
    echo "  ✗ After SIGKILL: STILL ALIVE - BUG CONFIRMED"
    ps aux | grep $BG_PID | grep -v grep || true
  else
    echo "  ✓ After SIGKILL: DEAD"
  fi
else
  echo "  ✗ Background DEAD"
fi

rm -rf "$TEST_DIR"
SCRIPT

chmod +x "$TEST_SCRIPT"

# Run test in container
echo "Running test in $CONTAINER_CMD container..."
echo ""

$CONTAINER_CMD run --rm -v "$TEST_SCRIPT:/test.sh" alpine:latest /test.sh

echo ""
echo "=== Test Complete ==="
echo ""
echo "If you see 'BUG CONFIRMED' above, the background process survived SIGKILL"
echo "in the container, which explains the Docker group_exit timeout issue."
