#!/bin/bash
# TEST: Process Group Detection
#
# This test properly demonstrates the GitHub Actions bug
# Key: Use separate process to avoid killing the test itself
#
# This script can be started in CI by moving the test-pgid-cleanup.yaml
# to .github/workflows directory

echo "============================================================"
echo "FINAL: Process Group Detection Test"
echo "============================================================"
echo ""

echo "Step 1: Create a process group (in background)"
echo "---"

# Start in background so we don't get killed
{
  # Create new group with setsid
  setsid bash -c 'sleep 100' &
  CHILD_PID=$!

  # Give setsid time to move the child into its new group before reading PGID
  sleep 0.5

  # Get PGID
  PGID=$(ps -o pgid= -p $CHILD_PID 2>/dev/null | tr -d ' ')

  echo "Process group created:"
  echo "  PID:  $CHILD_PID"
  echo "  PGID: $PGID"

  if [ -z "$PGID" ]; then
    echo "  Error: Could not get PGID"
    exit 1
  fi

  sleep 0.5

  # Verify group exists
  echo ""
  echo "Step 2: Verify group exists"
  echo "---"

  if kill -0 -$PGID 2>/dev/null; then
    echo "✓ Group $PGID is alive"
  else
    echo "✗ Group $PGID not found"
    exit 1
  fi

  echo ""
  echo "Step 3: Kill the process group"
  echo "---"

  echo "Sending: kill -TERM -$PGID"
  kill -TERM -$PGID 2>/dev/null

  # Wait for processes to exit
  sleep 2

  echo "SIGTERM sent and time passed"

  echo ""
  echo "Step 4: Check if group is dead (CRITICAL TEST)"
  echo "---"
  echo ""
  echo "Command:  kill -0 -$PGID"
  echo "Meaning:  Check if process group $PGID still exists"
  echo "Expected: Return error (1) - group should be dead"
  echo ""

  if kill -0 -$PGID 2>/dev/null; then
    echo "Result:   Return success (0) - GROUP APPEARS ALIVE"
    echo ""
    echo "✗ FAIL: This indicates the GitHub Actions bug"
    echo ""
    echo "Even though SIGTERM was sent and time has passed:"
    echo "  - All child processes should be dead"
    echo "  - But group still appears to exist"
    echo "  - Process management code will escalate to SIGKILL"
    echo ""
    exit 1
  else
    echo "Result:   Return error (1) - group is dead"
    echo ""
    echo "✓ PASS: Correct behavior"
    echo "Process group was properly cleaned up"
    exit 0
  fi
} &

# Wait for background test and propagate its PASS/FAIL exit status
wait $!
