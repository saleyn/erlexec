# Docker group_exit Timeout - Sequence Diagram

```
Test                    exec-port               Process Group (pgid=1465)
                                               ├─ Parent shell (1465)
                                               └─ Background spam loop (child)
│                           │                        │
├─ Start process group ─────>│                       │
│  [stdin, stdout,          │ Create process ──────>├─ echo $$ > pidfile
│   monitor,                │ group: pgid=1465      ├─ Fork background child
│   kill_group,             │                       │  "while true; do echo spam; sleep 0.02; done"
│   notify_group_exit]      │                       ├─ echo ready
│                           │<─ stdout: "ready" ────┤
│                           │<─ Group alive ✓       │
│                           │                       │
├─ Send "done" on stdin ───>│                       │
│                           ├─ Read EOF on stdin ──>├─ Parent: got EOF, exit normally
│                           │                       ├─ Background: CONTINUES running
│                           │<─ Parent exits ───────┤
│                           │                       │
├─ Receive DOWN message ◄───│                       │
│  {'DOWN', 1465, ...}      │                       │
│                           │                       │
│ Now waiting for:          │                       │
│ {group_exit, 1465, ok}    │                       │
│                           │                       │
│ T+100ms:                  │                       │
│                           ├─ kill(-(1465), SIGTERM)── SIGTERM ────>├─ Background: IGNORES
│                           │  kill_result=0 ✓     │                 │  (still writing spam)
│                           │  errno=11             │                 │
│                           │  → group_alive=yes    │<─ stdout: "spam" ──┤
│                           │                       │
│ T+200ms:                  │                       │
│                           ├─ kill(-(1465), 0)    │
│                           │  kill_result=0 ✓     │
│                           │  → group_alive=YES   │
│                           │                       │
│ T+1000ms:                 │                       │
│ SIGKILL escalation        ├─ kill(-(1465), SIGKILL)── SIGKILL ───>├─ Background: SHOULD DIE
│                           │  kill_result=0 ✓     │                 │  BUT... DOESN'T
│                           │                       │<─ stdout: "spam" ──┤
│                           │                       │
│ T+1100ms:                 │                       │
│                           ├─ kill(-(1465), 0)    │
│                           │  kill_result=0 ✓     │
│                           │  errno=ESRCH         │
│                           │  → BUT alive=YES     │
│                           │  (because kill_result=0)
│                           │                       │
│ T+1200-5000ms:            │                       │
│                           ├─ kill(-(1465), 0) ──>├─ Every 100ms check
│                           │  kill_result=0 ✓     │
│                           │  → STILL alive=YES   │<─ CONTINUES writing spam
│                           │  (repeats every 100ms)
│                           │                       │
│ T+15000ms (TIMEOUT):      │                       │
├─ Timeout! No group_exit  │                       │
│  message received         │                       │
│                           │                       │
│ TEST FAILS ✗              │ Group still          │
│ Expected: ok              │ considered ALIVE     │
│ Got: timeout              │                       │
│                           │                       │
└───────────────────────────┴───────────────────────┴──────────────────┘


ANALYSIS:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

1. Parent shell exits → DOWN message arrives ✓
2. exec-port sends SIGTERM to group
   → Background process IGNORES it (keeps writing)
3. exec-port escalates to SIGKILL after 1 second
   → Background process STILL ALIVE (keeps writing)
4. kill(-(pgid), 0) check shows group_alive=YES
   → Because processes still exist in group
5. No group_exit notification sent
   → Waiting indefinitely for group to become empty
6. Test times out at 15 seconds ✗


ROOT CAUSE:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

Background shell process cannot be killed by SIGKILL in Docker.
Possible reasons:
  • Uninterruptible sleep (D state) - blocked in kernel
  • cgroup restrictions - Docker prevents termination
  • Signal delivery blocked - namespace boundary issue
  • Zombie process - can't be reaped


COMPARISON WITH macOS:
━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

macOS:
  T+100ms:  SIGTERM sent → Background process exits
  T+200ms:  kill(-(pgid), 0) returns ESRCH (group empty) ✓
  T+200ms:  group_exit notification sent ✓
  Result:   Test passes, notification arrives in ~200ms ✓

Docker:
  T+100ms:  SIGTERM sent → Background process IGNORES
  T+1000ms: SIGKILL sent → Background process SURVIVES
  T+5000ms: Still waiting, group still alive
  T+15000: TIMEOUT ✗
```
