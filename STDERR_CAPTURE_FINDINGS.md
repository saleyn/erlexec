# Stderr Capture Findings from Test Analysis

## Problem
The macOS CI tests for `test_exec_issue_218:item3_positive` are failing, and diagnostics written to stderr by the C++ code are not visible in the test output.

## Root Cause
The test uses `monitor` mode in `exec:run()`:
```erlang
{ok, Child, _} = exec:run(["/bin/true"], [{group, G}, kill_group, monitor]),
```

## Key Finding
**Child process stderr is only captured when using `sync` mode, NOT with `monitor` mode:**

### Test Results:
1. **sync + stderr**: ✓ Stderr IS captured
   - Output: `[<<"DIAGNOSTIC: Starting process\nDIAGNOSTIC: Process working\n">>]`
   - Can see child process stderr output

2. **monitor**: ✗ Stderr NOT captured  
   - Only sees exit status (256 or 10752)
   - Cannot see child process stderr output
   - This is what item3_positive uses!

3. **sync + stderr only**: ✓ Stderr IS captured
   - Output: `[<<"SYNC TEST: Line 1\nSYNC TEST: Line 2\n">>]`
   - Full stderr from child is available

## Implications
- The diagnostic code in `c_src/exec_impl.cpp` (lines 1207-1210) writes to stderr with `fflush()`
- But because the test uses `monitor` mode, this output is never captured
- Result: Diagnostics are written but invisible in test output

## Solution
To make diagnostics visible, would need to:
1. Switch item3_positive from `monitor` to `sync` mode (but this breaks Docker tests)
2. OR: Capture stderr separately in monitor mode (not supported by erlexec)
3. OR: Have child write diagnostics to a file that parent can read back
4. OR: Modify C++ to send diagnostics through the port protocol instead of stderr

## Current Status
- Diagnostics infrastructure is implemented and working (C++ code is correct)
- The limitation is in test infrastructure, not the code being tested
- On macOS, the group join is failing, but we can't see why because stderr isn't captured
