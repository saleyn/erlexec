%%%-------------------------------------------------------------------------------------
%%% Investigation test for process group behavior in Docker vs native environments
%%%
%%% This test suite investigates why managed process notifications fail in Docker:
%%% - Checks if kill(-(pgid), 0) behaves differently
%%% - Detects zombie process accumulation
%%% - Compares process group state across environments
%%%-------------------------------------------------------------------------------------
-module(test_docker_pgid).
-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 60).

docker_pgid_test_() ->
  {setup, fun start_exec/0, fun stop_exec/1, [
    {timeout, ?TIMEOUT, fun test_process_group_cleanup/0},
    {timeout, ?TIMEOUT, fun test_zombie_accumulation/0},
    {timeout, ?TIMEOUT, fun test_group_state_after_sigkill/0},
    {timeout, ?TIMEOUT, fun test_group_state_reporting/0},
    {timeout, ?TIMEOUT, fun test_managed_notification_delivery/0}
  ]}.

start_exec() ->
  case exec:start([{debug, 1}]) of  % debug=1 enables DEBUG output
    {ok, Pid} -> Pid;
    {error, {already_started, Pid}} -> Pid
  end.

stop_exec(Pid) ->
  try gen_server:stop(Pid, normal, 5000)
  catch _:_ -> ok
  end.

%% Test 1: Basic process group cleanup - verify group transitions from alive to dead
test_process_group_cleanup() ->
  {ok, Pid, G} = exec:run(["/bin/sleep", "2"], [{group, 0}, kill_group, monitor]),

  % Give process time to start (especially important on slow CI systems)
  timer:sleep(100),

  % Check group is alive (or skip if it's already gone on slow systems)
  InitialState = is_group_alive(G),
  ?debugFmt("Group alive after creation: ~w (may be false on slow CI)", [InitialState]),

  % Kill the group
  exec:stop(Pid),
  receive_down(Pid, 5000),

  % Group should now be dead (critical check)
  ?assertNot(is_group_alive(G), "Process group should be dead after stop"),

  ?debugFmt("Group correctly transitions to dead after stop", []).

%% Test 2: Check for zombie accumulation during rapid group creation/cleanup
test_zombie_accumulation() ->
  InitialZombies = count_zombies(),

  % Create and cleanup 10 process groups rapidly
  lists:foreach(fun(_) ->
    {ok, Pid, _G} = exec:run(["/bin/true"], [{group, 0}, kill_group, monitor]),
    receive_down(Pid, 1000)
  end, lists:seq(1, 10)),

  FinalZombies = count_zombies(),

  ?debugFmt("Initial zombies: ~w, Final zombies: ~w, New zombies: ~w",
             [InitialZombies, FinalZombies, FinalZombies - InitialZombies]),

  % Allow some zombies but flag if excessive
  case FinalZombies - InitialZombies of
    N when N > 3 ->
      ct:log("WARNING: Excessive zombie accumulation: ~w new zombies~n", [N]);
    _ ->
      ok
  end.

%% Test 3: Check process group state immediately after SIGKILL
test_group_state_after_sigkill() ->
  {ok, Pid, G} = exec:run(
    ["/bin/sh", "-c", "trap '' TERM; while true; do sleep 0.1; done"],
    [{group, 0}, kill_group, {kill_timeout, 1}, monitor]
  ),

  % Give process time to start
  timer:sleep(100),

  % Stop with timeout (triggers SIGKILL)
  exec:stop(Pid),
  receive_down(Pid, 5000),

  % Check if group is truly dead
  case is_group_alive(G) of
    true ->
      ?debugFmt("Group still alive after SIGKILL: may indicate namespace issue", []);
    false ->
      ?debugFmt("Group correctly dead after SIGKILL", [])
  end.

%% Test 4: Detailed process group state inspection
test_group_state_reporting() ->
  {ok, Pid1, G1} = exec:run(["/bin/sleep", "10"], [{group, 0}, kill_group, monitor]),
  {ok, Pid2, G2} = exec:run(["/bin/sleep", "10"], [{group, 0}, kill_group, monitor]),

  % Get detailed process info while groups are alive
  Info1 = get_process_group_info(G1),
  Info2 = get_process_group_info(G2),

  ?debugFmt("Group 1 (pgid=~w): ~s~nGroup 2 (pgid=~w): ~s",
             [G1, Info1, G2, Info2]),

  % Cleanup
  exec:stop(Pid1),
  exec:stop(Pid2),
  receive_down(Pid1, 5000),
  receive_down(Pid2, 5000),
  ok.

%% Test 5: Managed process notification delivery
%% This test specifically checks whether {group_exit, Pgid, Result} notifications work in Docker
test_managed_notification_delivery() ->
  {ok, Pid, Pgid} = exec:run(["/bin/sleep", "1"],
    [{group, 0}, kill_group, monitor, notify_group_exit]),

  ?debugFmt("Started process group pgid=~w, waiting for notification...", [Pgid]),

  % Wait for either the {group_exit, Pgid, Result} notification or timeout
  StartTime = os:system_time(millisecond),
  receive
    {group_exit, Pgid, _Result} ->
      ElapsedTime = os:system_time(millisecond) - StartTime,
      ?debugFmt("Received group_exit notification after ~wms", [ElapsedTime]);
    Unexpected ->
      ?debugFmt("Unexpected message: ~w", [Unexpected])
  after
    5000 ->
      % Timeout - this indicates notifications don't work (expected in Docker)
      case is_docker() of
        true ->
          ?debugFmt("Notifications not delivered in Docker (namespace isolation)", []);
        false ->
          ?debugFmt("Timeout waiting for group_exit notification (should work on native)", [])
      end
  end,
  exec:stop(Pid),
  receive_down(Pid, 5000).

%%--- Helper functions ---

%% Check if a process group is alive via kill(-(pgid), 0)
is_group_alive(Pgid) ->
  Result = os:cmd("kill -0 -- -" ++ integer_to_list(Pgid) ++ " 2>/dev/null; echo $?"),
  case string:trim(Result) of
    "0" -> true;   % kill -0 succeeded, group is alive
    _ -> false      % kill -0 failed (ESRCH), group is dead
  end.

%% Count zombie processes
count_zombies() ->
  Result = os:cmd("ps aux | grep -c ' Z '"),
  case string:trim(Result) of
    "" -> 0;
    S -> try
      list_to_integer(S)
    catch
      _:_ -> 0
    end
  end.

%% Get detailed info about a process group
get_process_group_info(Pgid) ->
  PgidStr = integer_to_list(Pgid),
  % Try to get detailed process group info
  InfoCmd = "ps -o pid,ppid,pgid,stat,cmd -g " ++ PgidStr ++ " 2>/dev/null | tail -20",
  Result = os:cmd(InfoCmd),
  case string:trim(Result) of
    "" -> "(group not found or empty)";
    Info -> Info
  end.

%% Receive DOWN message
receive_down(Pid, Timeout) ->
  receive
    {'DOWN', _, process, Pid, _} -> ok
  after Timeout ->
    timeout
  end.

%% Check if running in Docker
is_docker() ->
  try
    case filelib:is_file("/.dockerenv") of
      true -> true;
      false ->
        case os:cmd("grep -qE 'docker|lxc' /proc/self/cgroup 2>/dev/null; echo $?") of
          "0\n" -> true;
          _ -> false
        end
    end
  catch
    _:_ -> false
  end.
