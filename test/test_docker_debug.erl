-module(test_docker_debug).

-include_lib("eunit/include/eunit.hrl").

docker_debug_test_() ->
  {setup, fun start_exec/0, fun stop_exec/1,
   [
    {timeout, 60, fun test_process_group_with_background/0}
   ]}.

start_exec() ->
  case exec:start([{debug, 1}]) of
    {ok, Pid} -> Pid;
    {error, {already_started, Pid}} -> Pid
  end.

stop_exec(Pid) ->
  try gen_server:stop(Pid, normal, 5000)
  catch _:_ -> ok
  end.

%% Test: Create a process group with a background child (like item1a_negative)
%% and monitor what happens during cleanup
test_process_group_with_background() ->
  PidFile = "/tmp/erl_test_debug.pid",

  % Same command as noisy_leader_cmd in item1a_negative
  Cmd = "sh -c 'echo $$ > " ++ PidFile ++
        "; while true; do echo spam; sleep 0.02; done' & "
        "while [ ! -s " ++ PidFile ++ " ]; do sleep 0.02; done; echo ready; read done; exit 0",

  ?debugFmt("Starting process group with background child", []),
  {ok, Leader, G} = exec:run(["/bin/sh", "-c", Cmd],
      [stdin, stdout, monitor, kill_group, notify_group_exit,
       {group, 0}, {kill_timeout, 1}]),

  ?debugFmt("Waiting for ready marker...", []),
  receive
    {stdout, Leader, <<"ready\n">>} ->
      ?debugFmt("Got ready marker", [])
  after 5000 ->
      ?debugFmt("TIMEOUT waiting for ready marker!", [])
  end,

  % Send done to trigger parent exit
  ?debugFmt("Sending 'done' to trigger parent exit", []),
  ok = exec:send(Leader, <<"done\n">>),

  % Wait for DOWN message (parent process exit)
  ?debugFmt("Waiting for DOWN message...", []),
  receive
    {'DOWN', G, process, Leader, normal} ->
      ?debugFmt("Got DOWN message - parent exited normally", [])
  after 5000 ->
      ?debugFmt("TIMEOUT waiting for DOWN message!", [])
  end,

  % Now wait for group_exit notification
  ?debugFmt("Waiting for group_exit notification...", []),
  StartWait = os:system_time(millisecond),
  receive
    {group_exit, G, Result} ->
      EndWait = os:system_time(millisecond),
      Elapsed = EndWait - StartWait,
      ?debugFmt("Got group_exit notification: ~w after ~wms", [Result, Elapsed]);
    Other ->
      ?debugFmt("Got unexpected message: ~w", [Other])
  after 15000 ->
      ?debugFmt("TIMEOUT waiting for group_exit after 15 seconds!", []),
      % Try to check if process is still alive
      case file:read_file(PidFile) of
        {ok, Bin} ->
          PidStr = string:trim(binary_to_list(Bin)),
          Ps = os:cmd("ps -p " ++ PidStr ++ " 2>/dev/null"),
          ?debugFmt("Process status check: ~s", [Ps]);
        {error, E} ->
          ?debugFmt("Could not read pid file: ~w", [E])
      end
  end,

  % Cleanup
  file:delete(PidFile),
  ok.
