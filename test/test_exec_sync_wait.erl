%%%-------------------------------------------------------------------------------------
%%% EUnit tests for the Erlang-side completion helpers in exec.erl:
%%%
%%% 1. sync + stats returns {ok, [{stats, Stats} | Output]} on a normal exit, and
%%%    {error, [Reason, {stats, Stats} | Output]} on a failed one.
%%% 2. stop_and_wait/2 returns the exit status for a process that was started
%%%    without the monitor option, and for a caller that did not start it.
%%% 3. ospid/1 leaves unrelated messages in the caller's mailbox.
%%% 4. A quiet sync command is not cut off after 30 seconds.
%%%-------------------------------------------------------------------------------------
-module(test_exec_sync_wait).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 90).

sync_wait_test_() ->
  {setup, fun erlexec_test_quiet:on/0, fun(_) -> erlexec_test_quiet:off() end,
   [
    {setup, fun start_exec/0, fun stop_exec/1,
     [
      {timeout, ?TIMEOUT, fun sync_stats_normal_exit/0},
      {timeout, ?TIMEOUT, fun sync_stats_failed_exit/0},
      {timeout, ?TIMEOUT, fun stop_and_wait_unmonitored/0},
      {timeout, ?TIMEOUT, fun stop_and_wait_from_other_process/0},
      {timeout, ?TIMEOUT, fun ospid_keeps_unrelated_message/0}
     ]},
    {setup, fun start_exec/0, fun stop_exec/1,
     [{timeout, ?TIMEOUT, fun sync_quiet_command_past_30s/0}]}
   ]}.

%%-----------------------------------------------------------------------------
%% Tests
%%-----------------------------------------------------------------------------

sync_stats_normal_exit() ->
  {ok, [{stats, Stats}, {stdout, [<<"ok\n">>]}]} =
    exec:run("echo ok", [sync, stdout, stats]),
  ?assert(is_map(Stats)),
  ?assert(is_map_key(wall_time_ms, Stats)).

sync_stats_failed_exit() ->
  % The status is the raw wait status, so only its shape is checked here.
  {error, [{exit_status, _}, {stats, Stats}]} =
    exec:run(["/bin/sh", "-c", "exit 3"], [sync, stats]),
  ?assert(is_map(Stats)).

% The process was not started with the monitor option, so the wait depends on
% stop_and_wait/2 monitoring it itself.
stop_and_wait_unmonitored() ->
  {ok, Pid, _OsPid} = start_ready_sleep([]),
  {Elapsed, Res} = timed(fun() -> exec:stop_and_wait(Pid, 5000) end),
  ?assertNotEqual({error, timeout}, Res),
  ?assert(Elapsed < 4000).

% A caller other than the one that started the process waits for its exit.
stop_and_wait_from_other_process() ->
  {ok, Pid, _OsPid} = start_ready_sleep([monitor]),
  Self = self(),
  spawn(fun() -> Self ! {waited, exec:stop_and_wait(Pid, 5000)} end),
  receive
    {waited, Res} -> ?assertNotEqual({error, timeout}, Res)
  after 8000 ->
    erlang:error(waiter_timed_out)
  end.

ospid_keeps_unrelated_message() ->
  {ok, Pid, OsPid} = start_ready_sleep([monitor]),
  self() ! unrelated_message,
  ?assertEqual(OsPid, exec:ospid(Pid)),
  receive
    unrelated_message -> ok
  after 1000 ->
    erlang:error(unrelated_message_consumed)
  end,
  _ = exec:stop(Pid),
  receive {'DOWN', OsPid, process, Pid, _} -> ok after 5000 -> ok end.

% A command that prints nothing for 31 s must still return its output.
sync_quiet_command_past_30s() ->
  ?assertEqual({ok, [{stdout, [<<"done\n">>]}]},
               exec:run(["/bin/sh", "-c", "sleep 31; echo done"], [sync, stdout])).

%%-----------------------------------------------------------------------------
%% Helpers
%%-----------------------------------------------------------------------------

timed(Fun) ->
  T0 = erlang:monotonic_time(millisecond),
  Res = Fun(),
  {erlang:monotonic_time(millisecond) - T0, Res}.

% Starts a 10 s sleep and returns once it is running. A stop sent before the
% child has exec'd can be lost, because the child still has the port's SIGTERM
% handler. The shell prints "ready" only after it has exec'd, so the tests wait
% for that line first.
start_ready_sleep(Opts) ->
  {ok, Pid, OsPid} =
    exec:run(["/bin/sh", "-c", "echo ready; exec sleep 10"], [stdout | Opts]),
  receive
    {stdout, OsPid, <<"ready\n">>} -> {ok, Pid, OsPid}
  after 5000 ->
    erlang:error(not_ready)
  end.

% Same fixture as test_exec_issue_218: exec is a permanent worker of the erlexec
% application, so an existing manager is reused.
start_exec() ->
  wait_for_exec(100).

wait_for_exec(0) ->
  erlang:error(exec_not_running);
wait_for_exec(N) ->
  case whereis(exec) of
    undefined ->
      case exec:start([]) of
        {ok, Pid}                       -> Pid;
        {error, {already_started, Pid}} -> Pid;
        _                               -> timer:sleep(50), wait_for_exec(N - 1)
      end;
    Pid ->
      Pid
  end.

stop_exec(Pid) ->
  try gen_server:stop(Pid, normal, 15000)
  catch _:_ -> ok
  end.
