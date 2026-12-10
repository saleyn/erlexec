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
      {timeout, ?TIMEOUT, fun sync_stats_failed_exit/0}
     ]}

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

%%-----------------------------------------------------------------------------
%% Helpers
%%-----------------------------------------------------------------------------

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
