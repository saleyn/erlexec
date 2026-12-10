%%%-------------------------------------------------------------------------------------
%%% EUnit test for the {timeout, Ms} watchdog under continuous output.
%%%
%%% A child that writes to stdout without pause keeps the event loop busy with
%%% stream data. The watchdog must still stop it close to its deadline. The event
%%% loop checks children at least every CHECK_CHILDREN_INTERVAL_USEC, so the
%%% deadline is not starved by the stream data.
%%%-------------------------------------------------------------------------------------
-module(test_exec_watchdog).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 60).
-define(WATCHDOG_MS, 500).
% Generous bound: the watchdog fires at about 500 ms, so 3 s leaves room for a
% slow CI machine but still fails if the deadline is starved.
-define(LIMIT_MS, 3000).

watchdog_test_() ->
  {setup, fun erlexec_test_quiet:on/0, fun(_) -> erlexec_test_quiet:off() end,
   [
    {setup, fun start_exec/0, fun stop_exec/1,
     [{timeout, ?TIMEOUT, fun watchdog_fires_under_continuous_output/0}]}
   ]}.

%%-----------------------------------------------------------------------------
%% Tests
%%-----------------------------------------------------------------------------

watchdog_fires_under_continuous_output() ->
  Cmd = ["/bin/sh", "-c",
         "while true; do echo xxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxxx; done"],
  T0 = erlang:monotonic_time(millisecond),
  {ok, Pid, OsPid} = exec:run(Cmd, [stdout, monitor, {timeout, ?WATCHDOG_MS}]),
  Reason = drain_until_down(OsPid, Pid, T0 + ?LIMIT_MS),
  Elapsed = erlang:monotonic_time(millisecond) - T0,
  ?assertMatch({exit_status, _}, Reason),
  ?assert(Elapsed < ?LIMIT_MS).

% Consumes the stdout messages as they arrive. A selective receive that leaves
% them queued rescans a mailbox that keeps growing, which slows this process
% down so much that it cannot see the 'DOWN' in time.
drain_until_down(OsPid, Pid, Deadline) ->
  case erlang:monotonic_time(millisecond) > Deadline of
    true ->
      _ = os:cmd("kill -9 " ++ integer_to_list(OsPid) ++ " 2>/dev/null"),
      erlang:error({watchdog_starved, ?LIMIT_MS});
    false ->
      receive
        {stdout, OsPid, _Data} ->
          drain_until_down(OsPid, Pid, Deadline);
        {'DOWN', OsPid, process, Pid, Reason} ->
          Reason
      after 100 ->
        drain_until_down(OsPid, Pid, Deadline)
      end
  end.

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
