%%%-------------------------------------------------------------------------------------
%%% EUnit tests for stop_child() and finalize() in exec-port.
%%%
%%% 1. A stop whose kill signals all fail must not drop the child from tracking.
%%%    The child stays tracked, and its exit is still reported with 'DOWN'.
%%%    (stop_child() used to erase the child and then write to the freed entry.)
%%%
%%% 2. Shutdown must kill an expired custom kill helper. finalize() probes the
%%%    helper pid itself. It used to look the pid up in the children map, so the
%%%    helper survived shutdown.
%%%-------------------------------------------------------------------------------------
-module(test_exec_stop_tracking).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 60).

stop_tracking_test_() ->
  {setup, fun erlexec_test_quiet:on/0, fun(_) -> erlexec_test_quiet:off() end,
   [
    {setup, fun start_exec/0, fun stop_exec/1,
     [{timeout, ?TIMEOUT, fun failed_stop_keeps_child_tracked/0}]},
    {setup, fun start_exec/0, fun stop_exec/1,
     [{timeout, ?TIMEOUT, fun shutdown_kills_expired_kill_helper/0}]}
   ]}.

%%-----------------------------------------------------------------------------
%% Tests
%%-----------------------------------------------------------------------------

% The group kill fails with ESRCH because kill_group without {group, _} has no
% group to signal. The stop must return, the child must remain tracked, and its
% exit must still produce 'DOWN'.
failed_stop_keeps_child_tracked() ->
  {ok, Pid, OsPid} = exec:run(["/bin/sh", "-c", "echo ready; sleep 2"],
                              [stdout, monitor, kill_group, {kill_timeout, 1}]),
  receive {stdout, OsPid, <<"ready\n">>} -> ok after 5000 -> erlang:error(not_ready) end,
  _ = exec:stop(Pid),
  ?assert(lists:member(OsPid, exec:which_children())),
  receive
    {'DOWN', OsPid, process, Pid, _Reason} -> ok
  after 10000 ->
    erlang:error(no_down_after_failed_stop)
  end,
  ?assertNot(lists:member(OsPid, exec:which_children())).

% Stop a child that has a custom kill command. The target exits on its own
% before the kill timeout, so check_child() never SIGKILLs the helper, and the
% helper stays in transient_pids after its deadline. The helper ignores SIGTERM,
% so the process-group SIGTERM at shutdown does not kill it. A second,
% long-running child keeps the shutdown loop going, and that loop must SIGKILL
% the expired helper.
shutdown_kills_expired_kill_helper() ->
  Dir     = tmp_dir(),
  Script  = filename:join(Dir, "kill_helper.sh"),
  PidFile = filename:join(Dir, "helper.pid"),
  ok = file:write_file(Script,
         "#!/bin/sh\ntrap '' TERM\necho $$ > " ++ PidFile ++ "\nexec sleep 60\n"),
  ok = file:change_mode(Script, 8#755),

  {ok, Target, _} = exec:run("sleep 1",
                             [monitor, {kill, Script}, {kill_timeout, 3}]),
  _ = exec:stop(Target),
  HelperPid = wait_for_file(PidFile, 5000),
  receive {'DOWN', _, process, Target, _} -> ok after 10000 -> erlang:error(no_target_down) end,
  % The helper's 3s deadline passes while the target is already gone.
  timer:sleep(3500),

  {ok, _Survivor, _} = exec:run("sleep 60", []),
  ok = gen_server:stop(whereis(exec), normal, 15000),
  ?assertEqual(false, alive_after(HelperPid, 5000)),
  file:del_dir_r(Dir).

%%-----------------------------------------------------------------------------
%% Helpers
%%-----------------------------------------------------------------------------

tmp_dir() ->
  Base = os:getenv("TMPDIR", "/tmp"),
  Dir = filename:join(Base, "erlexec_stop_tracking_" ++ os:getpid() ++ "_" ++
                      integer_to_list(erlang:unique_integer([positive]))),
  ok = filelib:ensure_dir(filename:join(Dir, "x")),
  Dir.

wait_for_file(File, Ms) ->
  wait_for_file(File, Ms, erlang:monotonic_time(millisecond) + Ms).

wait_for_file(File, Ms, Deadline) ->
  case file:read_file(File) of
    {ok, Bin} when byte_size(Bin) > 0 ->
      binary_to_integer(string:trim(Bin));
    _ ->
      case erlang:monotonic_time(millisecond) > Deadline of
        true  -> erlang:error({no_file, File, Ms});
        false -> timer:sleep(50), wait_for_file(File, Ms, Deadline)
      end
  end.

% Returns true if the pid is still alive after Ms, and false as soon as it is gone.
alive_after(OsPid, Ms) ->
  Deadline = erlang:monotonic_time(millisecond) + Ms,
  alive_after_loop(OsPid, Deadline).

alive_after_loop(OsPid, Deadline) ->
  case filelib:is_dir("/proc/" ++ integer_to_list(OsPid)) andalso
       not is_zombie(OsPid) of
    false -> false;
    true ->
      case erlang:monotonic_time(millisecond) > Deadline of
        true  -> true;
        false -> timer:sleep(100), alive_after_loop(OsPid, Deadline)
      end
  end.

% A zombie has exited, so it counts as dead for this test.
is_zombie(OsPid) ->
  case file:read_file("/proc/" ++ integer_to_list(OsPid) ++ "/stat") of
    {ok, Stat} -> binary:match(Stat, <<") Z ">>) =/= nomatch;
    _          -> true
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
