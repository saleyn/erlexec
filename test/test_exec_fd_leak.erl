%%%-------------------------------------------------------------------------------------
%%% EUnit tests for file descriptor ownership in exec-port's start_child().
%%%
%%% A spawn that fails after some of its stdio fds are already open (for example a
%%% stdin pipe followed by a stdout file that cannot be created) must release every
%%% fd it opened. Otherwise each failed exec:run/2 permanently leaks fds inside
%%% exec-port until EMFILE breaks unrelated jobs.
%%%
%%% The fd counts are read from /proc/<exec-port pid>/fd, so these tests run on
%%% Linux only.
%%%-------------------------------------------------------------------------------------
-module(test_exec_fd_leak).

-include_lib("eunit/include/eunit.hrl").

-define(TIMEOUT, 60).
-define(ITERATIONS, 25).
-define(BAD_FILE, "/nonexistent_erlexec_dir_fd_leak/out").

fd_leak_test_() ->
  case os:type() of
    {unix, linux} ->
      {setup, fun erlexec_test_quiet:on/0, fun(_) -> erlexec_test_quiet:off() end,
       [
        {setup, fun start_exec/0, fun stop_exec/1,
         [
          {timeout, ?TIMEOUT, fun failed_stdout_file_does_not_leak/0},
          {timeout, ?TIMEOUT, fun failed_stderr_file_does_not_leak/0},
          {timeout, ?TIMEOUT, fun failed_pty_stdout_file_does_not_leak/0},
          {timeout, ?TIMEOUT, fun successful_run_after_failures/0}
         ]},
        {setup, fun start_exec/0, fun stop_exec/1,
         [{timeout, ?TIMEOUT, fun pty_master_not_inherited_by_child/0}]}
       ]};
    _ ->
      []
  end.

%%-----------------------------------------------------------------------------
%% Tests
%%-----------------------------------------------------------------------------

% stdin is a pipe that is opened before the stdout file fails. The stdin pipe
% must be closed when the run fails.
failed_stdout_file_does_not_leak() ->
  assert_failed_runs_leak_nothing(
    [stdin, {stdout, ?BAD_FILE}]).

failed_stderr_file_does_not_leak() ->
  assert_failed_runs_leak_nothing(
    [stdin, stdout, {stderr, ?BAD_FILE}]).

% In pty mode the master fd is opened before the stdout file fails.
failed_pty_stdout_file_does_not_leak() ->
  assert_failed_runs_leak_nothing(
    [pty, stdin, {stdout, ?BAD_FILE}]).

% Failures must not disturb later runs.
successful_run_after_failures() ->
  [begin
     {error, _} = exec:run("true", [stdin, {stdout, ?BAD_FILE}])
   end || _ <- lists:seq(1, 5)],
  {ok, [{stdout, [<<"hello\n">>]}]} =
    exec:run("echo hello", [sync, stdout]),
  ok.

% exec-port keeps the pty master (/dev/ptmx) open while a pty job runs. A child
% forked meanwhile must not inherit it, so the master must be close-on-exec. A
% non-pty child started during the pty job lists its own fds; none may point
% at /dev/ptmx.
pty_master_not_inherited_by_child() ->
  {ok, _Pid, OsPid} = exec:run("sleep 5", [pty]),
  try
    % The loop's exit status is not what this test checks, so `; true` keeps a
    % failed readlink from turning the whole run into an error.
    Cmd = "for f in /proc/$$/fd/*; do readlink \"$f\"; done; true",
    {ok, Out} = exec:run(Cmd, [sync, stdout]),
    Text = iolist_to_binary([C || {stdout, Chunks} <- Out, C <- Chunks]),
    io:format("    child fd targets:~n~s~n", [Text]),
    ?assertEqual(nomatch, binary:match(Text, <<"ptmx">>))
  after
    os:cmd("kill -9 " ++ integer_to_list(OsPid) ++ " 2>/dev/null")
  end.

%%-----------------------------------------------------------------------------
%% Helpers
%%-----------------------------------------------------------------------------

assert_failed_runs_leak_nothing(Opts) ->
  Port = exec_port(),
  Before = count_fds(Port),
  [begin
     {error, _} = exec:run("true", Opts)
   end || _ <- lists:seq(1, ?ITERATIONS)],
  After = count_fds(Port),
  Delta = After - Before,
  io:format("    exec-port fds: before=~B after=~B delta=~B over ~B failed runs~n",
            [Before, After, Delta, ?ITERATIONS]),
  ?assertEqual(0, Delta).

exec_port() ->
  element(2, sys:get_state(whereis(exec))).

count_fds(Port) ->
  {os_pid, OsPid} = erlang:port_info(Port, os_pid),
  {ok, Files} = file:list_dir("/proc/" ++ integer_to_list(OsPid) ++ "/fd"),
  length(Files).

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
