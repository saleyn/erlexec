-module(test_exec).
-moduledoc "EUnit tests for the exec module (moved from src/exec.erl).".

-include_lib("eunit/include/eunit.hrl").
-include("exec.hrl").

-define(MAX_TRANS_ID, (1 bsl 27)).

%% Mirrors the internal #state record in src/exec.erl; keep the two in sync.
-record(state, {
  port,
  last_trans  = 0,
  trans       = #{},
  limit_users = [],
  registry,
  debug       = false,
  root        = false
}).


-define(AssertMatch(A, B),
  (fun() ->
    case B of
      A -> ok;
      _ -> ?debugFmt("==> TEST ~s FAILED (line: ~w)!!!\n",
                      [?FUNCTION_NAME, ?LINE]),
      ?assertMatch(A,B)
    end
  end)()).

-define(receiveBytes(A, Timeout),
  check_receive(A, A, [], Timeout, ?FUNCTION_NAME, ?LINE)).

-define(receivePattern(A, Timeout),
  (fun() ->
    receive
      A -> true
    after Timeout ->
      case flush() of
        [] -> ?AssertMatch(A, timeout);
        LL ->
          ?debugFmt("==> TEST ~s FAILED!!!\n", [?FUNCTION_NAME]),
          erlang:error(#{error => unexpected_messages,
                          msgs  => lists:reverse(LL)}),
          ?assert(false)
      end
    end
  end)()).

-define(tt(F), {timeout, 20, ?_test(F)}).

check_receive({Stream, Pid, Bin} = A, Orig, Got, Timeout, TestName, Line)
    when is_atom(Stream), is_integer(Pid), is_binary(Bin) ->
  receive
    A ->
      true;
    {Stream, Pid, B} when is_binary(B) ->
      Len = byte_size(B),
      case Bin of
        <<C:Len/binary, Rest/binary>> when C == B ->
          check_receive({Stream, Pid, Rest}, Orig, [B|Got], Timeout, TestName, Line);
        Other ->
          ?debugFmt("==> TEST ~s FAILED (line: ~w)!!!\n", [TestName, Line]),
          erlang:error(#{error    => unexpected_bytes,
                         expected => Orig,
                         got      => lists:reverse([Other|Got]),
                         test     => TestName,
                         line     => Line})
      end
  after Timeout ->
    case flush() of
      [] ->
        ?debugFmt("==> TEST ~s FAILED (line: ~w)!!!\n", [TestName, Line]),
        erlang:error(#{error    => timeout,
                       expected => Orig,
                       got      => lists:reverse(Got),
                       test     => TestName,
                       line     => Line});
      LL ->
        R = lists:reverse(Got) ++ lists:reverse(LL),
        ?debugFmt("==> TEST ~s FAILED (line: ~w)!!!\n", [TestName, Line]),
        erlang:error(#{error    => unexpected_messages,
                       expected => Orig,
                       got      => R,
                       test     => TestName,
                       line     => Line})
    end
  end.

flush() ->
  receive
    B -> [B | flush()]
  after 0 ->
    []
  end.

temp_dir() ->
  case os:getenv("TEMP") of
    false -> "/tmp";
    Path  -> Path
  end.

temp_file() ->
  Dir = temp_dir(),
  {I1, I2, I3}  = erlang:timestamp(),
  filename:join(Dir, io_lib:format("exec_temp_~w_~w_~w", [I1, I2, I3])).

port_reply_order_test() ->
  Port = open_port({spawn_executable, os:find_executable("cat")}, [binary, {packet, 2}]),
  try
    Request = fun(Command, State) ->
      Ref = make_ref(),
      {noreply, NextState} = exec:handle_call({port, Command}, {self(), Ref}, State),
      receive
        {Port, {data, Bin}} ->
          {Id, Command} = binary_to_term(Bin),
          {Id, Ref, NextState}
      after 1000 ->
        error(port_request_timeout)
      end
    end,
    Reply = fun(Id, Value, State) ->
      exec:handle_info({Port, {data, term_to_binary({Id, Value})}}, State)
    end,
    {ListId, ListRef, S1} = Request({list}, #state{port=Port}),
    {StopId, StopRef, S2} = Request({stop, 42}, S1),
    ?assertNotEqual(ListId, StopId),
    {noreply, S3} = Reply(StopId, ok, S2),
    ?receivePattern({StopRef, ok}, 0),
    ?assertEqual({noreply, S3}, Reply(StopId, ok, S3)),
    {noreply, _} = Reply(ListId, [42], S3),
    ?receivePattern({ListRef, [42]}, 0)
  after
    port_close(Port)
  end.

port_transaction_wrap_test() ->
  ?assertEqual(?MAX_TRANS_ID, exec:next_trans(?MAX_TRANS_ID - 1, #{})),
  ?assertEqual(1, exec:next_trans(?MAX_TRANS_ID, #{})),
  ?assertEqual(3, exec:next_trans(?MAX_TRANS_ID, #{1 => pending, 2 => pending})).

port_transaction_upgrade_test() ->
  From = {self(), make_ref()},
  Entry = {1, From, monitor, false, []},
  Old = #state{trans=queue:from_list([Entry])},
  ?assertEqual({ok, #state{}}, exec:code_change(old, #state{trans=queue:new()}, [])),
  ?assertEqual({ok, Old#state{trans=#{1 => {From, monitor, false, []}}}},
               exec:code_change(old, Old, [])),
  Other = {1, {self(), make_ref()}, link, false, []},
  ?assertEqual({error, duplicate_transaction_ids},
               exec:code_change(old, Old#state{trans=queue:in(Other, Old#state.trans)}, [])).

exec_test_() ->
  {setup,
    fun() ->
      erlexec_test_quiet:on(),
      Opts =
        case os:getenv("TEST_USER") of
          false -> [];
          User  -> [root, {limit_users, [User]}, {user, User}]
        end,
      Opts1 =
        case os:getenv("PORT_DEBUG") of
          false -> Opts;
          _     -> [{debug, 1}, verbose | Opts]
        end,
      {ok, Pid} = exec:start(Opts1),
      Pid
    end,

    fun(Pid) -> exit(Pid, kill), erlexec_test_quiet:off() end,
    [
      ?tt(test_root()),
      ?tt(test_monitor()),
      ?tt(test_sync()),
      ?tt(test_winsz()),
      ?tt(test_stdin()),
      ?tt(test_large_stdin()),
      ?tt(test_stdin_eof()),
      ?tt(test_child_sigpipe_default()),
      ?tt(test_std(stdout)),
      ?tt(test_std(stderr)),
      ?tt(test_cmd()),
      ?tt(test_executable()),
      ?tt(test_redirect()),
      ?tt(test_redirect_stdin()),
      ?tt(test_env()),
      ?tt(test_kill_timeout()),
      ?tt(test_repeated_stop()),
      ?tt(test_setpgid()),
      ?tt(test_kill_group_with_arbitrary_group()),
      ?tt(test_kill_group_with_nonzero_group()),
      ?tt(test_kill_group_sigkill_escalation()),
      ?tt(test_kill_group_sigkill_after_leader_exit()),
      ?tt(test_kill_group_sigkill_unmanaged_descendant()),
      ?tt(test_notify_group_exit()),
      ?tt(test_notify_group_exit_timeout()),
      ?tt(test_pty()),
      ?tt(test_pty_slave_not_inherited()),
      ?tt(test_pty_echo()),
      ?tt(test_pty_opts()),
      ?tt(test_dynamic_pty_opts()),
      ?tt(test_pty_kill_group_fd_reuse()),
      ?tt(test_pty_group_zero_kill_group())
    ]
  }.

exec_run_many_test_() ->
  Level =
    case os:getenv("PORT_DEBUG") of
      false -> 0;
      _     -> 1
    end,
  Delay =
    case os:getenv("PID_SLEEP_SEC") of
      false  -> 1000;
      Y      -> list_to_integer(Y)*1000
    end,
  N =
    case os:getenv("RUN_COUNT") of
      false  -> 900;  % Restored: Docker skip now prevents resource exhaustion
      X      -> list_to_integer(X)
    end,
  M = N*2,
  % Dynamic timeout scales with concurrency to handle variable CI performance
  Timeout = max(300, N div 2 + 100),
  {setup,
    fun()    -> erlexec_test_quiet:on(), {ok, Pid} = exec:start([{debug, Level}]), Pid end,
    fun(Pid) -> exit(Pid, kill), erlexec_test_quiet:off() end,
    [
      {timeout, Timeout,
          ?_assertMatch({ok,[{io_ops,M},{success,N}]}, test_exec_extra:run(N, 60000, Delay))}
    ]
  }.

port_runs_in_own_process_group_test_() ->
  {timeout, 10, ?_test(test_port_runs_in_own_process_group())}.

startup_fails_when_setpgid_is_rejected_test_() ->
  {timeout, 10, ?_test(test_startup_fails_when_setpgid_is_rejected())}.

finalize_shutdown_kills_shell_descendants_test_() ->
  {timeout, 20, ?_test(test_finalize_shutdown_kills_shell_descendants())}.

test_root() ->
  case os:getenv("NO_ROOT_TESTS") of
    false ->
      ?AssertMatch({error, "Cannot specify effective user"++_},
        exec:start([{user, "xxxx"}, {limit_users, [yyyy]}])),
      ?AssertMatch({error, "Cannot restrict users"++_},
        exec:start([{limit_users, [yyyy]}])),
      ?AssertMatch({error, "Not allowed to run without restricting effective users"++_},
        exec:start([root, {user, "xxxx"}])),
      ?AssertMatch({error, "Not allowed to run without providing effective user "++_},
        exec:start([root, {limit_users, [yyyy]}]));
    _ ->
      ok
  end.

test_monitor() ->
  {ok, P, _} = exec:run("echo ok", [{stdout, null}, monitor]),
  ?receivePattern({'DOWN', _, process, P, normal}, 5000).

test_sync() ->
  ?AssertMatch({ok, [{stdout, [<<"Test\n">>]}, {stderr, [<<"ERR\n">>]}]},
    exec:run("echo Test; echo ERR 1>&2", [stdout, stderr, sync])),
  ?AssertMatch({ok,[{stdout,[<<"\n">>]}]},
    exec:run([<<"/bin/echo">>], [sync, stdout])),
  ?AssertMatch({ok,[{stdout,[<<"\n">>]}]},
    exec:run(["/bin/echo"], [sync, stdout])).


test_winsz() ->
  {ok, P, I} = exec:run(
    ["/bin/bash", "-i", "-c", "echo started; read x; echo LINES=$(tput lines) COLUMNS=$(tput cols)"],
    [stdin, stdout, {stderr, stdout}, monitor, pty, {env, [{"TERM", "xterm"}]}]),
  ?receiveBytes({stdout, I, <<"started\r\n">>}, 3000),
  ok = exec:winsz(I, 99, 88),
  ok = exec:send(I, <<"\n">>),
  ?receiveBytes({stdout, I, <<"LINES=99 COLUMNS=88\r\n">>}, 3000),
  ?receivePattern({'DOWN', _, process, P, normal}, 5000),
  % can set size on run
  {ok, P2, I2} = exec:run(
    ["/bin/bash", "-i", "-c", "echo LINES=$(tput lines) COLUMNS=$(tput cols)\n"],
    [stdin, stdout, {stderr, stdout}, monitor, pty, {env, [{"TERM", "xterm"}]}, {winsz, {99, 88}}]),
  ?receiveBytes({stdout, I2, <<"LINES=99 COLUMNS=88\r\n">>}, 5000),
  ?receivePattern({'DOWN', _, process, P2, normal}, 5000).

test_stdin() ->
  {ok, P, I} = exec:run("read x; echo \"Got: $x\"", [stdin, stdout, monitor]),
  ok = exec:send(I, <<"Test data\n">>),
  ?receiveBytes({stdout,I,<<"Got: Test data\n">>}, 3000),
  ?receivePattern({'DOWN', _, process, P, normal}, 5000).

% The port ignores SIGPIPE, but a child must get the default disposition back.
% A shell that sends itself SIGPIPE must die of it and never print "survived".
test_child_sigpipe_default() ->
  R = exec:run("kill -PIPE $$; echo survived", [sync, stdout]),
  ?assertMatch({error, _}, R),
  ?assertEqual(nomatch, string:find(lists:flatten(io_lib:format("~p", [R])), "survived")).

test_large_stdin() ->
  {ok, Pid, _} = exec:run("cat", [stdin, stdout, stderr]),
  ?assertEqual(ok, exec:send(Pid, erlang:list_to_binary([A rem 250 || A <- lists:seq(1,65511)]))),
  ?assertEqual(ok, exec:send(Pid, erlang:list_to_binary([A rem 250 || A <- lists:seq(1,256*1024)]))).

test_stdin_eof() ->
  case os:find_executable("tac") of
    false ->
      ok;
    _ ->
      {ok, P, I} = exec:run("tac", [stdin, stdout, monitor]),
      [ok = exec:send(I, Data)
        || Data <- [<<"foo\n">>, <<"bar\n">>, <<"baz\n">>, eof]],
      ?receiveBytes({stdout,I,<<"baz\nbar\nfoo\n">>}, 3000),
      ?receivePattern({'DOWN', _, process, P, normal}, 5000)
  end.

test_std(Stream) ->
  Suffix =
    case Stream of
      stderr -> " 1>&2";
      stdout -> ""
    end,
  {ok, _, I} = exec:run("for i in 1 2; do echo TEST$i; sleep 0.05; done" ++ Suffix, [Stream]),
  ?receiveBytes({Stream,I,<<"TEST1\n">>}, 5000),
  ?receiveBytes({Stream,I,<<"TEST2\n">>}, 5000),

  Filename = temp_file(),
  try
    ?AssertMatch({ok, []}, exec:run("echo Test"++Suffix, [{Stream, Filename}, sync])),
    ?AssertMatch({ok, <<"Test\n">>}, file:read_file(Filename)),

    ?AssertMatch({ok, []}, exec:run("echo Test"++Suffix, [{Stream, Filename}, sync])),
    ?AssertMatch({ok, <<"Test\n">>}, file:read_file(Filename)),

    ?AssertMatch({ok, []}, exec:run("echo Test2"++Suffix, [{Stream, Filename, [append]}, sync])),
    ?AssertMatch({ok, <<"Test\nTest2\n">>}, file:read_file(Filename))
  after
    ?assertEqual(ok, file:delete(Filename))
  end.

test_cmd() ->
  % Cmd given as string
  ?AssertMatch(
    {ok, [{stdout, [<<"ok\n">>]}]},
    exec:run("/bin/echo ok", [sync, stdout])),
  ?AssertMatch(
    {ok, [{stdout, [<<"ok\n">>]}]},
    exec:run(<<"/bin/echo ok">>, [sync, stdout])),
  % Cmd given as list
  ?AssertMatch(
    {ok, [{stdout, [<<"ok\n">>]}]},
    exec:run(["/bin/bash", "-c", "echo ok"], [sync, stdout])),
  ?AssertMatch(
    {ok, [{stdout, [<<"ok\n">>]}]},
    exec:run([<<"/bin/bash">>, <<"-c">>, <<"echo ok">>], [sync, stdout])),
  ?AssertMatch(
    {ok, [{stdout, [<<"ok\n">>]}]},
    exec:run(["/bin/echo", "ok"], [sync, stdout])).

test_executable() ->
  % Cmd given as string
  ?AssertMatch(
    [<<"Pid ", _/binary>>, <<" cannot execute '00kuku00': No such file or directory\n">>],
    (fun() ->
      case exec:run("ls", [sync, {executable, "00kuku00"}, stdout, stderr]) of
        {error,[{exit_status,256},{stderr, [E]}]} ->
          binary:split(E, <<":">>);
        {error, Other} ->
          error(Other)
      end
    end)()),

  ?AssertMatch(
    {ok, [{stdout,[<<"ok\n">>]}]},
    exec:run("echo ok", [sync, {executable, "/bin/sh"}, stdout, stderr])),

  ?AssertMatch(
    {ok, [{stdout,[<<"ok\n">>]}]},
    exec:run(<<"echo ok">>, [sync, {executable, <<"/bin/sh">>}, stdout, stderr])),

  % Cmd given as list
  ?AssertMatch(
    {ok, [{stdout,[<<"ok\n">>]}]},
    exec:run(["/bin/bash", "-c", "/bin/echo ok"],
             [sync, {executable, "/bin/sh"}, stdout, stderr])),
  ?AssertMatch(
    {ok, [{stdout,[<<"XYZ\n">>]}]},
    exec:run(["/bin/echoXXXX abc", "XYZ"],
             [sync, {executable, "/bin/echo"}, stdout, stderr])),

  % Cmd given as a unicode string
  File = unicode:characters_to_binary(filename:join(temp_dir(), "тест-эрл")),
  try
    ok = file:write_file(File, "#!/bin/bash\necho ok\n"),
    ok = file:change_mode(File, 8#755),
    ?AssertMatch(
      {ok, [{stdout,[<<"ok\n">>]}]},
      exec:run(File, [sync, stdout, stderr])),
    ?AssertMatch(
      {ok, [{stdout,[<<"ok\n">>]}]},
      exec:run([<<"/bin/bash">>, <<"-c">>, File], [sync, stdout, stderr]))
  after
    ok = file:delete(File)
  end.

test_redirect() ->
  ?AssertMatch({ok,[{stderr,[<<"TEST1\n">>]}]},
  exec:run("echo TEST1", [stderr, {stdout, stderr}, sync])),
  ?AssertMatch({ok,[{stdout,[<<"TEST2\n">>]}]},
  exec:run("echo TEST2 1>&2", [stdout, {stderr, stdout}, sync])),
  ok.

test_redirect_stdin() ->
  ?AssertMatch("ttt\n",
    os:cmd("echo ttt > /tmp/output.txt; cat /tmp/output.txt")),
  ?AssertMatch({ok,[{stdout,[<<"ttt\n">>]}]},
    exec:run("cat", [{stdin, "/tmp/output.txt"}, sync, stdout])),
  ?AssertMatch({ok,[{stdout,[<<"ttt\n">>]}]},
    exec:run("cat", [{stdin, <<"/tmp/output.txt">>}, sync, stdout])),
  file:delete("/tmp/output.txt").

test_env() ->
  ?AssertMatch({ok, [{stdout, [<<"X-Y\n">>]}]},
    exec:run("echo $XXX-$YYY", [stdout, {env, [{"XXX", "X"}, {<<"YYY">>, <<"Y">>}]}, sync])).

test_kill_timeout() ->
  %{ok, _OldDebug} = exec:debug(3),
  {ok, P2, I2} = exec:run("trap 'echo Got signal' SIGTERM; sleep 15", [{kill_timeout, 1}, stdout, monitor]),
  timer:sleep(200),
  exec:stop(I2),
  timer:sleep(50),
  %exec:debug(_OldDebug),
  ?receivePattern({'DOWN', I2, process, P2, normal}, 5000).

test_repeated_stop() ->
  case {os:type(), os:find_executable("cc")} of
    {{unix, _}, Cc} when is_list(Cc) ->
      Helper = temp_file(),
      Source = filename:join([code:priv_dir(erlexec), "test", "defer_reap.c"]),
      ok = compile_c_helper(Cc, [], Helper, Source),
      Parent = open_port({spawn_executable, Helper}, [{line, 32}, exit_status]),
      try
        OsPid = receive {Parent, {data, {eol, Line}}} -> list_to_integer(Line)
                after 2000 -> error(child_pid_timeout)
                end,
        {ok, _, OsPid} = exec:manage(OsPid, [{kill_timeout, 0}]),
        %% The parent retains the PID through SIGTERM, SIGKILL and a further stop.
        lists:foreach(fun(_) -> ?assertEqual(ok, exec:stop(OsPid)) end, lists:seq(1, 3)),
        port_command(Parent, "\n"),
        ?receivePattern({Parent, {exit_status, 0}}, 2000)
      after
        Parent ! {self(), close},
        file:delete(Helper)
      end;
    _ -> ok
  end.

test_setpgid() ->
  % Cmd given as string
  {ok, P0, P} = exec:run("sleep  1", [{group, 0}, kill_group, monitor]),
  {ok, P1, _} = exec:run("sleep 15", [{group, P}, monitor]),
  {ok, P2, _} = exec:run("sleep 15", [{group, P}, monitor]),
  ?receivePattern({'DOWN',_,process, P0, normal}, 5000),
  ?receivePattern({'DOWN',_,process, P1, {exit_status, 15}}, 5000),
  ?receivePattern({'DOWN',_,process, P2, {exit_status, 15}}, 5000).

test_kill_group_with_arbitrary_group() ->
  % Regression test: Verify that kill_group with an arbitrary group doesn't kill the port
  % This test ensures the port process stays alive after a kill_group operation.
  % The child process should be killed with kill_group, but the port should stay alive.
  {ok, P, _OsPid} = exec:run("sleep 1", [stdout, kill_group, monitor]),
  ?receivePattern({'DOWN', _, process, P, normal}, 5000),
  % Verify the exec port is still alive by running another command
  % If the port crashed, this next command would fail with 'noproc'
  ?AssertMatch({ok, [{stdout, [<<"ok\n">>]}]},
  exec:run("echo ok", [stdout, sync])).

test_kill_group_with_nonzero_group() ->
  % Verify that kill_group with a non-zero group doesn't kill the port.
  % The returned error is due to the fact that the child process doesn't have
  % permissions to set group ID to 100.
  ?AssertMatch({error, [{exit_status, 256}]},
  exec:run("sleep 1", [stdout, {group, 100}, kill_group, sync])).

test_kill_group_sigkill_escalation() ->
  % Verify that kill_group escalates to SIGKILL if group members ignore SIGTERM.
  % This test creates a group leader that immediately exits (triggering group cleanup)
  % and a group member that sleeps longer. The group member should be killed by
  % SIGKILL if it ignores SIGTERM (using short kill_timeout for quick test).
  % Regression test for issue #213: kill_group reports normal before process group exits
  % when group members ignore SIGTERM.
  {ok, P0, GID} = exec:run("sleep 1",  [{group, 0}, kill_group, {kill_timeout, 1}, monitor]),
  {ok, P1, _}   = exec:run("sleep 10", [{group, GID}, {kill_timeout, 1}, monitor]),
  % P0 should exit after sleep 1
  ?receivePattern({'DOWN', _, process, P0, normal}, 5000),
  % P1 should be killed (by SIGKILL if it doesn't respond to SIGTERM)
  % It's sleeping for 10 seconds but should die within ~2 seconds (1s sleep + 1s kill_timeout)
  ?receivePattern({'DOWN', _, process, P1, {exit_status, _}}, 5000).

test_kill_group_sigkill_after_leader_exit() ->
  % Regression test for issue #215: group cleanup must escalate to SIGKILL even though
  % the group leader has already exited (and been reaped) by the time cleanup is pending.
  % The leader exits cleanly on stdin input. The member ignores SIGTERM, so it can only
  % be terminated by the SIGKILL escalation after kill_timeout.
  {ok, Leader, GID} = exec:run(["/bin/sh", "-c", "read done; exit 0"],
                               [stdin, monitor, kill_group, {group, 0}, {kill_timeout, 1}]),
  {ok, Member, MPid} = exec:run(["/bin/sh", "-c", "trap '' TERM; echo ready; read done"],
                                [stdin, stdout, monitor, {group, GID}, {kill_timeout, 1}]),
  ?receivePattern({stdout, MPid, <<"ready\n">>}, 5000),
  ?assertEqual(ok, exec:send(Leader, <<"done\n">>)),
  ?receivePattern({'DOWN', _, process, Leader, normal}, 5000),
  % Member must be reaped by SIGKILL (signal 9), not by a SIGTERM it ignores. Without the
  % fix it stays alive indefinitely and the receive below times out.
  ?receivePattern({'DOWN', _, process, Member, {exit_status, 9}}, 5000).

test_notify_group_exit() ->
  % Regression test for issue #217: with notify_group_exit the owner learns when the whole
  % process group of a kill_group command has gone. The leader's 'DOWN' still comes at once;
  % the member ignores SIGTERM, so it is SIGKILLed after kill_timeout, and only then is
  % {group_exit, GID, ok} delivered.
  {ok, Leader, GID} = exec:run(["/bin/sh", "-c",
                                "(trap '' TERM; exec sleep 30) & echo $!; read done; exit 0"],
                               [stdin, stdout, monitor, kill_group, notify_group_exit,
                                {group, 0}, {kill_timeout, 1}]),
  DescPid = receive
    {stdout, GID, Out} ->
      list_to_integer(string:trim(binary_to_list(Out)))
  after 5000 ->
    error(descendant_pid_timeout)
  end,
  ok = exec:send(Leader, <<"done\n">>),
  ?receivePattern({'DOWN', GID, process, Leader, normal}, 5000),
  % The member is SIGKILLed, but if nothing reaps it (e.g. a CI container whose PID 1 does
  % not wait for orphans) it stays a zombie and the group outcome is 'timeout'. Accept
  % either outcome and check that the descendant is no longer running: 'ps' prints no
  % state for a reaped process and 'Z' for a zombie. 'kill -0' would succeed on a zombie.
  Result = receive
    {group_exit, GID, R} -> R
  after 5000 ->
    error(group_exit_timeout)
  end,
  true = lists:member(Result, [ok, timeout]),
  State = string:trim(os:cmd("ps -o stat= -p " ++ integer_to_list(DescPid) ++ " 2>/dev/null")),
  true = (State =:= "") orelse (hd(State) =:= $Z),
  ok.

test_notify_group_exit_timeout() ->
  % Regression test for issue #217: a group member that cannot be reaped (a zombie whose parent
  % has left the group and never waits) keeps the group non-empty even after SIGKILL, so the
  % owner gets {group_exit, GID, timeout} rather than ok. Needs perl or python3 to fork
  % a child that exits without being waited for; skipped when neither is installed.
  case zombie_member_command() of
    none ->
      ok;
    Member ->
      {ok, Leader, GID} = exec:run(["/bin/sh", "-c", Member],
          [stdin, stdout, monitor, kill_group, notify_group_exit, {group, 0}, {kill_timeout, 1}]),
      ?receivePattern({stdout, GID, _}, 5000),
      timer:sleep(300),
      ok = exec:send(Leader, <<"done\n">>),
      ?receivePattern({'DOWN', GID, process, Leader, normal}, 5000),
      ?receivePattern({group_exit, GID, timeout}, 10000)
  end.

% Shell command that leaves a zombie in the group: a forked child exits and is never
% waited for, while its parent moves to its own process group and sleeps.
zombie_member_command() ->
  case os:find_executable("perl") of
    false ->
      case os:find_executable("python3") of
        false ->
          none;
        _ ->
          "python3 -c 'import os,time\nif os.fork()==0: os._exit(0)\nos.setpgrp()\ntime.sleep(5)' "
          "& echo started; read done; exit 0"
      end;
    _ ->
      "perl -e 'if (fork() == 0) { exit 0 } setpgrp(0, 0); sleep 5' & echo started; read done; exit 0"
  end.

test_kill_group_sigkill_unmanaged_descendant() ->
  % Regression test for issue #216: the group member is an unmanaged descendant forked by the
  % command itself (not started via a second exec:run call), so it is not tracked in erlexec's
  % children map. It ignores SIGTERM and must still be SIGKILLed after kill_timeout once the
  % leader exits.
  {ok, Leader, GID} = exec:run(["/bin/sh", "-c",
                                "(trap '' TERM; exec sleep 30) & echo $!; read done; exit 0"],
                               [stdin, stdout, monitor, kill_group, {group, 0}, {kill_timeout, 1}]),
  DescPid = receive
    {stdout, GID, Out} ->
      list_to_integer(string:trim(binary_to_list(Out)))
  after 5000 ->
    error(descendant_pid_timeout)
  end,
  ?assertEqual(ok, exec:send(Leader, <<"done\n">>)),
  ?receivePattern({'DOWN', _, process, Leader, normal}, 5000),
  Dead = wait_os_pid_dead(DescPid, 3000),
  % Clean up the descendant if the fix is missing, so the test does not leave a sleeper behind.
  Dead orelse os:cmd("kill -9 " ++ integer_to_list(DescPid) ++ " 2>/dev/null"),
  ?assert(Dead).

wait_os_pid_dead(OsPid, TimeoutMs) ->
  Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
  wait_os_pid_dead(OsPid, Deadline, erlang:monotonic_time(millisecond)).

wait_os_pid_dead(OsPid, Deadline, Now) when Now >= Deadline ->
  os_pid_dead(OsPid);
wait_os_pid_dead(OsPid, Deadline, _Now) ->
  case os_pid_dead(OsPid) of
    true  -> true;
    false -> timer:sleep(50),
             wait_os_pid_dead(OsPid, Deadline, erlang:monotonic_time(millisecond))
  end.

% A zombie (state Z) has already exited, so it counts as dead.
os_pid_dead(OsPid) ->
  case string:trim(os:cmd("ps -o stat= -p " ++ integer_to_list(OsPid) ++ " 2>/dev/null")) of
    ""       -> true;
    [$Z | _] -> true;
    _        -> false
  end.

test_pty() ->
  ?AssertMatch({error,[{exit_status,256},{stdout,[<<"not a tty\n">>]}]},
  exec:run("tty", [stdin, stdout, sync])),
  ?assert(
    case exec:run("tty", [stdin, stdout, pty, sync]) of
      {ok,[{stdout,[<<"/dev/pts/", _/binary>>|_]}]} ->
        true;
      % on macos, the pty has the format /dev/ttysXXX
      {ok,[{stdout,[<<"/dev/ttys", _/binary>>|_]}]} ->
        true;
      _ -> false
    end),
  {ok, P, I} = exec:run("/bin/bash --norc -i", [stdin, stdout, pty, monitor]),
  ok = exec:send(I, <<"echo ok\n">>),
  receive
    {stdout, I, <<"echo ok\r\n">>} ->
      ?receiveBytes({stdout, I, <<"ok\r\n">>}, 1000);
    {stdout, I, <<"ok\r\n">>} ->
      ok
  after 1000 ->
    ?AssertMatch({stdout, I, <<"ok\r\n">>}, timeout)
  end,
  ok = exec:send(I, <<"exit\n">>),
  ?receivePattern({'DOWN', _, process, P, normal}, 1000).

test_pty_slave_not_inherited() ->
  % The pty slave is dup2()ed onto the child's stdin, stdout and stderr. The fd it was
  % opened on must be close-on-exec, so that the command holds the slave on those three
  % fds only. A command that redirects them away must not keep the pty open.
  Cmd = "n=0; while [ $n -lt 256 ]; do [ -t $n ] && echo $n; n=$((n + 1)); done; true",
  {ok, [{stdout, Out}]} =
    exec:run(["/bin/sh", "-c", Cmd], [stdin, stdout, {stderr, stdout}, pty, sync]),
  ?assertEqual([<<"0">>, <<"1">>, <<"2">>],
               binary:split(iolist_to_binary(Out), <<"\r\n">>, [global, trim])).

test_pty_echo() ->
  % without echo
  {ok, _, I} =
    exec:run("echo started && cat", [
      stdin,
      stdout,
      {stderr, stdout},
      pty,
      monitor
    ]),
  ?receiveBytes({stdout, I, <<"started\r\n">>}, 5000),
  ok = exec:send(I, <<"test\n">>),
  ?receiveBytes({stdout, I, <<"test\r\n">>}, 5000),
  ok = exec:kill(I, 9),
  % with echo
  {ok, _, I2} =
    exec:run("echo started && cat", [
      stdin,
      stdout,
      {stderr, stdout},
      pty,
      pty_echo,
      monitor
    ]),
  ?receiveBytes({stdout, I2, <<"started\r\n">>}, 5000),
  ok = exec:send(I2, <<"test\n">>),
  ?receiveBytes({stdout, I2, <<"test\r\ntest\r\n">>}, 5000).

test_pty_opts() ->
  ?AssertMatch({error,[{exit_status,256},{stdout,[<<"not a tty\n">>]}]},
    exec:run("tty", [stdin, stdout, sync])),
  ?assert(
    case exec:run("tty", [stdin, stdout, {pty, []}, sync]) of
      {ok,[{stdout,[<<"/dev/pts/", _/binary>>|_]}]} ->
        true;
      {ok,[{stdout,[<<"/dev/ttys", _/binary>>|_]}]} ->
        true;
      _ -> false
    end),
  % without echo
  {ok, P, I} =
    exec:run("echo started && cat", [
      stdin,
      stdout,
      {stderr, stdout},
      {pty, [{echo, false}]},
      monitor
    ]),
  ?receiveBytes({stdout, I, <<"started\r\n">>}, 5000),
  ok = exec:send(I, <<"test\n">>),
  ?receiveBytes({stdout, I, <<"test\r\n">>}, 5000),
  ok = exec:kill(I, 9),
  ?receivePattern({'DOWN', I, process, P, {exit_status, 9}}, 5000),
  % with echo
  {ok, P2, I2} =
    exec:run("echo started && cat", [
      stdin,
      stdout,
      {stderr, stdout},
      {pty, [{echo, true}]},
      monitor
    ]),
  ?receiveBytes({stdout, I2, <<"started\r\n">>}, 5000),
  ok = exec:send(I2, <<"test\n">>),
  ?receiveBytes({stdout, I2, <<"test\r\ntest\r\n">>}, 5000),
  % send ^C
  ok = exec:send(I2, <<3>>),
  ?receiveBytes({stdout, I2, <<"^C">>}, 1000),
  ?receivePattern({'DOWN', I2, process, P2, {exit_status, 2}}, 5000),
  % vintr test
  {ok, P3, I3} =
    exec:run("echo started && cat", [
      stdin,
      stdout,
      {stderr, stdout},
      {pty, [{echo, true}, {vintr, 2}]},
      monitor
    ]),
  ?receiveBytes({stdout, I3, <<"started\r\n">>}, 5000),
  ok = exec:send(I3, <<"test">>),
  ?receiveBytes({stdout, I3, <<"test">>}, 5000),
  % send ^C (3), should not interrupt
  ok = exec:send(I3, <<3>>),
  ?receiveBytes({stdout, I3, <<"^C">>}, 5000),
  % send ^B (2), should interrupt
  ok = exec:send(I3, <<2>>),
  ?receiveBytes({stdout, I3, <<"^B">>}, 5000),
  ?receivePattern({'DOWN', I3, process, P3, {exit_status, 2}}, 5000),
  % opts validation
  ?AssertMatch(
    {error,{invalid_pty_value,[{vintr,false},
                                {tty_op_ispeed,-1},
                                {invalid,1}]}},
    exec:run("echo not ok", [
      sync,
      stdin,
      stdout,
      {pty, [
          {echo, true},
          {echoke, 0},
          {echoe, false},
          {vintr, false},
          {verase, 13},
          {tty_op_ispeed, -1},
          {invalid, 1}
      ]}
    ])).

test_dynamic_pty_opts() ->
  % without echo
  {ok, P, I} = exec:run("echo started && cat", [
    stdin,
    stdout,
    {stderr, stdout},
    pty,
    monitor
  ]),
  ?receiveBytes({stdout, I, <<"started\r\n">>}, 5000),
  ok = exec:send(I, <<"test\n">>),
  ?receiveBytes({stdout, I, <<"test\r\n">>}, 5000),
  ok = exec:send(I, <<2>>),
  ok = exec:send(I, <<"\n">>),
  ?receiveBytes({stdout, I, <<2, 13, 10>>}, 5000),
  % change echo to 1, interrupt to ^B
  ok = exec:pty_opts(I, [{echo, 1}, {vintr, 2}]),
  % opts validation
  ?AssertMatch(
    {error,{invalid_pty_value,[{vintr,false},
                               {tty_op_ispeed,-1},
                               {invalid,1}]}},
    exec:pty_opts(I, [
      {echo, true},
      {echoke, 0},
      {echoe, false},
      {vintr, false},
      {verase, 13},
      {tty_op_ispeed, -1},
      {invalid, 1}
    ])),
  ok = exec:send(I, <<"test\n">>),
  ?receiveBytes({stdout, I, <<"test\r\ntest\r\n">>}, 5000),
  % send ^B
  ok = exec:send(I, <<2>>),
  ?receiveBytes({stdout, I, <<"^B">>}, 5000),
  ?receivePattern({'DOWN', I, process, P, {exit_status, 2}}, 5000).

test_pty_kill_group_fd_reuse() ->
  % Regression test for issue #221: a kill_group child's record is kept after the EOF on
  % its pty, until its group is cleaned up. The pty master fd closed at the EOF is reused
  % by the next pty child, so the first record must neither write to that fd nor close it
  % when it is erased. Needs perl to fork a group member that closes every fd it
  % inherited; skipped when it is not installed.
  case os:find_executable("perl") of
    false ->
      ok;
    _ ->
      % The member ignores SIGHUP and SIGTERM, so the record is kept until the SIGKILL
      % escalation. It closes all its fds, the pty included, and the leader exits once
      % they are closed, so the pty is at EOF when the leader's exit is reported.
      Cmd = "exec perl -MPOSIX -e '"
            "$SIG{HUP} = $SIG{TERM} = \"IGNORE\"; pipe(R, W); "
            "unless (fork) { opendir(D, \"/dev/fd\"); "
            "POSIX::close($_) for grep { /^\\d+$/ && $_ != fileno(W) } readdir(D); "
            "close(W); sleep 30; exit } "
            "close(W); <R>'",
      {ok, P, I} = exec:run(["/bin/sh", "-c", Cmd],
        [stdin, stdout, monitor, pty, kill_group, notify_group_exit, {kill_timeout, 1}]),
      ?receivePattern({'DOWN', I, process, P, normal}, 5000),
      {ok, P2, I2} = exec:run("exec cat", [stdin, stdout, monitor, pty]),
      % Input sent to the first child must not reach the second child's pty.
      ok = exec:send(I, <<"first\n">>),
      ok = exec:send(I2, <<"second\n">>),
      ?receiveBytes({stdout, I2, <<"second\r\n">>}, 5000),
      % The group outcome is sent when the first record is erased.
      ?receivePattern({group_exit, I, _}, 5000),
      ok = exec:send(I2, <<"ping\n">>),
      ?receiveBytes({stdout, I2, <<"ping\r\n">>}, 5000),
      ok = exec:stop(I2),
      ?receivePattern({'DOWN', I2, process, P2, _}, 5000)
  end.

test_pty_group_zero_kill_group() ->
  case build_pty_group_zero_harness() of
    {ok, PreloadPath} ->
      PidFile = temp_file(),
      ExecPid = case exec:start([{env, [{"LD_PRELOAD", PreloadPath}]}]) of
        {ok, Pid} -> Pid;
        {error, {already_started, Pid}} ->
          Ref = monitor(process, Pid),
          exit(Pid, kill),
          receive
            {'DOWN', Ref, process, _, _} -> ok
          after 30000 ->
            erlang:error({test_pty_group_zero_kill_group, timeout})
          end,
          {ok, Pid2} = exec:start([{env, [{"LD_PRELOAD", PreloadPath}]}]),
          Pid2
      end,
      try
        Cmd = lists:flatten(io_lib:format("sleep 20 & echo $! > ~s; wait", [PidFile])),
        {ok, P, I} = exec:run(Cmd, [monitor, pty, {group, 0}, kill_group]),
        ChildPid = read_pid_file(PidFile),
        ok = exec:stop(I),
        ?receivePattern({'DOWN', I, process, P, normal}, 5000),
        wait_until_pid_stops(ChildPid)
      after
        maybe_kill_pid_from_file(PidFile),
        file:delete(PidFile),
        exit(ExecPid, kill)
      end;
    {error, Reason} ->
      erlang:error(Reason);
    {skip, _Reason} ->
      ok
  end.

test_port_runs_in_own_process_group() ->
  {ok, ExecPid} = exec:start([]),
  try
    OsPid = exec_port_os_pid(ExecPid),
    case os_process_group_id(OsPid) of
     {skip, _} ->
        ok;
      GroupId ->
        ?assertEqual(OsPid, GroupId)
    end
  after
      exit(ExecPid, kill)
  end.

test_startup_fails_when_setpgid_is_rejected() ->
  case build_setpgid_failure_harness() of
    {ok, WrapperPath, PreloadPath} ->
      try
        without_error_logger(fun() ->
          ?assertMatch(
            {error, {port_exited_with_status, 4}},
            exec:start([
              {portexe, WrapperPath},
              {env, [
                {"ERLEXEC_REAL_PORTEXE", exec:default(portexe)},
                {"ERLEXEC_FAIL_SETPGID_PRELOAD", PreloadPath}
              ]}
            ]))
        end)
      after
        ok = file:delete(WrapperPath),
        ok = file:delete(PreloadPath)
      end;
    {error, Reason} ->
      erlang:error(Reason);
    {skip, _Reason} ->
      ok
  end.

test_finalize_shutdown_kills_shell_descendants() ->
  PidFile = temp_file(),
  {ok, ExecPid} = exec:start([]),
  try
    Cmd = lists:flatten(io_lib:format("sleep 20 & echo $! > ~s; wait", [PidFile])),
    {ok, _, _} = exec:run(Cmd, []),
    ChildPid = read_pid_file(PidFile),
    ok = gen_server:stop(ExecPid),
    ?assertEqual(false, os_pid_running(ChildPid))
  after
    maybe_kill_pid_from_file(PidFile),
    file:delete(PidFile)
  end.

default_portexe_no_priv_dir_test_() ->
  Priv = code:priv_dir(erlexec),
  % On Windows, binary is exec-port.exe; on other platforms, exec-port
  PortName = case os:type() of
    {win32, _} -> "exec-port.exe";
    _ -> "exec-port"
  end,
  PortPath = filename:join(Priv, PortName),
  {setup,
    fun() -> ok = backup_file(PortPath) end,
    fun(_) -> ok = restore_backup_file(PortPath) end,
    fun() ->
      without_error_logger(fun() ->
        % Verify the binary was backed up (deleted)
        ?assert(not filelib:is_file(PortPath)),
        % When exec-port doesn't exist, should return empty string
        ?assertMatch("", exec:default(portexe))
      end)
    end}.

default_portexe_invalid_file_test_() ->
  Priv = code:priv_dir(erlexec),
  RandomFile = filename:join(Priv, "random-file"),
  ArchDir = filename:join(Priv, erlang:system_info(system_architecture)),

  {setup,
    fun() ->
      ok = backup_dir(Priv),
      ok = file:make_dir(Priv),
      ok = file:write_file(RandomFile, <<>>),
      ok = file:make_dir(ArchDir)
    end,
    fun(_) ->
      ok = delete_files([RandomFile]),
      ok = delete_dirs([ArchDir, Priv]),
      ok = restore_backup_dir(Priv)
    end,
    fun() ->
      without_error_logger(
    fun() ->
      {ok, Entries} = file:list_dir(Priv),
      ?assertEqual(lists:sort(["random-file", erlang:system_info(system_architecture)]), lists:sort(Entries)),
      ?assertEqual("", exec:default(portexe))
    end)
  end}.

default_portexe_found_test_() ->
  Priv = code:priv_dir(erlexec),
  BinFile = filename:join(Priv, "exec-port"),

  {setup,
    fun() ->
      ok = backup_dir(Priv),
      ok = file:make_dir(Priv),
      ok = file:write_file(BinFile, <<>>)
    end,
    fun(_) ->
      ok = delete_files([BinFile]),
      ok = delete_dirs([Priv]),
      ok = restore_backup_dir(Priv)
    end,
    fun() ->
      without_error_logger(fun() ->
        ?assert(lists:suffix("/priv/exec-port", exec:default(portexe)))
      end)
    end}.

default_portexe_not_found_test_() ->
  Priv = code:priv_dir(erlexec),

  {setup,
    fun() ->
      ok = backup_dir(Priv),
      ok = file:make_dir(Priv)
    end,
    fun(_) ->
      ok = delete_dirs([Priv]),
      ok = restore_backup_dir(Priv)
    end,
    fun() ->
      without_error_logger(fun() ->
        ?assertEqual("", exec:default(portexe))
      end)
    end}.

backup_dir(Dir) ->
  case filelib:is_dir(Dir) of
    true -> file:rename(Dir, Dir ++ "_bak");
    false -> no_dir_to_backup
  end.

restore_backup_dir(Dir) ->
  BackupDir = Dir ++ "_bak",
  case filelib:is_dir(BackupDir) of
    true  -> file:rename(BackupDir, Dir);
    false -> no_dir_to_restore
  end.

backup_file(File) ->
  case filelib:is_file(File) of
    true -> file:rename(File, File ++ "_bak");
    false -> no_file_to_backup
  end.

restore_backup_file(File) ->
  BackupFile = File ++ "_bak",
  case filelib:is_file(BackupFile) of
    true -> file:rename(BackupFile, File);
    false -> no_file_to_restore
  end.

delete_files(Files) ->
  lists:foreach(fun file:delete/1, Files).

delete_dirs(Dirs) ->
  lists:foreach(fun file:del_dir/1, Dirs).

exec_port_os_pid(ExecPid) ->
  #state{port = Port} = sys:get_state(ExecPid),
  {os_pid, OsPid} = erlang:port_info(Port, os_pid),
  OsPid.

os_process_group_id(Pid) ->
  case os:find_executable("ps") of
    false ->
      {skip, no_ps};
    Ps ->
      list_to_integer(string:trim(os:cmd(Ps ++ " -o pgid= -p " ++ integer_to_list(Pid))))
  end.

read_pid_file(Path) ->
  read_pid_file(Path, 20).

read_pid_file(Path, 0) ->
  erlang:error({pid_file_timeout, Path});
read_pid_file(Path, Retries) ->
  case file:read_file(Path) of
    {ok, Bin} ->
      case string:trim(binary_to_list(Bin)) of
        [] ->
          %% File exists but is empty, retry
          timer:sleep(100),
          read_pid_file(Path, Retries - 1);
        Trimmed ->
          list_to_integer(Trimmed)
      end;
    {error, enoent} ->
      timer:sleep(100),
      read_pid_file(Path, Retries - 1)
  end.

os_pid_running(Pid) ->
  case os:find_executable("ps") of
  false ->
    string:trim(os:cmd("kill -0 " ++ integer_to_list(Pid) ++ " >/dev/null 2>&1; echo $?")) =:= "0";
  Ps ->
    case string:trim(os:cmd(Ps ++ " -o stat= -p " ++ integer_to_list(Pid))) of
      ""       -> false;
      [$Z | _] -> false;
      _        -> true
    end
  end.

maybe_kill_pid_from_file(Path) ->
  case file:read_file(Path) of
  {ok, Bin} ->
    Pid = list_to_integer(string:trim(binary_to_list(Bin))),
    os_pid_running(Pid) andalso os:cmd("kill -TERM " ++ integer_to_list(Pid)),
    ok;
  {error, _} ->
    ok
  end.

wait_until_pid_stops(Pid) ->
  wait_until_pid_stops(Pid, 20).

wait_until_pid_stops(Pid, 0) ->
  erlang:error({pid_still_running, Pid});
wait_until_pid_stops(Pid, Retries) ->
  case os_pid_running(Pid) of
    false ->
      ok;
    true ->
      timer:sleep(100),
      wait_until_pid_stops(Pid, Retries - 1)
  end.

child_group_failure_test_() ->
  {timeout, 30, fun test_child_group_failure/0}.

test_child_group_failure() ->
  case build_child_group_failure_harness() of
    {ok, WrapperPath, PreloadPath, PreloadEnv} ->
      try
        Env = [{"ERLEXEC_REAL_PORTEXE", exec:default(portexe)},
               {"ERLEXEC_TEST_PRELOAD", PreloadPath},
               {"ERLEXEC_TEST_PRELOAD_ENV", PreloadEnv}],
        with_child_group_failure_exec(WrapperPath, Env, fun() ->
          ?assertMatch({ok, [{stdout, [<<"group-ok\n">>]}]},
            exec:run(["/bin/echo", "group-ok"],
              [sync, stdout, stderr, {group, 0}, kill_group]))
        end),
        with_child_group_failure_exec(WrapperPath,
          [{"ERLEXEC_TEST_DENY_PARENT_GROUP", "1"} | Env], fun() ->
            {error, Details} = exec:run(["/bin/echo", "must-not-run"],
              [sync, stdout, stderr, {group, 0}, kill_group]),
            ?assertEqual(256, proplists:get_value(exit_status, Details)),
            %% Error message now includes diagnostic info: "Group join failed: requested=..."
            ?assertMatch([<<"Group join failed", _/binary>>],
              proplists:get_value(stderr, Details)),
            ?assertEqual(undefined, proplists:get_value(stdout, Details))
          end)
      after
        file:delete(WrapperPath),
        file:delete(PreloadPath)
      end;
    {error, Reason} -> erlang:error(Reason);
    {skip, _Reason} -> ok
  end.

with_child_group_failure_exec(WrapperPath, Env, Fun) ->
  case whereis(exec) of
    undefined -> ok;
    OldPid ->
      Ref = monitor(process, OldPid),
      exit(OldPid, kill),
      receive {'DOWN', Ref, process, OldPid, _} -> ok
      after 5000 -> erlang:error(exec_stop_timeout)
      end
  end,
  {ok, ExecPid} = exec:start([{portexe, WrapperPath}, {env, Env}]),
  try Fun()
  after
    Ref2 = monitor(process, ExecPid),
    exit(ExecPid, kill),
    receive {'DOWN', Ref2, process, ExecPid, _} -> ok
    after 5000 -> erlang:error(exec_stop_timeout)
    end
  end.

build_child_group_failure_harness() ->
  case {os:type(), os:find_executable("cc")} of
    {_, false} -> {skip, no_c_compiler};
    {{unix, linux}, Cc} ->
      compile_child_group_failure_harness(Cc, ["-shared", "-fPIC", "-ldl"], "LD_PRELOAD");
    {{unix, darwin}, Cc} ->
      compile_child_group_failure_harness(Cc, ["-dynamiclib", "-fPIC"], "DYLD_INSERT_LIBRARIES");
    _ -> {skip, unsupported_os}
  end.

compile_child_group_failure_harness(Cc, Flags, PreloadEnv) ->
  PrivDir = code:priv_dir(erlexec),
  Base = integer_to_list(erlang:unique_integer([positive])),
  PreloadPath = filename:join(PrivDir, "deny_child_setpgid_" ++ Base ++ ".so"),
  WrapperPath = filename:join(PrivDir, "child_setpgid_wrapper_" ++ Base),
  Source = filename:join([PrivDir, "test", "deny_child_setpgid.c"]),
  WrapperSource = filename:join([PrivDir, "test", "child_setpgid_wrapper.c"]),
  case {compile_c_helper(Cc, Flags, PreloadPath, Source),
          compile_c_helper(Cc, ["-O2"], WrapperPath, WrapperSource)} of
    {ok, ok} -> {ok, WrapperPath, PreloadPath, PreloadEnv};
    {{error, _} = Error, _} -> file:delete(WrapperPath), Error;
    {_, {error, _} = Error} -> file:delete(PreloadPath), Error
  end.

build_setpgid_failure_harness() ->
  case {os:type(), os:find_executable("cc")} of
  {{unix, linux}, false} ->
    {skip, no_c_compiler};
  {{unix, linux}, Cc} ->
    compile_setpgid_failure_harness(Cc);
  _ ->
    {skip, unsupported_os}
  end.

build_pty_group_zero_harness() ->
  case {os:type(), os:find_executable("cc")} of
  {{unix, linux}, false} ->
    {skip, no_c_compiler};
  {{unix, linux}, Cc} ->
    compile_pty_group_zero_harness(Cc);
  _ ->
    {skip, unsupported_os}
  end.

compile_setpgid_failure_harness(Cc) ->
  PrivDir = code:priv_dir(erlexec),
  Base = integer_to_list(erlang:unique_integer([positive])),
  PreloadPath = filename:join(PrivDir, "deny_setpgid_" ++ Base ++ ".so"),
  WrapperPath = filename:join(PrivDir, "exec_port_fork_wrapper_" ++ Base),
  TestDir = filename:join(PrivDir, "test"),
  PreloadSource = filename:join(TestDir, "deny_setpgid.c"),
  WrapperSource = filename:join(TestDir, "exec_port_fork_wrapper.c"),
  case {compile_c_helper(Cc, ["-shared", "-fPIC"], PreloadPath, PreloadSource),
        compile_c_helper(Cc, ["-O2"], WrapperPath, WrapperSource)} of
    {ok, ok} ->
      {ok, WrapperPath, PreloadPath};
    {{error, _} = Error, _} ->
      file:delete(PreloadPath),
      Error;
    {_, {error, _} = Error} ->
      file:delete(PreloadPath),
      file:delete(WrapperPath),
      Error
  end.

compile_pty_group_zero_harness(Cc) ->
  PrivDir = code:priv_dir(erlexec),
  Base = integer_to_list(erlang:unique_integer([positive])),
  PreloadPath = filename:join(PrivDir, "delay_setsid_deny_child_setpgid_" ++ Base ++ ".so"),
  TestDir = filename:join(PrivDir, "test"),
  PreloadSource = filename:join(TestDir, "delay_setsid_deny_child_setpgid.c"),
  case compile_c_helper(Cc, ["-shared", "-fPIC", "-ldl"], PreloadPath, PreloadSource) of
    ok             -> {ok, PreloadPath};
    {error, _} = E -> E
  end.

compile_c_helper(Cc, Flags, OutputPath, SourcePath) ->
  Command = lists:flatten(shell_join([Cc | Flags] ++ ["-o", OutputPath, SourcePath])),
  case compile_command(Command) of
    ok ->
      ok;
    {error, _} = Error ->
      file:delete(OutputPath),
      Error
  end.

compile_command(Command) ->
  case string:trim(os:cmd(Command ++ " >/dev/null 2>&1; echo $?")) of
    "0"    -> ok;
    Status -> {error, {compile_failed, Status}}
  end.

shell_join(Args) ->
  lists:join(" ", [shell_quote(Arg) || Arg <- Args]).

shell_quote(Arg) ->
  [$' | lists:join("'\"'\"'", string:split(Arg, "'", all))] ++ "'".

without_error_logger(Fun) ->
  error_logger:tty(false),
  try Fun() after error_logger:tty(true) end.

