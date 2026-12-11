-module(test_exec_graph).
-moduledoc """
Tests for exec:run_graph/2 (process graph execution).

Migrated out of test_exec.erl to keep graph-specific coverage in its own module.
Includes:
- Core run_graph/2 behavior tests (pipelines, fanout, sinks, file
destinations, validation errors).
- Regression test for the sibling-pipe-fanout SIGPIPE crash (fixed:
see memory/sibling-pipe-sigpipe-bug-fixed.md).
- Doc-validation tests exercising examples from guides/graphs.md,
so the guide can't silently drift from actual behavior.

Author: Serge Aleynikov
""".

-include_lib("eunit/include/eunit.hrl").

graph_test_() ->
    {setup,
     fun() -> application:ensure_all_started(erlexec), ok end,
     fun(_) -> ok end,
     case os:type() of
         {unix, _} ->
             [
                 {"Run graph pipeline", ?_test(test_run_graph_pipeline())},
                 {"Run graph pipeline with shorthand edge", ?_test(test_run_graph_pipeline_shorthand_edge())},
                 {"Run graph with optional stdin annotation", ?_test(test_run_graph_optional_stdin_annotation())},
                 {"Run graph async native monitor", ?_test(test_run_graph_async_native_monitor())},
                 {"Run graph async fanout monitor", ?_test(test_run_graph_async_fanout_monitor())},
                 {"Run graph async erl sink shorthand", ?_test(test_run_graph_async_erl_sink_shorthand())},
                 {"Graph stdin mismatch returns error", ?_test(test_run_graph_stdin_mismatch())},
                 {"Graph stdout list targets accepted", ?_test(test_run_graph_stdout_list_targets())},
                 {"Graph stdout fanout streams to two destinations", ?_test(test_run_graph_stdout_fanout_two_destinations())},
                 {"Graph stderr edge routes through graph", ?_test(test_run_graph_stderr_edge_routes_through_graph())},
                 {"Graph erl sink shorthand receives payload", ?_test(test_run_graph_erl_sink_shorthand())},
                 {"Graph stderr list targets accepted", ?_test(test_run_graph_stderr_list_targets())},
                 {"Sibling-pipe fanout survives early-exiting consumer (SIGPIPE regression)",
                     ?_test(test_run_graph_sibling_pipe_early_exit_consumer())},
                 {"Doc: per-stage observability via erl sink on intermediate stage",
                     ?_test(test_run_graph_doc_per_stage_observability())},
                 {"Doc: structured failure attribution surfaces exit status",
                     ?_test(test_run_graph_doc_structured_failure_attribution())},
                 {"Doc: injection-safe construction via argv-list cmd",
                     ?_test(test_run_graph_doc_injection_safe_construction())},
                 {"Reap-race regression: sequential fast-failing middle stage",
                     {timeout, 60, ?_test(test_reap_race_sequential_fast_fail())}},
                 {"Reap-race regression: concurrent fast-failing middle stage",
                     {timeout, 60, ?_test(test_reap_race_concurrent_fast_fail())}},
                 {"task_monitor delivers per-task completion events in order",
                     ?_test(test_run_graph_task_monitor_per_task_events())},
                 {"task_monitor is independent of monitor (task events without graph monitor)",
                     ?_test(test_run_graph_task_monitor_without_graph_monitor())},
                 {"per-task timeout kills only that task, siblings unaffected",
                     {timeout, 10, ?_test(test_run_graph_per_task_timeout_scoped())}},
                 {"graph-level timeout kills every task in the graph",
                     {timeout, 10, ?_test(test_run_graph_level_timeout_kills_all())}},
                 {"graph-level timeout does not fire when graph finishes in time",
                     ?_test(test_run_graph_level_timeout_no_premature_fire())},
                 {"slow sibling consumer receives every byte",
                     {timeout, 30, ?_test(test_run_graph_slow_sibling_consumer_gets_all_bytes())}},
                 {"slow sibling consumer does not block the port",
                     {timeout, 30, ?_test(test_run_graph_slow_sibling_consumer_does_not_block_port())}},
                 {"mixed sibling and sink producer delivers each chunk once",
                     ?_test(test_run_graph_mixed_sibling_and_sink_no_duplicates())},
                 {"failed graph start releases its sibling pipe fds",
                     {timeout, 60, ?_test(test_run_graph_failed_start_releases_sibling_pipes())}},
                 {"graph-level timeout escalates to SIGKILL for tasks ignoring SIGTERM",
                     {timeout, 30, ?_test(test_run_graph_level_timeout_escalates_to_kill())}},
                 {"graph worker ignores unexpected messages",
                     {timeout, 20, ?_test(test_run_graph_ignores_unexpected_message())}},
                 {"async graph start failure returns error instead of hanging",
                     {timeout, 10, ?_test(test_run_graph_async_start_failure_returns_error())}},
                 {"stats + task_monitor together do not crash the graph worker (regression)",
                     ?_test(test_run_graph_stats_with_task_monitor_no_crash())},
                 {"per-task stats field attaches StatsMap to task_monitor reason only",
                     ?_test(test_run_graph_per_task_stats_scoped_to_task_monitor())}
             ];
         _ ->
             []
     end
    }.

test_run_graph_pipeline() ->
    Graph = [
        #{id => producer,
          cmd => "printf 'a\\nb\\nc\\n'",
          stdout => {to, filter, stdin}},
        #{id => filter,
          cmd => "grep '^b$'"}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, [<<"b\n">>]}]} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_pipeline_shorthand_edge() ->
    Graph = [
        #{id => producer,
          cmd => "printf 'a\\nb\\nc\\n'",
          stdout => filter},
        #{id => filter,
          cmd => "grep '^b$'"}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, [<<"b\n">>]}]} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_optional_stdin_annotation() ->
    Graph = [
        #{id => producer,
          cmd => "printf 'x\\ny\\n'",
          stdout => {to, filter, stdin}},
        #{id => filter,
          cmd => "grep '^y$'",
          stdin => {from, producer, stdout}}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, [<<"y\n">>]}]} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_async_native_monitor() ->
    Graph = [
        #{id => producer,
          cmd => "printf 'ok\\n'",
          stdout => consumer},
        #{id => consumer,
          cmd => "cat"}
    ],
    case exec:run_graph(Graph, [stdout, monitor]) of
        {ok, Pid, GraphOsPid} when is_pid(Pid), is_integer(GraphOsPid) ->
            await_graph_stdout_and_down(GraphOsPid, Pid, <<"ok\n">>, 5000);
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_async_fanout_monitor() ->
    Graph = [
        #{id => producer,
          cmd => "printf 'x\\n'",
          stdout => [left, right]},
        #{id => left,
          cmd => "cat"},
        #{id => right,
          cmd => "cat"}
    ],
    case exec:run_graph(Graph, [monitor]) of
        {ok, Pid, GraphOsPid} when is_pid(Pid), is_integer(GraphOsPid) ->
            receive
                {'DOWN', GraphOsPid, process, Pid, normal} -> ok
            after 5000 ->
                ?assert(false, {missing_down, GraphOsPid})
            end;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_async_erl_sink_shorthand() ->
    Graph = [
        #{id => producer,
          cmd => "printf 's1\\n'",
          stdout => erl}
    ],
    case exec:run_graph(Graph, [stdout, monitor]) of
        {ok, Pid, GraphOsPid} when is_pid(Pid), is_integer(GraphOsPid) ->
            await_graph_stdout_and_down(GraphOsPid, Pid, <<"s1\n">>, 5000);
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

await_graph_stdout_and_down(GraphOsPid, WorkerPid, ExpectedStdout, TimeoutMs) ->
    Deadline = erlang:monotonic_time(millisecond) + TimeoutMs,
    await_graph_stdout_and_down(GraphOsPid, WorkerPid, ExpectedStdout, false, <<>>, Deadline).

await_graph_stdout_and_down(_GraphOsPid, _WorkerPid, ExpectedStdout, GotDown, CollectedStdout, _Deadline)
  when GotDown =:= true ->
    case binary:match(CollectedStdout, ExpectedStdout) of
        nomatch ->
            ?assert(false, {missing_stdout_payload, #{expected => ExpectedStdout, collected => CollectedStdout}});
        _ ->
            ok
    end;
await_graph_stdout_and_down(GraphOsPid, WorkerPid, ExpectedStdout, GotDown, CollectedStdout, Deadline) ->
    Remaining = Deadline - erlang:monotonic_time(millisecond),
    if
        Remaining =< 0 ->
            ?assert(false, {missing_events, GraphOsPid, #{down => GotDown, expected => ExpectedStdout, collected => CollectedStdout}});
        true ->
            receive
                {stdout, GraphOsPid, Data} when is_binary(Data) ->
                    await_graph_stdout_and_down(
                      GraphOsPid,
                      WorkerPid,
                      ExpectedStdout,
                      GotDown,
                      <<CollectedStdout/binary, Data/binary>>,
                      Deadline);
                {'DOWN', GraphOsPid, process, WorkerPid, normal} ->
                    await_graph_stdout_and_down(GraphOsPid, WorkerPid, ExpectedStdout, true, CollectedStdout, Deadline);
                {'DOWN', GraphOsPid, process, WorkerPid, Reason} ->
                    ?assert(false, {unexpected_down, GraphOsPid, Reason})
            after Remaining ->
                ?assert(false, {missing_events, GraphOsPid, #{down => GotDown, expected => ExpectedStdout, collected => CollectedStdout}})
            end
    end.

test_run_graph_stdin_mismatch() ->
    Graph = [
        #{id => producer,
          cmd => "echo ok",
          stdout => {to, filter, stdin}},
        #{id => filter,
          cmd => "cat",
          stdin => {from, wrong_sender, stdout}}
    ],
    ?assertMatch(
        {error, {graph_validation, {edge_conflict, filter, _, _}}},
        exec:run_graph(Graph, [sync, stdout])
    ).

test_run_graph_stdout_list_targets() ->
        Graph = [
                #{id => producer,
                    cmd => "printf 'a\\nb\\n'",
                    stdout => [left, right]},
                #{id => left,
                    cmd => "cat"},
                #{id => right,
                    cmd => "cat"}
        ],
        case exec:run_graph(Graph, [sync, stdout]) of
            {ok, [{stdout, Chunks}]} ->
                Joined = iolist_to_binary(Chunks),
                ?assertEqual(2, length(binary:matches(Joined, <<"a\n">>))),
                ?assertEqual(2, length(binary:matches(Joined, <<"b\n">>)));
            Other ->
                ?assert(false, {unexpected_result, Other})
        end.

test_run_graph_stdout_fanout_two_destinations() ->
    FilePath1 = graph_temp_file("stdout-fanout-1"),
    FilePath2 = graph_temp_file("stdout-fanout-2"),
    Graph = [
        #{id => producer,
          cmd => "printf 'fanout-file\n'",
          stdout => [to_file_1, to_file_2]},
        #{id => to_file_1,
          cmd => "cat > " ++ FilePath1},
        #{id => to_file_2,
          cmd => "cat > " ++ FilePath2}
    ],
    try
        case exec:run_graph(Graph, [sync]) of
            {ok, _} ->
                {ok, FileBin1} = file:read_file(FilePath1),
                {ok, FileBin2} = file:read_file(FilePath2),
                ?assertEqual(<<"fanout-file\n">>, FileBin1),
                ?assertEqual(<<"fanout-file\n">>, FileBin2),
                ?assertEqual(FileBin1, FileBin2);
            Other ->
                ?assert(false, {unexpected_result, Other})
        end
    after
        file:delete(FilePath1),
        file:delete(FilePath2)
    end.

test_run_graph_stderr_edge_routes_through_graph() ->
    Graph = [
        #{id => src,
            cmd => "sleep 0.05; printf 'err\\nerr\\n' 1>&2",
            stderr => collector},
        #{id => collector,
            cmd => "cat"}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, Chunks}]} ->
            Joined = iolist_to_binary(Chunks),
            ?assert(length(binary:matches(Joined, <<"err\n">>)) >= 1);
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_erl_sink_shorthand() ->
    Graph = [
        #{id => src,
            cmd => "printf 's1\\n'",
            stdout => erl}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, [<<"s1\n">>]}]} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_run_graph_stderr_list_targets() ->
        Graph = [
                #{id => producer,
                    cmd => "sh -c 'echo ok >&2'",
                    stderr => [consumer]},
                #{id => consumer,
                    cmd => "cat"}
        ],
        ?assertMatch(
                {ok, [{stdout, [<<"ok\n">>]}]},
                exec:run_graph(Graph, [sync, stdout])
        ).

%% Regression test for the sibling-pipe-fanout SIGPIPE crash: a producer fans
%% out (natively, via a sibling stdin pipe) to a consumer that exits early
%% (after reading only its first line), closing its stdin read-end while the
%% producer is still writing. Before the fix, process_pid_output's fanout
%% write() to the now-closed pipe raised SIGPIPE, which the port's global
%% signal handler treated as a reason to terminate the ENTIRE exec-port
%% process (not just this task). See memory/sibling-pipe-sigpipe-bug-fixed.md.
%%
%% Verifies both: (a) the graph itself completes with the expected partial
%% result, and (b) the exec-port (and thus the whole erlexec application)
%% survives and can still manage new processes afterward.
test_run_graph_sibling_pipe_early_exit_consumer() ->
    Graph = [
        #{id => producer,
          cmd => "for i in 1 2 3 4 5; do echo line$i; sleep 0.05; done",
          stdout => consumer},
        #{id => consumer,
          cmd => "head -n 1"}
    ],
    case exec:run_graph(Graph, [sync, stdout]) of
        {ok, [{stdout, [<<"line1\n">>]}]} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end,
    %% Give the producer's remaining fanout writes (to the now-closed pipe) a
    %% chance to execute and potentially crash the port, if the bug regresses.
    timer:sleep(500),
    %% If the port survived, this call succeeds; if it crashed, the gen_server
    %% would be down and this would throw/exit.
    ?assertEqual([], exec:which_children()).

%% Doc example (guides/graphs.md, "Per-stage observability"): tap an
%% intermediate stage's output via the `erl` sink shorthand without
%% disturbing the rest of the pipeline.
test_run_graph_doc_per_stage_observability() ->
    Graph = [
        #{id => producer, cmd => "printf 'a\\nb\\nc\\n'", stdout => middle},
        #{id => middle,   cmd => "sort", stdout => erl}
    ],
    {ok, Pid, GraphOsPid} = exec:run_graph(Graph, [stdout, monitor]),
    receive
        {stdout, GraphOsPid, Bin} ->
            ?assertEqual(<<"a\nb\nc\n">>, Bin)
    after 5000 ->
        ?assert(false, missing_stdout)
    end,
    receive
        {'DOWN', GraphOsPid, process, Pid, normal} -> ok
    after 5000 ->
        ?assert(false, missing_down)
    end.

%% Doc example (guides/graphs.md, "Structured failure attribution"): a
%% middle-stage failure surfaces via the sync error tuple and via the async
%% 'DOWN' reason, both carrying the specific {exit_status, Code}.
test_run_graph_doc_structured_failure_attribution() ->
    Graph = [
        #{id => a, cmd => "echo start", stdout => b},
        #{id => b, cmd => "false", stdout => c},
        #{id => c, cmd => "cat"}
    ],
    ?assertEqual(
        {error, [{exit_status, 256}, {stdout, []}]},
        exec:run_graph(Graph, [sync, stdout])
    ),
    {ok, Pid, GraphOsPid} = exec:run_graph(Graph, [monitor]),
    receive
        {'DOWN', GraphOsPid, process, Pid, Reason} ->
            ?assertEqual({exit_status, 256}, Reason)
    after 5000 ->
        ?assert(false, missing_down)
    end.

%% Doc example (guides/graphs.md, "Programmatic, injection-safe
%% construction"): a hostile pattern passed via the argv-list cmd form is
%% treated as a literal grep argument, never interpreted by a shell.
test_run_graph_doc_injection_safe_construction() ->
    MarkerFile = graph_temp_file("injection-marker"),
    UserPattern = "x; touch " ++ MarkerFile ++ " #",
    %% The argv-list cmd form calls execve() directly (no shell), so the
    %% executable must be a resolvable path -- resolve "grep" via $PATH here
    %% since the test environment's path may vary.
    GrepPath = os:find_executable("grep"),
    Graph = [
        #{id => src, cmd => "printf 'a\\nx\\nb\\n'", stdout => filter},
        #{id => filter, cmd => [GrepPath, "-F", UserPattern]}
    ],
    try
        case exec:run_graph(Graph, [sync, stdout]) of
            {error, [{exit_status, _}, {stdout, []}]} ->
                %% No line matches the literal pattern -- grep found nothing,
                %% exits non-zero. The important assertion is below: the
                %% embedded `touch` was never executed by a shell.
                ok;
            Other ->
                ?assert(false, {unexpected_result, Other})
        end,
        ?assertNot(filelib:is_file(MarkerFile))
    after
        _ = file:delete(MarkerFile)
    end.

graph_temp_file(Suffix) ->
    Name = lists:flatten(io_lib:format("/tmp/erlexec-graph-~s-~p", [Suffix, erlang:unique_integer([positive])])),
    _ = file:delete(Name),
    Name.

%% --------------------------------------------------------------------------
%% Reap-race regression tests (CI early-warning tripwire)
%% --------------------------------------------------------------------------
%% Historically (see memory/graph-reap-race-bug.md), a 3-stage graph whose
%% middle stage exits quickly with a non-zero status could intermittently
%% hang: `check_child`'s liveness-probe-then-waitpid path and
%% `check_child_exit`'s EOF/SIGCHLD-driven path could both attempt
%% waitpid(2) for the same fast-exiting pid; the loser got ECHILD and (absent
%% a dedup guard) could silently drop the exit notification, leaving
%% `native_loop/1` waiting forever for a 'DOWN' that never arrives.
%%
%% A hardening fix added a dedup guard to `check_child` (mirroring the one
%% already in `check_child_exit`) so a pid already recorded in
%% `exited_children` is never re-probed/re-waited. Exhaustive manual testing
%% (1000+ sequential and concurrent trials) could not reproduce the hang even
%% before this hardening fix, suggesting an earlier, unrelated SIGCHLD
%% signal-handler rewrite had already closed the practical timing window.
%% These two tests exist as a tripwire: if the race ever resurfaces (e.g. a
%% future refactor reintroduces an un-deduplicated waitpid call site), CI
%% will start timing out here instead of only in the field.
-define(REAP_RACE_ITERATIONS, 60).
-define(REAP_RACE_PER_RUN_TIMEOUT, 2000).

reap_race_graph() ->
    [
        #{id => a, cmd => "true", stdout => b},
        #{id => b, cmd => "false", stdout => c},
        #{id => c, cmd => "true"}
    ].

reap_race_run_once() ->
    {ok, Pid, GraphOsPid} = exec:run_graph(reap_race_graph(), [monitor]),
    receive
        {'DOWN', GraphOsPid, process, Pid, _Reason} -> ok
    after ?REAP_RACE_PER_RUN_TIMEOUT ->
        timeout
    end.

test_reap_race_sequential_fast_fail() ->
    Results = [reap_race_run_once() || _ <- lists:seq(1, ?REAP_RACE_ITERATIONS)],
    Hangs = length([ok || timeout <- Results]),
    ?assertEqual(0, Hangs).

test_reap_race_concurrent_fast_fail() ->
    Parent = self(),
    Pids = [spawn(fun() -> Parent ! {self(), reap_race_run_once()} end)
            || _ <- lists:seq(1, ?REAP_RACE_ITERATIONS)],
    Results = [receive {P, R} -> R after ?REAP_RACE_PER_RUN_TIMEOUT + 3000 -> timeout end
               || P <- Pids],
    Hangs = length([ok || timeout <- Results]),
    ?assertEqual(0, Hangs).

%% --------------------------------------------------------------------------
%% task_monitor tests
%% --------------------------------------------------------------------------

%% Each task in a 3-stage pipeline should produce its own
%% {'DOWN', GraphOsPid, task, TaskId, normal} event, in completion order,
%% followed by the whole-graph {'DOWN', GraphOsPid, process, Pid, normal}.
test_run_graph_task_monitor_per_task_events() ->
    Graph = [
        #{id => a, cmd => "echo a", stdout => b},
        #{id => b, cmd => "cat",    stdout => c},
        #{id => c, cmd => "cat"}
    ],
    {ok, Pid, GraphOsPid} = exec:run_graph(Graph, [monitor, task_monitor]),
    TaskEvents = collect_task_monitor_events(GraphOsPid, Pid, []),
    ?assertEqual([{a, normal}, {b, normal}, {c, normal}], TaskEvents).

%% task_monitor can be used without the whole-graph `monitor` option -- the
%% caller still gets per-task events, just not a final graph-level 'DOWN'.
%% Since there's then no reliable terminal signal to synchronize on, this
%% test just asserts the first task's event arrives correctly.
test_run_graph_task_monitor_without_graph_monitor() ->
    Graph = [
        #{id => a, cmd => "echo a"}
    ],
    {ok, _Pid, GraphOsPid} = exec:run_graph(Graph, [task_monitor]),
    receive
        {'DOWN', GraphOsPid, task, a, normal} -> ok
    after 5000 ->
        ?assert(false, missing_task_down)
    end.

collect_task_monitor_events(GraphOsPid, Pid, Acc) ->
    receive
        {'DOWN', GraphOsPid, task, TaskId, Reason} ->
            collect_task_monitor_events(GraphOsPid, Pid, [{TaskId, Reason} | Acc]);
        {'DOWN', GraphOsPid, process, Pid, _Reason} ->
            lists:reverse(Acc)
    after 5000 ->
        lists:reverse(Acc)
    end.

%% --------------------------------------------------------------------------
%% timeout tests (per-task node field vs. graph-level GraphOpts key)
%% --------------------------------------------------------------------------

%% A `timeout => Ms` field on one graph task's node map kills ONLY that task.
%% An independent sibling task (no edge to/from the timed-out one) is unaffected
%% and keeps running to its own natural completion -- confirms task-level scope
%% does NOT cascade to the rest of the graph, unlike the graph-level `timeout` key.
test_run_graph_per_task_timeout_scoped() ->
    Graph = [
        #{id => a, cmd => "sleep 10", timeout => 200},
        #{id => b, cmd => "sleep 1"}
    ],
    T0 = erlang:monotonic_time(millisecond),
    R = exec:run_graph(Graph, [sync, stdout]),
    Elapsed = erlang:monotonic_time(millisecond) - T0,
    %% Graph waits for B's full `sleep 1` (~1000ms), unaffected by A's 200ms task timeout.
    ?assert(Elapsed >= 900, {graph_finished_too_early, Elapsed}),
    ?assertMatch({error, [{exit_status, _} | _]}, R).

%% A graph-level `timeout` key in GraphOpts bounds the WHOLE graph's wall-clock budget.
%% When it fires, every task is killed and the result/'DOWN' reason is {timeout, graph}.
test_run_graph_level_timeout_kills_all() ->
    Graph = [
        #{id => a, cmd => "sleep 10"},
        #{id => b, cmd => "sleep 10"}
    ],
    T0 = erlang:monotonic_time(millisecond),
    R = exec:run_graph(Graph, #{run_options => [sync, stdout], timeout => 300}),
    Elapsed = erlang:monotonic_time(millisecond) - T0,
    ?assert(Elapsed < 2000, {graph_timeout_did_not_fire_promptly, Elapsed}),
    ?assertMatch({error, [{timeout, graph} | _]}, R).

%% Regression: native_loop_dispatch/2 had no catch-all clause, so any message the
%% graph worker did not expect (for example one sent by a user process) crashed the
%% worker with case_clause. The worker must ignore it and finish the graph.
test_run_graph_ignores_unexpected_message() ->
    Graph = [#{id => a, cmd => "sleep 0.5"}],
    {ok, Worker, GraphOsPid} = exec:run_graph(Graph, [monitor]),
    Worker ! {unexpected, message},
    receive
        {'DOWN', GraphOsPid, process, _, Reason} ->
            ?assertEqual(normal, Reason)
    after 10000 ->
        erlang:error(graph_did_not_finish)
    end.

%% Regression: a graph-level timeout only sent SIGTERM to the tasks. A task that
%% ignores SIGTERM kept running after the graph had returned {timeout, graph}. The
%% graph must escalate to SIGKILL, the same way exec:stop/1 does.
test_run_graph_level_timeout_escalates_to_kill() ->
    PidFile = "/tmp/erlexec_graph_timeout_" ++
        integer_to_list(erlang:unique_integer([positive])) ++ ".pid",
    Script = "echo $$ > " ++ PidFile ++ "; trap '' TERM; while true; do sleep 1; done",
    Graph = [#{id => a, cmd => ["/bin/sh", "-c", Script]}],
    try
        R = exec:run_graph(Graph, #{run_options => [sync, stdout], timeout => 1000}),
        ?assertMatch({error, [{timeout, graph} | _]}, R),
        Pid = wait_for_pidfile(PidFile, 50),
        ?assert(wait_until_dead(Pid, 200),
                {task_survived_graph_timeout, Pid})
    after
        _ = file:delete(PidFile)
    end.

wait_for_pidfile(_PidFile, 0) ->
    erlang:error(pidfile_not_written);
wait_for_pidfile(PidFile, N) ->
    case file:read_file(PidFile) of
        {ok, Bin} when byte_size(Bin) > 0 ->
            binary_to_integer(string:trim(Bin));
        _ ->
            timer:sleep(20),
            wait_for_pidfile(PidFile, N - 1)
    end.

%% Polls `kill -0` (about 100 ms per try) until the process is gone.
wait_until_dead(_Pid, 0) ->
    false;
wait_until_dead(Pid, N) ->
    case os:cmd("kill -0 " ++ integer_to_list(Pid) ++ " 2>/dev/null; echo $?") of
        "0\n" ->
            timer:sleep(100),
            wait_until_dead(Pid, N - 1);
        _ ->
            true
    end.

%% Regression: a graph that failed to start after its sibling pipes were allocated
%% left both ends of each pipe open in the port (2 fds per failed start). Each failure
%% must now release them. Counts the fds of the exec-port child of this VM (Linux only).
test_run_graph_failed_start_releases_sibling_pipes() ->
    case exec_port_fd_count() of
        undefined ->
            ok;
        Before ->
            Graph = [
                #{id => a, cmd => "echo a", stdout => {to, b, stdin}},
                #{id => b, cmd => "cat", stdin => {from, a, stdout}, timeout => foo}
            ],
            [exec:run_graph(Graph, [sync, stdout]) || _ <- lists:seq(1, 10)],
            ?assert(wait_exec_port_fds_at_most(Before, 50),
                    {sibling_pipe_fds_leaked, Before, exec_port_fd_count()})
    end.

%% Total open fds of the exec-port processes started by this VM, or undefined when
%% they cannot be counted (no pgrep or /proc).
exec_port_fd_count() ->
    Pids = string:tokens(
        os:cmd("pgrep -P " ++ os:getpid() ++ " -f priv/exec-port 2>/dev/null"),
        "\n"),
    case Pids of
        [] ->
            undefined;
        _ ->
            Counts = [string:trim(os:cmd("ls /proc/" ++ string:trim(P) ++ "/fd 2>/dev/null | wc -l"))
                      || P <- Pids],
            case lists:any(fun(C) -> C =:= "" orelse C =:= "0" end, Counts) of
                true -> undefined;
                false -> lists:sum([list_to_integer(C) || C <- Counts])
            end
    end.

wait_exec_port_fds_at_most(_Max, 0) ->
    false;
wait_exec_port_fds_at_most(Max, N) ->
    case exec_port_fd_count() of
        Count when is_integer(Count), Count =< Max ->
            true;
        _ ->
            timer:sleep(100),
            wait_exec_port_fds_at_most(Max, N - 1)
    end.

%% Guard: a producer whose stdout feeds a sibling's stdin and also a sink. The sibling
%% stdin is connected natively, and the sink receives its own copy. Each chunk must
%% reach the consumer once: 4 bytes to the sink plus 4 bytes of consumer output.
test_run_graph_mixed_sibling_and_sink_no_duplicates() ->
    Graph = [
        #{id => p, cmd => "printf 'a\\nb\\n'", stdout => [{to, c, stdin}, erl]},
        #{id => c, cmd => "cat", stdin => {from, p, stdout}}
    ],
    {ok, Out} = exec:run_graph(Graph, [sync, stdout]),
    Total = lists:sum([byte_size(D) || {stdout, Ds} <- Out, D <- Ds]),
    ?assertEqual(8, Total).

%% A slow consumer of a fanned-out sibling stream must still receive every byte. The
%% producer writes 2 MB to two consumers. The slow one starts reading only after
%% 0.5 s, so its pipe fills, and the port has to queue the rest. Each consumer echoes
%% the full 2 MB.
test_run_graph_slow_sibling_consumer_gets_all_bytes() ->
    Graph = [
        #{id => p, cmd => "head -c 2000000 /dev/zero",
          stdout => [{to, slow, stdin}, {to, fast, stdin}]},
        #{id => slow, cmd => "sh -c 'sleep 0.5; cat'", stdin => {from, p, stdout}},
        #{id => fast, cmd => "cat", stdin => {from, p, stdout}}
    ],
    {ok, Out} = exec:run_graph(Graph, [sync, stdout]),
    Total = lists:sum([byte_size(D) || {stdout, Ds} <- Out, D <- Ds]),
    ?assertEqual(4000000, Total).

%% A slow sibling consumer must not block the port: an unrelated command started
%% while the producer is backed up must still finish promptly.
test_run_graph_slow_sibling_consumer_does_not_block_port() ->
    Graph = [
        #{id => p, cmd => "head -c 2000000 /dev/zero",
          stdout => [{to, slow, stdin}, {to, fast, stdin}]},
        #{id => slow, cmd => "sh -c 'sleep 1; cat > /dev/null'", stdin => {from, p, stdout}},
        #{id => fast, cmd => "cat > /dev/null", stdin => {from, p, stdout}}
    ],
    {ok, Worker, GraphOsPid} = exec:run_graph(Graph, [monitor]),
    %% Let the producer fill the slow consumer's pipe first.
    timer:sleep(300),
    {Elapsed, R} = timer:tc(fun() -> exec:run(["/bin/echo", "ping"], [sync, stdout]) end),
    ?assertMatch({ok, _}, R),
    {ok, Res} = R,
    ?assertEqual(<<"ping\n">>, iolist_to_binary([D || {stdout, Ds} <- Res, D <- Ds])),
    ?assert(Elapsed < 500000, {port_blocked_by_slow_consumer, Elapsed}),
    receive
        {'DOWN', GraphOsPid, process, Worker, Reason} ->
            ?assertEqual(normal, Reason)
    after 15000 ->
        erlang:error(graph_did_not_finish)
    end.

%% A graph-level timeout generous enough to cover the graph's actual run time must
%% not fire -- the graph should complete normally.
test_run_graph_level_timeout_no_premature_fire() ->
    Graph = [#{id => a, cmd => "echo done"}],
    R = exec:run_graph(Graph, #{run_options => [sync, stdout], timeout => 5000}),
    ?assertEqual({ok, [{stdout, [<<"done\n">>]}]}, R).

%% Regression: an async graph whose worker crashes before it reports graph_started
%% (here: a node with an invalid timeout value, which crashes add_task_timeout_opt/2
%% inside the worker) used to leave the caller blocked forever in
%% run_graph_native_async/3. It must now return {error, _} promptly.
test_run_graph_async_start_failure_returns_error() ->
    Graph = [#{id => a, cmd => "echo hi", timeout => foo}],
    {Elapsed, R} = timer:tc(fun() -> exec:run_graph(Graph, [stdout]) end),
    ?assertMatch({error, _}, R),
    ?assert(Elapsed < 5000000, {async_start_failure_hung, Elapsed}).

%% --------------------------------------------------------------------------
%% stats tests (run_options pass-through + per-task node field)
%% --------------------------------------------------------------------------

%% Regression: before stats/'DOWN' were redesigned (per [[stats-task-monitor-crash-fixed]]),
%% `exec:run_graph(Graph, [stats, monitor, task_monitor])` crashed the graph's async
%% worker process with a case_clause error in native_loop_dispatch/2, because that
%% function had no clause for the (then-standalone) {stats, OsPid, StatsMap} message.
%% Verifies the worker survives and both notification channels still work.
test_run_graph_stats_with_task_monitor_no_crash() ->
    Graph = [#{id => a, cmd => "echo a"}],
    {ok, Pid, GraphOsPid} = exec:run_graph(Graph, [stats, monitor, task_monitor]),
    {TaskReason, GraphReason} = collect_task_and_graph_down(GraphOsPid, Pid, undefined, undefined),
    ?assertMatch({normal, #{wall_time_ms := Ms}} when is_integer(Ms), TaskReason),
    ?assertEqual(normal, GraphReason),
    %% The exec gen_server itself must still be alive -- the original bug crashed only
    %% the graph worker, but confirms the whole app wasn't destabilized either.
    ?assert(is_process_alive(whereis(exec))).

%% A per-task `stats => true` node field attaches StatsMap to that task's
%% task_monitor notification, but the graph's own whole-graph 'DOWN'/result reason
%% stays plain (stats never silently expands to graph-level visibility).
test_run_graph_per_task_stats_scoped_to_task_monitor() ->
    Graph = [#{id => a, cmd => "sleep 0.1", stats => true}],
    {ok, Pid, GraphOsPid} = exec:run_graph(Graph, [monitor, task_monitor]),
    {TaskReason, GraphReason} = collect_task_and_graph_down(GraphOsPid, Pid, undefined, undefined),
    ?assertMatch({normal, #{wall_time_ms := _}}, TaskReason),
    ?assertEqual(normal, GraphReason).

collect_task_and_graph_down(_GraphOsPid, _Pid, TaskReason, GraphReason)
        when TaskReason =/= undefined, GraphReason =/= undefined ->
    {TaskReason, GraphReason};
collect_task_and_graph_down(GraphOsPid, Pid, TaskReason, GraphReason) ->
    receive
        {'DOWN', GraphOsPid, task, _TaskId, R} ->
            collect_task_and_graph_down(GraphOsPid, Pid, R, GraphReason);
        {'DOWN', GraphOsPid, process, Pid, R} ->
            collect_task_and_graph_down(GraphOsPid, Pid, TaskReason, R)
    after 5000 ->
        {TaskReason, GraphReason}
    end.
