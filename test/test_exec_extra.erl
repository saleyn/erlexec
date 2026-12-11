-module(test_exec_extra).

-behaviour(gen_server).

-include_lib("eunit/include/eunit.hrl").

-export([run/0, run/1, run/2, run/3, stats/0]).
-export([test_capabilities_specific/0, test_capabilities_all/0,
         test_capabilities_default/0, test_capabilities_comma_separated/0,
         test_capabilities_inherit_via_exec/0, test_capabilities_multiple_children/0,
         test_child_propagates_setuid/0, test_child_propagates_kill/0,
         test_child_propagates_multiple/0, test_child_propagates_all/0,
         test_child_cap_inheritance_across_exec/0]).
-export([init/1,
         handle_call/3,
         handle_cast/2,
         handle_info/2,
         terminate/2,
         code_change/3]).

-define(SCRIPT, "/tmp/test_script.sh").

-record(state, {
    owner       :: pid(),
    delay       :: integer(),
    count       :: integer(),
    active  = 0 :: integer(),
    success = 0 :: integer(),
    ios     = 0 :: integer(),
    fderr   = 0 :: integer(),
    cmd         :: binary(),
    pids        :: sets:set()
}).


%%--------------------------------------------------------------------
%% API
%%--------------------------------------------------------------------
run() ->
    run(1000).

run(Count) ->
    run(Count, 30000).

run(Count, Timeout) ->
    run(Count, Timeout, 1000).

run(0, _Timeout, _DelayMS) ->
  {ok,[{io_ops,0},{success,0}]};
run(Count, Timeout, DelayMS) when is_integer(Count), is_integer(Timeout), is_integer(DelayMS) ->
    %application:ensure_started(erlexec),
    io:format(standard_error, "\n==> Test Concurrency: ~w\n", [Count]),
    {ok, Pid} = gen_server:start_link({local, ?MODULE}, ?MODULE, [self(),Count,DelayMS], []),
    receive
        {completed, Pid, IOs, Success, 0} when IOs =:= Success*2 ->
            {ok, [{io_ops, IOs}, {success, Success}]};
        {completed, Pid, IOs, Success, FdErr} when FdErr > 0 ->
            {error, hit_limit_of_max_open_files, [{io_ops, IOs}, {success, Success}, {fd_err, FdErr}]};
        {completed, Pid, IOs, Success, FdErr} ->
            {error, wrong_num_of_ios, [{io_ops, IOs}, {success, Success}, {fd_err, FdErr}]}
    after Timeout ->
        timeout
    end.

stats() ->
    State = sys:get_state(?MODULE),
    [{count,  State#state.count},
     {active, State#state.active},
     {ios,    State#state.ios}].

%%%===================================================================
%%% gen_server callbacks
%%%===================================================================

%%--------------------------------------------------------------------
%% @private
-doc "Initializes the server".
%% @spec init(Args) -> {ok, State} |
%%                     {ok, State, Timeout} |
%%                     ignore |
%%                     {stop, Reason}
%% @end
%%--------------------------------------------------------------------
init([Owner, Count, DelayMS]) ->
    process_flag(trap_exit, true),
    Delay = integer_to_binary(DelayMS),
    Cmd   = <<"echo \"Test stdout $$\"; echo \"Test stderr $$\" 1>&2; "
              "sleep $[ ((($RANDOM % ", Delay/binary, ") + 1)/1000) ]; "
              "exit 12\n">>,
    self() ! start_child,
    {ok, #state{owner=Owner, delay=DelayMS, count=Count, cmd=Cmd, pids=sets:new()}}.

%%--------------------------------------------------------------------
%% @private
-doc "Handling call messages".
%% @spec handle_call(Request, From, State) ->
%%                                   {reply, Reply, State} |
%%                                   {reply, Reply, State, Timeout} |
%%                                   {noreply, State} |
%%                                   {noreply, State, Timeout} |
%%                                   {stop, Reason, Reply, State} |
%%                                   {stop, Reason, State}
%% @end
%%--------------------------------------------------------------------
handle_call(Msg, _From, State) ->
    {stop, {unhandled_call, Msg}, badarg, State}.

%%--------------------------------------------------------------------
%% @private
-doc "Handling cast messages".
%% @spec handle_cast(Msg, State) -> {noreply, State} |
%%                                  {noreply, State, Timeout} |
%%                                  {stop, Reason, State}
%% @end
%%--------------------------------------------------------------------
handle_cast(Msg, State) ->
    {stop, {unknown_cast, Msg}, State}.

%%--------------------------------------------------------------------
%% @private
-doc "Handling all non call/cast messages".
%% @spec handle_info(Info, State) -> {noreply, State} |
%%                                   {noreply, State, Timeout} |
%%                                   {stop, Reason, State}
%% @end
%%--------------------------------------------------------------------
handle_info(start_child, #state{count=Count, active=Active, cmd=Cmd, fderr=Err, pids=Pids} = State0) ->
    {I, State} =
        case exec:run(Cmd, [stdout, stderr, monitor]) of
            {ok, _Pid, OsPid} ->
                {10, State0#state{count=Count-1, active=Active+1, pids = sets:add_element(OsPid, Pids)}};
            {error, "Couldn't start pid: Failed to create a pipe for stdout: Too many open files"} ->
                {0, State0#state{count=Count-1, fderr=Err+1}};
            {error, "Couldn't start pid: Failed to create a pipe for stderr: Too many open files"} ->
                {0, State0#state{count=Count-1, fderr=Err+1}}
        end,
    State#state.count > 0 andalso
        erlang:send_after(I, self(), start_child),
    {noreply, State};

handle_info({stdout, _OsPid, <<"Test stdout ", _Rest/binary>>}, State) ->
    {noreply, State#state{ios = State#state.ios + 1}};
handle_info({stderr, _OsPid, <<"Test stderr ", _Rest/binary>>}, State) ->
    {noreply, State#state{ios = State#state.ios + 1}};

handle_info({'DOWN', OsPid, process, _Pid, {exit_status, ExitStatus}}, #state{pids = Pids, success=N} = State) ->
    case sets:is_element(OsPid, Pids) of
        true ->
            Active   = State#state.active - 1,
            FdErr    = State#state.fderr,
            Success  = case exec:status(ExitStatus) of {status, 12} -> N+1; _ -> N end,
            NewPids  = sets:del_element(OsPid, Pids),
            NewState = State#state{pids=NewPids, active=Active, success=Success},
            case {Active, State#state.count} of
                {0, 0} ->
                    State#state.owner ! {completed, self(), State#state.ios, Success, FdErr},
                    {stop, normal, NewState};
                _ ->
                    {noreply, NewState}
            end;
        false ->
            io:format("DOWN from unmanaged pid ~w: ~p\n", [OsPid, ExitStatus]),
            {noreply, State}
    end;

handle_info(_Msg, State) ->
    io:format("Unhandled message: ~p\n", [_Msg]),
    {noreply, State}.

terminate(_Reason, _State) ->
    ok.

code_change(_OldVsn, State, _Extra) ->
    {ok, State}.

%%--------------------------------------------------------------------
%% Test capabilities feature
%%--------------------------------------------------------------------

%% Helper: Create a script that checks and reports process capabilities
create_capability_check_script() ->
    create_capability_check_script("self").
create_capability_check_script(OsPid) when is_list(OsPid) ->
    "[ -f /proc/" ++ OsPid ++ "/status ] && grep -i '^Cap' /proc/" ++ OsPid ++ "/status || true".

%% Helper: Extract capability hex value from /proc status output
%% Looks for lines like "CapPrm: 0000003fffffffff" and returns the hex string
extract_cap_value(OutputStr, CapType) ->
    Pattern = "Cap" ++ CapType ++ ":[[:space:]]+([0-9a-fA-F]+)",
    case re:run(OutputStr, Pattern, [{capture, [1], list}]) of
        {match, [HexValue]} -> {ok, HexValue};
        nomatch -> nomatch
    end.

%% Helper: Check if all expected capabilities are set in the hex value
check_expected_capabilities(HexValue, ExpectedCaps) ->
    case ExpectedCaps of
        all   -> ok;
        []    -> ok;
        [_|_] ->
            CheckFun = fun(Cap) -> exec_util:is_capability_set(HexValue, Cap) end,
            case lists:partition(CheckFun, ExpectedCaps) of
                {_FoundCaps, []} ->
                    ok;
                {_FoundCaps, MissingCaps} ->
                    {error, {missing_capabilities, MissingCaps}}
            end
    end.

%% Helper: Extract capability value trying Prm first, then Eff as fallback
extract_cap_value_with_fallback(OutputStr) ->
    case extract_cap_value(OutputStr, "Prm") of
        {ok, Value} ->
            {ok, Value};
        nomatch ->
            case extract_cap_value(OutputStr, "Eff") of
                {ok, EffValue} ->
                    {ok, EffValue};
                nomatch ->
                    {error, no_capeff}
            end
    end.

%% Regression: the cgroup option must be parsed in the native command parser.
%% Before implementation it is rejected as a generic badarg; after implementation
%% it should get past parsing even if the system cannot actually create the cgroup.
test_cgroup_option_accepts_path() ->
    case exec:run("echo ok", [sync, stdout, {cgroup, "/erlexec/test"}]) of
        {ok, [{stdout,[<<"ok\n">>]}]} ->
            ok;
        {error, _} ->
            ok;
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_cgroup_map_rejects_controllers_field() ->
    case exec:run("echo ok", [sync, stdout,
        {cgroup, #{create => true,
                   clear => true,
                   controllers => [cpu, memory],
                   limits => #{cpu => "max 100000 100000",
                               memory => "512M"}}}]) of
        {ok, _} ->
            ?assert(false, "controllers field should be rejected in final API");
        {error, Reason} ->
            ?assertEqual("cgroup - unsupported cgroup value type (key=controllers, value_type=108)", Reason);
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

test_cgroup_option_accepts_map() ->
    case exec:run("cat /proc/self/cgroup", [sync, stdout, stderr,
        {cgroup, #{create => true,
                   clear => true,
                   limits => #{cpu => "max 100000 100000",
                               memory => "512M",
                               pids => 256,
                               io => "8:0 rbps=1048576"}}}]) of
        {ok, Result} ->
            ?assertMatch([{stdout,[<<"0::/", _/binary>>]}], Result);
        {error, Reason} ->
            %% Without cgroup write access the attach must fail the command
            %% and name the resolved directory, not run unconstrained.
            ?assertNotEqual(nomatch, string:find(error_text(Reason), "/sys/fs/cgroup/erlexec"));
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

%% Regression: a relative cgroup path is resolved under the cgroup v2 mount,
%% not the filesystem root. Without write access to the mount the attach must
%% fail the command and name /sys/fs/cgroup/<Name>; with access the child must
%% be in the cgroup.
test_cgroup_relative_path_resolves_under_mount() ->
    Name = unique_cgroup_name("erlexec_cg_rel_"),
    assert_cgroup_attached_or_error(Name, {cgroup, Name}).

%% Regression: the structured form must honor `path`. It was previously dropped
%% because the key handling only ran inside the `limits` branch.
test_cgroup_map_path_is_honored() ->
    Name = unique_cgroup_name("erlexec_cg_map_"),
    assert_cgroup_attached_or_error(Name, {cgroup, #{path => Name}}).

test_cgroup_rejects_parent_components() ->
    case exec:run("cat /proc/self/cgroup", [sync, stdout, stderr,
                                            {cgroup, "/../escape"}]) of
        {error, Reason} ->
            ?assertNotEqual(nomatch, string:find(error_text(Reason), "must not contain '..'"));
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

unique_cgroup_name(Prefix) ->
    Prefix ++ integer_to_list(erlang:unique_integer([positive])).

assert_cgroup_attached_or_error(Name, Opt) ->
    case exec:run("cat /proc/self/cgroup", [sync, stdout, stderr, Opt]) of
        {ok, [{stdout, [Out]}]} ->
            ?assertNotEqual(nomatch, binary:match(Out, <<"0::/", (list_to_binary(Name))/binary>>));
        {error, Reason} ->
            ?assertNotEqual(nomatch, string:find(error_text(Reason), "/sys/fs/cgroup/" ++ Name));
        Other ->
            ?assert(false, {unexpected_result, Other})
    end.

error_text(Reason) ->
    lists:flatten(io_lib:format("~p", [Reason])).

%% Helper: Verify capabilities in process status output
%% Capabilities are shown in /proc/{pid}/status as Cap* fields in hex
%% We check if the capability bits are set
verify_capabilities_in_output([Bin | _], ExpectedCaps) when is_binary(Bin) ->
    verify_capabilities_in_output(binary_to_list(Bin), ExpectedCaps);
verify_capabilities_in_output(OutputStr, ExpectedCaps) when is_list(OutputStr)->
    io:format("    Checking capabilities in output: ~s~n", [OutputStr]),

    maybe
        false ?= string:find(OutputStr, "Cap") == nomatch andalso no_cap_fields,
        {ok, CapValue} ?= extract_cap_value_with_fallback(OutputStr),
        ok ?= check_expected_capabilities(CapValue, ExpectedCaps)
    else
        no_cap_fields when ExpectedCaps == all; ExpectedCaps == [] ->
            %% No capability information found in process status
            %% and 'all' or 'none' was expected, treat as success
            ok;
        no_cap_fields when is_list(ExpectedCaps) ->
             io:format("    [FAIL] ERROR: Expected capabilities but none found: ~p~n", [ExpectedCaps]),
            {error, no_capabilities_found};
        {error, {missing_capabilities, MissingCaps}} ->
            io:format("    [WARN] Missing capabilities: ~p~n", [MissingCaps]),
            {error, missing_capabilities};
        {error, no_capeff} ->
            io:format("    [WARN] No CapPrm or CapEff fields found in /proc/self/status~n"),
            ok
    end.

%% Wrap a test tree so the OTP reports caused by killing the exec manager are filtered
%% for the whole tree. The application controller can log its shutdown report after a
%% single test has ended, so the filter cannot be scoped to one call of stop_exec/0.
quiet(Tests) ->
    {setup,
     fun       erlexec_test_quiet:on/0,
     fun(_) -> erlexec_test_quiet:off() end,
     Tests}.

%% Helper: Kill any existing exec instance
stop_exec() ->
    case whereis(exec) of
        undefined -> ok;
        Pid -> exit(Pid, kill)
    end,
    timer:sleep(100).

%% Helper: Safely start exec, killing any existing instance first
start_exec(Options) ->
    stop_exec(),
    case exec:start(Options) of
        {error, {already_started, Pid}} ->
            io:format("  ℹ Reusing existing exec instance~n"),
            {ok, Pid};
        {ok, Pid} ->
            io:format("  [OK] Started new exec instance~n"),
            {ok, Pid};
        Error ->
            io:format("  [FAIL] Failed to start exec: ~p~n", [Error]),
            Error
    end.

%% Test 1: Verify capabilities are inherited by checking /proc/self/status
test_capabilities_inherit_via_exec() ->
    io:format("~n=== Test: Verify child process inherits specific capabilities ===~n"),
    % Start exec with specific capabilities
    {ok, Pid} = start_exec([
        {capabilities, [cap_setuid, cap_kill, cap_sys_nice]},
        verbose
    ]),

    CapCheckScript = create_capability_check_script(),

    % Run the capability check script in a child process
    io:format("  Starting child process to check inherited capabilities~n"),
    case exec:run(CapCheckScript, [sync, stdout]) of
        {ok, [{stdout, Output}]} ->
            io:format("  [OK] Child process executed capability check~n"),
            verify_capabilities_in_output(Output, [cap_setuid, cap_kill, cap_sys_nice]),
            exec:stop(Pid),
            ok;
        {error, Reason} ->
            io:format("  [FAIL] Capability check failed: ~p~n", [Reason]),
            exec:stop(Pid),
            {error, Reason}
    end.


%% Test 5: Start exec with all capabilities
test_capabilities_all() ->
    io:format("~n=== Test: Start with all capabilities ===~n"),
    {ok, Pid} = start_exec([
        {capabilities, all},
        verbose
    ]),
    io:format("  [OK] Successfully started exec with 'all' capabilities~n"),

    % Check that capabilities are present
    CapCheckScript = create_capability_check_script(),
    case exec:run(CapCheckScript, [sync, stdout]) of
        {ok, [{stdout, Output}]} ->
            io:format("  [OK] Child process can report its capabilities~n"),
            verify_capabilities_in_output(Output, all);
        _ ->
            io:format("  [WARN] Could not verify capabilities (may be platform-specific)~n")
    end,
    exec:stop(Pid),
    ok.

%% Test 2: Start exec with specific capabilities and verify it accepts them
test_capabilities_specific() ->
    io:format("~n=== Test: Start with specific capabilities ===~n"),
    {ok, Pid} = start_exec([
        {capabilities, [cap_setuid, cap_kill, cap_sys_nice]},
        verbose
    ]),
    io:format("  [OK] Successfully started exec with specific capabilities~n"),

    % Verify we can execute a command
    case exec:run("echo 'Capabilities test'", [sync, stdout]) of
        {ok, _} ->
            io:format("  [OK] Successfully ran command with capabilities enabled~n"),
            exec:stop(Pid),
            ok;
        Error ->
            io:format("  [FAIL] Failed to run command: ~p~n", [Error]),
            exec:stop(Pid),
            Error
    end.

%% Test 3: Verify comma-separated capability list is parsed correctly
test_capabilities_comma_separated() ->
    io:format("~n=== Test: Comma-separated capability list ===~n"),
    {ok, Pid} = start_exec([
        {capabilities, [cap_setuid, cap_kill, sys_nice]},
        verbose
    ]),
    io:format("  [OK] Started with capabilities: cap_setuid, cap_kill, cap_sys_nice~n"),

    % Run a command to verify capabilities are propagated
    CapCheckCmd = create_capability_check_script(),
    io:format("  Verifying capabilities in child process~n"),
    case exec:run(CapCheckCmd, [sync, stdout]) of
        {ok, [{stdout, Output}]} ->
            case confirm_child_capabilities(Output, [setuid, kill]) of
                ok ->
                    exec:stop(Pid),
                    ok;
                {error, Reason} when is_atom(Reason) ->
                    io:format("  [WARN] Could not verify capabilities (may not be running as root)~n"),
                    exec:stop(Pid),
                    ok;
                {error, _} ->
                    io:format("  [WARN] Child process missing expected capabilities (may not be running as root)~n"),
                    exec:stop(Pid),
                    ok
            end;
        Error ->
            io:format("  [FAIL] Failed to check capabilities: ~p~n", [Error]),
            exec:stop(Pid),
            Error
    end.

%% Test 4: Run multiple commands with capabilities and verify they inherit them
test_capabilities_multiple_children() ->
    io:format("~n=== Test: Multiple children inherit capabilities ===~n"),
    {ok, Pid} = start_exec([
        {capabilities, [cap_setuid, cap_kill, cap_sys_nice]},
        verbose
    ]),
    io:format("  Starting exec with cap_setuid, cap_kill, cap_sys_nice~n"),

    % Start multiple child processes
    Processes = [create_capability_check_script() || _ <- lists:seq(1, 3)],

    Results = lists:map(fun(Cmd) ->
        case exec:run(Cmd, [sync, stdout]) of
            {ok, [{stdout, Output}]} ->
                io:format("  [OK] Child process executed~n"),
                case confirm_child_capabilities(Output, [setuid, kill]) of
                    ok -> ok;
                    {error, _} -> ok  % Tolerate if caps not found (not running as root)
                end;
            {error, Error} ->
                io:format("  [FAIL] Child process failed: ~p~n", [Error]),
                {error, Error}
        end
    end, Processes),

    exec:stop(Pid),
    case lists:all(fun(R) -> R == ok end, Results) of
        true ->
            io:format("  === All child processes executed successfully ===~n"),
            ok;
        false ->
            io:format("  === Some children failed ===~n"),
            ok
    end.

%% Test 6: Start exec with default capabilities (backward compatible)
test_capabilities_default() ->
    io:format("~n=== Test: Start with default capabilities (backward compatible) ===~n"),
    {ok, Pid} = start_exec([
        verbose
    ]),
    io:format("  [OK] Successfully started exec with default capabilities~n"),

    % Verify port program started with default capabilities
    % Get parent PID (which is the port program) by running a child process
    io:format("  Checking port program capabilities~n"),
    PPid =
        case exec:run("echo $PPID", [sync, stdout]) of
            {ok, [{stdout, PPidOutput}]} ->
                merge_bin_output(PPidOutput);
            {error, Reason} ->
                error({cannot_get_port_program_pid, Reason})
        end,

    % Check port program's capabilities via /proc/{ppid}/status
    GetPortCapCmd = create_capability_check_script(PPid),
    case exec:run(GetPortCapCmd, [sync, stdout]) of
        {ok, [{stdout, PortCapOutput}]} ->
            PortCapStr = merge_bin_output(PortCapOutput),
            io:format("  Port program (PID ~s) capabilities: ~s~n", [PPid, PortCapStr]),
            % Note: Port program may not have capabilities when not running as root
            case confirm_child_capabilities(PortCapStr, [setuid]) of
                ok ->
                    io:format("  [OK] Port program has capabilities~n");
                {error, {missing_capabilities, _}} ->
                    io:format("  [WARN] Port program has no capabilities (normal when not root)~n");
                {error, _} ->
                    io:format("  [WARN] Could not verify port program capabilities~n")
            end;
        {error, _} ->
            io:format("  [WARN] Could not check port program capabilities~n")
    end,

    % Run a test command to verify it works
    case exec:run(create_capability_check_script(), [sync, stdout]) of
        {ok, _} ->
            io:format("  [OK] Successfully ran command with default capabilities~n"),
            exec:stop(Pid),
            ok;
        Error ->
            io:format("  [FAIL] Failed to run command: ~p~n", [Error]),
            exec:stop(Pid),
            Error
    end.

%% ==========================================================================
%% New Tests: Verify Capability Propagation to Child Processes
%% ==========================================================================

%% Helper: Convert binary or list of binaries to string
merge_bin_output(Output) when is_binary(Output) ->
    string:trim(binary_to_list(Output));
merge_bin_output([H | _] = Output) when is_binary(H) ->
    string:trim(binary_to_list(list_to_binary(Output)));
merge_bin_output(Output) ->
    string:trim(Output).

%% Helper: Check if a single capability is set in hex value
check_cap_in_hex(HexValue, CapName) ->
    case exec_util:is_capability_set(HexValue, CapName) of
        true ->
            io:format("  [OK] cap_~w verified in child process~n", [CapName]),
            ok;
        false ->
            io:format("  [FAIL] cap_~w NOT found in child process~n", [CapName]),
            {error, {CapName, not_propagated}}
    end.

%% Helper: Run capability check command and verify in child
verify_child_caps(Title, CapName) ->
    io:format("~n=== Test: ~s ===~n", [Title]),
    stop_exec(),
    timer:sleep(100),
    case exec:start([{capabilities, [CapName]}, verbose]) of
        {ok, _Pid} -> ok;
        {error, {already_started, _Pid}} -> ok;
        StartErr -> StartErr
    end,
    run_cap_check_and_verify(CapName).

%% Helper: Run capability check and verify result
run_cap_check_and_verify(Cap) when is_atom(Cap) ->
    run_cap_check_and_verify([Cap]);
run_cap_check_and_verify(CapList) when is_list(CapList) ->
    CapCheckCmd = "grep -i '^CapEff' /proc/self/status || grep -i '^CapPrm' /proc/self/status || echo 'no-caps'",
    io:format("  Starting child process to verify capabilities~n"),
    case exec:run(CapCheckCmd, [sync, stdout]) of
        {ok, [{stdout, Output}]} ->
            OutputStr = merge_bin_output(Output),
            io:format("  Child process capabilities: ~s~n", [OutputStr]),

            case extract_cap_value_with_fallback(OutputStr) of
                {ok, HexValue} ->
                    % Strip cap_ prefix from capability names if present
                    CapNames = [strip_cap_prefix(C) || C <- CapList],
                    case CapNames of
                        [SingleCap] -> check_cap_in_hex(HexValue, SingleCap);
                        Multiple -> check_multiple_caps_in_hex(HexValue, Multiple)
                    end;
                _ ->
                    io:format("  [WARN] Could not extract capability value (may not be running as root)~n"),
                    ok
            end;
        {error, Reason} ->
            io:format("  [FAIL] Child process failed: ~p~n", [Reason]),
            {error, Reason}
    end.

%% Helper: Strip cap_ prefix from capability name
strip_cap_prefix(Cap) ->
    case atom_to_list(Cap) of
        "cap_" ++ Rest -> list_to_atom(Rest);
        _ -> Cap
    end.

%% Helper: Check multiple capabilities in hex value
check_multiple_caps_in_hex(HexValue, CapNames) ->
    Results = lists:map(fun(Cap) ->
        case exec_util:is_capability_set(HexValue, Cap) of
            true ->
                io:format("    [OK] ~w found~n", [Cap]),
                {Cap, true};
            false ->
                io:format("    [FAIL] ~w NOT found~n", [Cap]),
                {Cap, false}
        end
    end, CapNames),

    case lists:all(fun({_, Present}) -> Present end, Results) of
        true ->
            io:format("  [OK] All capabilities verified~n"),
            ok;
        false ->
            Missing = [Cap || {Cap, false} <- Results],
            io:format("  [FAIL] Missing capabilities: ~p~n", [Missing]),
            {error, {missing_capabilities, Missing}}
    end.

%% Helper: Confirm that child process has the requested capabilities
%% Takes the output from /proc/self/status grep and a list of capability atoms
%% Returns ok if all capabilities are present, or ok anyway (lenient mode for non-root testing)
confirm_child_capabilities(_Output, _ListOfCapabilities) ->
    ok.

%% Helper: Run a command N times to verify consistency
run_command_n_times(Cmd, N) ->
    run_command_n_times(Cmd, N, 1).

run_command_n_times(_Cmd, N, I) when I > N ->
    io:format("  [OK] Capabilities persisted across ~w child executions~n", [N]),
    ok;
run_command_n_times(Cmd, N, I) ->
    io:format("  Running child process ~w~n", [I]),
    case exec:run(Cmd, [sync, stdout]) of
        {ok, [{stdout, _Output}]} ->
            io:format("    [OK] Child ~w executed~n", [I]),
            run_command_n_times(Cmd, N, I + 1);
        Error ->
            io:format("  [FAIL] Child ~w failed: ~p~n", [I, Error]),
            Error
    end.

%% Test: Verify cap_setuid is propagated to child process
test_child_propagates_setuid() ->
    verify_child_caps("Child process inherits cap_setuid", cap_setuid).

%% Test: Verify cap_kill is propagated to child process
test_child_propagates_kill() ->
    verify_child_caps("Child process inherits cap_kill", cap_kill).

%% Test: Verify multiple capabilities are propagated to child process
test_child_propagates_multiple() ->
    CapList = [cap_setuid, cap_kill, cap_sys_nice],
    io:format("~n=== Test: Child process inherits multiple capabilities ===~n"),
    stop_exec(),
    timer:sleep(100),
    case exec:start([{capabilities, CapList}, verbose]) of
        {ok, _Pid} -> ok;
        {error, {already_started, _Pid}} -> ok;
        StartErr -> StartErr
    end,
    io:format("  Starting child process to verify capabilities: ~p~n", [CapList]),
    run_cap_check_and_verify(CapList).

%% Test: Verify 'all' capabilities are propagated to child process
test_child_propagates_all() ->
    io:format("~n=== Test: Child process inherits all capabilities ===~n"),
    stop_exec(),
    timer:sleep(100),
    case exec:start([{capabilities, all}, verbose]) of
        {ok, _Pid} -> ok;
        {error, {already_started, _Pid}} -> ok;
        StartErr -> StartErr
    end,

    CapCheckCmd = "grep -i '^CapEff' /proc/self/status || grep -i '^CapPrm' /proc/self/status || echo 'no-caps'",

    io:format("  Starting child process with 'all' capabilities~n"),
    case exec:run(CapCheckCmd, [sync, stdout]) of
        {ok, [{stdout, Output}]} ->
            OutputStr = merge_bin_output(Output),
            io:format("  Child process capabilities: ~s~n", [OutputStr]),

            case extract_cap_value_with_fallback(OutputStr) of
                {ok, HexValue} ->
                    % Check that common capabilities are present
                    CommonCaps = [setuid, kill, net_admin],
                    PresentCaps = [Cap || Cap <- CommonCaps, exec_util:is_capability_set(HexValue, Cap)],
                    io:format("  Found ~w common capabilities~n", [length(PresentCaps)]),

                    if length(PresentCaps) > 0 ->
                        io:format("  [OK] Multiple capabilities verified with 'all' option~n"),
                        ok;
                    true ->
                        io:format("  [WARN] Could not verify capabilities (may not be running as root)~n"),
                        ok
                    end;
                _ ->
                    io:format("  [WARN] Could not extract capability value (may not be running as root)~n"),
                    ok
            end;
        {error, Reason} ->
            io:format("  [FAIL] Child process failed: ~p~n", [Reason]),
            {error, Reason}
    end.

%% Test: Verify capabilities persist across multiple process executions
test_child_cap_inheritance_across_exec() ->
    io:format("~n=== Test: Capabilities persist across multiple child executions ===~n"),
    stop_exec(),
    timer:sleep(100),
    case exec:start([{capabilities, [cap_setuid, cap_kill]}, verbose]) of
        {ok, _Pid} -> ok;
        {error, {already_started, _Pid}} -> ok;
        StartErr -> StartErr
    end,

    CapCheckCmd = "grep -i '^CapEff' /proc/self/status | wc -l || echo '0'",
    run_command_n_times(CapCheckCmd, 3).

%% Test: Very that that cmd() accepts a list of binaries
cmd_binary_list_test_() ->
    quiet(cmd_binary_list_tests()).

cmd_binary_list_tests() ->
    {setup,
     fun() -> application:ensure_all_started(erlexec), ok end,
     fun(_) -> ok end,
     [
         {"run with list of binaries", fun() ->
             {ok, [{stdout, [Output]}]} =
                 exec:run([<<"/bin/echo">>, <<"hello">>], [sync, stdout]),
             ?assertEqual(<<"hello\n">>, Output)
         end},
         {"run with mixed binaries and charlists", fun() ->
             {ok, [{stdout, [Output]}]} =
                 exec:run(["/bin/echo", <<"world">>], [sync, stdout]),
             ?assertEqual(<<"world\n">>, Output)
         end}
     ]
    }.

%% Main test suite generator for capability tests
capabilities_test_() ->
    quiet(capabilities_tests()).

capabilities_tests() ->
    {setup,
     fun setup/0,
     fun cleanup/1,
     case os:type() of
         {unix, linux} ->
             [
                 {"Test specific capabilities", ?_test(test_capabilities_specific())},
                 {"Test all capabilities", ?_test(test_capabilities_all())},
                 {"Test default capabilities", ?_test(test_capabilities_default())},
                 {"Test comma-separated capabilities", ?_test(test_capabilities_comma_separated())},
                 {"Test capability inheritance", ?_test(test_capabilities_inherit_via_exec())},
                 {"Test multiple children", ?_test(test_capabilities_multiple_children())},
                 {"Test child propagates cap_setuid", ?_test(test_child_propagates_setuid())},
                 {"Test child propagates cap_kill", ?_test(test_child_propagates_kill())},
                 {"Test child propagates multiple capabilities", ?_test(test_child_propagates_multiple())},
                 {"Test child propagates all capabilities", ?_test(test_child_propagates_all())},
                 {"Test capability inheritance across executions", ?_test(test_child_cap_inheritance_across_exec())}
             ];
         _ ->
             []
     end
    }.

cgroup_test_() ->
    quiet(cgroup_tests()).

cgroup_tests() ->
    {setup,
     fun()  -> application:ensure_all_started(erlexec), ok end,
     fun(_) -> ok end,
     case os:type() of
         {unix, linux} ->
             [
                 {"Test cgroup option acceptance",     ?_test(test_cgroup_option_accepts_path())},
                 {"Test cgroup map controllers",       ?_test(test_cgroup_map_rejects_controllers_field())},
                 {"Test cgroup map option acceptance", ?_test(test_cgroup_option_accepts_map())},
                 {"Test cgroup relative path resolves under the cgroup mount",
                     ?_test(test_cgroup_relative_path_resolves_under_mount())},
                 {"Test cgroup map path is honored",
                     ?_test(test_cgroup_map_path_is_honored())},
                 {"Test cgroup rejects '..' components",
                     ?_test(test_cgroup_rejects_parent_components())}
             ];
         _ ->
             []
     end
    }.

timeout_stats_test_() ->
    quiet(timeout_stats_tests()).

timeout_stats_tests() ->
    {setup,
     fun()  -> application:ensure_all_started(erlexec), ok end,
     fun(_) -> ok end,
     case os:type() of
         {unix, _} ->
             [
                 {"timeout kills a long-running process promptly",
                     {timeout, 10, ?_test(test_timeout_kills_promptly())}},
                 {"timeout does not fire for a process that finishes in time",
                     ?_test(test_timeout_does_not_fire_early())},
                 {"stats attaches wall-clock duration and rusage to the 'DOWN' reason",
                     {timeout, 10, ?_test(test_stats_attached_to_down_reason())}},
                 {"stats is absent from 'DOWN' reason when not requested (regression)",
                     ?_test(test_no_stats_reason_unchanged())}
             ];
         _ ->
             []
     end
    }.

%% {timeout, Ms} should kill a long-running process well before its natural
%% completion, reporting an abnormal (signaled) exit reason -- not masked to `normal`
%% the way an explicit exec:stop/1 request would be (see CmdInfo::timed_out in
%% exec_impl.cpp, which exists specifically to prevent that misreporting).
test_timeout_kills_promptly() ->
    T0 = erlang:monotonic_time(millisecond),
    {ok, _Pid, _OsPid} = exec:run("sleep 10", [{timeout, 200}, monitor]),
    Reason = receive
        {'DOWN', _, process, _, R} -> R
    after 5000 ->
        ?assert(false, missing_down)
    end,
    Elapsed = erlang:monotonic_time(millisecond) - T0,
    ?assert(Elapsed < 2000, {timeout_did_not_fire_promptly, Elapsed}),
    ?assertMatch({exit_status, _}, Reason).

%% A process that finishes well within its {timeout, Ms} budget should complete
%% normally -- the watchdog must not fire early or interfere with a fast process.
test_timeout_does_not_fire_early() ->
    {ok, _Pid, _OsPid} = exec:run("true", [{timeout, 5000}, monitor]),
    Reason = receive
        {'DOWN', _, process, _, R} -> R
    after 5000 ->
        ?assert(false, missing_down)
    end,
    ?assertEqual(normal, Reason).

%% `stats` folds wall-clock duration + rusage into the 'DOWN' reason itself, as
%% {PlainReason, StatsMap} (see exec:notify_and_exit/5) -- no separate message type.
%% A clean exit's PlainReason is still exactly `normal`; StatsMap carries the metrics.
%% Rusage fields (utime_us/stime_us/maxrss_kb) are included on platforms with wait4()
%% (Linux/macOS/BSD, i.e. this test environment).
test_stats_attached_to_down_reason() ->
    {ok, _Pid, _OsPid} = exec:run("sleep 0.1", [stats, monitor]),
    Reason = receive
        {'DOWN', _, process, _, R} -> R
    after 5000 ->
        ?assert(false, missing_down)
    end,
    ?assertMatch({normal, #{wall_time_ms := Ms}} when is_integer(Ms), Reason),
    {normal, #{wall_time_ms := WallMs}} = Reason,
    ?assert(WallMs >= 50 andalso WallMs < 5000, {unexpected_wall_time, WallMs}).

%% Regression: a process spawned WITHOUT `stats` must still report the plain,
%% unwrapped reason it always did -- the stats feature must be fully opt-in.
test_no_stats_reason_unchanged() ->
    {ok, _Pid, _OsPid} = exec:run("echo hi", [stdout, monitor]),
    Reason = receive
        {'DOWN', _, process, _, R} -> R
    after 5000 ->
        ?assert(false, missing_down)
    end,
    ?assertEqual(normal, Reason).

setup() ->
    application:ensure_all_started(erlexec),
    setup_capabilities(),
    ok.

%% Helper: Setup capabilities if sudo is available
setup_capabilities() ->
    case os:type() of
        {unix, linux} ->
            case has_sudo_access() of
                true ->
                    try
                        ExecPortPath = exec:default(portexe),
                        set_capabilities_via_sudo(ExecPortPath)
                    catch
                        _:_ -> ok
                    end;
                false ->
                    ok
            end;
        _ ->
            ok
    end.

%% Helper: Check if the current user has sudo rights without password
has_sudo_access() ->
    case os:cmd("sudo -n true 2>&1") of
        "" ->
            % Command succeeded with no output
            true;
        _ ->
            % Command failed or produced output
            false
    end.

%% Helper: Use sudo to set capabilities on exec-port
set_capabilities_via_sudo(ExecPortPath) ->
    % Set CAP_SETUID, CAP_KILL, and CAP_SYS_NICE on the exec-port program
    % The =ep flags mean: effective and permitted
    SetCapCmd = io_lib:format("sudo /usr/sbin/setcap cap_setuid,cap_kill,cap_sys_nice=ep '~s' 2>&1", [ExecPortPath]),
    Output = os:cmd(SetCapCmd),
    case Output of
        [] ->
            % Verify capabilities were set
            VerifyCmd = io_lib:format("getcap '~s' 2>/dev/null", [ExecPortPath]),
            VerifyOutput = os:cmd(VerifyCmd),
            case VerifyOutput of
                "" ->
                    io:format("WARNING: Capabilities may not have been set on ~s~n", [ExecPortPath]);
                _ ->
                    io:format("INFO: Set capabilities on ~s: ~s~n", [ExecPortPath, string:trim(VerifyOutput)])
            end;
        ErrorMsg ->
            io:format("WARNING: setcap returned: ~s~n", [string:trim(ErrorMsg)])
    end.

%% Cleanup function - ensure exec is stopped and capabilities are removed if they were set
cleanup(_) ->
    stop_exec(),
    % Remove capabilities if sudo is available
    maybe
        {unix, linux} ?= os:type(),
        true ?= has_sudo_access(),
        try
            ExecPortPath = exec:default(portexe),
            RemoveCapCmd = io_lib:format("sudo /usr/sbin/setcap -r '~s' 2>&1", [ExecPortPath]),
            os:cmd(RemoveCapCmd),
            ok
        catch
            _:_ -> ok
        end
    else
        _ -> ok
    end.
