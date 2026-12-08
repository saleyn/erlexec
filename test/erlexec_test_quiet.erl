-module(erlexec_test_quiet).
-moduledoc """
Suppresses the OTP reports that the tests provoke on purpose.

Several suites kill the exec manager, a permanent worker of the erlexec
application. The supervisor then logs a SUPERVISOR REPORT for each restart, and
the application controller logs a NOTICE REPORT when it stops. Those reports are
noise in the test output. Call on/0 when a fixture starts and off/0 when it
ends. Plain error messages from the tests are not affected.

Some tests kill the exec-port, which generates an ERROR REPORT with reason
{exit_status, _}. That report is also suppressed as well as the application
controller report for the exit of erlexec due to the supervisor giving up on
restarts.
""".

-export([on/0, off/0]).

-define(FILTER_ID, erlexec_test_quiet).

-spec on() -> ok | {error,term()}.
on() ->
  logger:add_primary_filter(?FILTER_ID, {fun filter/2, []}).

-spec off() -> ok | {error,term()}.
off() ->
  logger:remove_primary_filter(?FILTER_ID).

filter(#{level := info, msg := {report, _}}, _) ->
  stop;
filter(#{meta := #{domain := [otp, sasl]}}, _) ->
  stop;
%% A test kills the port of the exec manager with SIGKILL, so gen_server logs an
%% ERROR REPORT with reason {exit_status, _}. Only that reason is dropped.
filter(#{msg := {report, #{label  := {gen_server, terminate},
                           name   := exec,
                           reason := {exit_status, 137}}}}, _) ->
  stop;
%% The application controller logs the exit of erlexec at notice level, domain [otp],
%% when the supervisor gives up on restarts. Only the erlexec report is dropped.
filter(#{msg := {report, #{label  := {application_controller, exit},
                           report := [{application, erlexec} | _]}}}, _) ->
  stop;
filter(_, _) ->
  ignore.
