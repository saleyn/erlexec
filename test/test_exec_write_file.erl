-module(test_exec_write_file).
-moduledoc """
Tests for exec:write_file/2, which appends data to a file through the port.
""".

-include_lib("eunit/include/eunit.hrl").

write_file_test_() ->
    {setup,
     fun() -> application:ensure_all_started(erlexec), ok end,
     fun(_) -> ok end,
     [
         {"write_file recreates a file deleted between writes",
          ?_test(test_write_file_recreates_deleted_file())},
         {"write_file appends to an existing file",
          ?_test(test_write_file_appends())},
         {"write_file returns an error when the file cannot be written",
          ?_test(test_write_file_reports_error())}
     ]}.

tmp_dir() ->
    Dir = filename:join("/tmp", "erlexec_write_file_" ++
        integer_to_list(erlang:unique_integer([positive]))),
    ok = file:make_dir(Dir),
    Dir.

%% Regression: the port cached an open fd per path until it exited. After the file was
%% deleted, the next write went to the unlinked inode, and the new file never got data.
test_write_file_recreates_deleted_file() ->
    Dir = tmp_dir(),
    File = filename:join(Dir, "out.txt"),
    try
        ok = exec:write_file(File, <<"first\n">>),
        ok = file:delete(File),
        ok = exec:write_file(File, <<"second\n">>),
        ?assertEqual({ok, <<"second\n">>}, file:read_file(File))
    after
        _ = file:del_dir_r(Dir)
    end.

test_write_file_appends() ->
    Dir = tmp_dir(),
    File = filename:join(Dir, "out.txt"),
    try
        ok = exec:write_file(File, <<"a\n">>),
        ok = exec:write_file(File, <<"b\n">>),
        ?assertEqual({ok, <<"a\nb\n">>}, file:read_file(File))
    after
        _ = file:del_dir_r(Dir)
    end.

%% write_file/2 must reply after the write, and report a failed write as an error.
test_write_file_reports_error() ->
    Dir = tmp_dir(),
    try
        File = filename:join([Dir, "missing_dir", "out.txt"]),
        ?assertMatch({error, _}, exec:write_file(File, <<"x">>))
    after
        _ = file:del_dir_r(Dir)
    end.
