# Tasks

## 1. Shard infrastructure

- [ ] 1.1 Parameterise the `exec` gen_server by shard name, keeping `exec` as shard 0
- [ ] 1.2 Read the shard count from the application environment, default 1
- [ ] 1.3 Start N shard children from the application supervisor
- [ ] 1.4 Eunit tests: default N = 1 behaves as before

## 2. Routing and tracking

- [ ] 2.1 Select the shard in the client API with `erlang:phash2(self(), N)`
- [ ] 2.2 Store the shard identity in each `exec_mon` entry
- [ ] 2.3 Send kill, stop, send, and group-exit operations to the owning shard
- [ ] 2.4 Eunit tests: same caller uses the same shard, cross-shard kill and stop work

## 3. Failure isolation

- [ ] 3.1 Confirm a crashed shard only loses commands on that shard
- [ ] 3.2 Eunit tests: kill one shard's port, the other shards keep running

## 4. Measurement

- [ ] 4.1 Write a concurrent benchmark for N = 1, 2, 4, 8
- [ ] 4.2 Profile each N with `valgrind --tool=callgrind`
- [ ] 4.3 Record the results and decide whether the default changes
