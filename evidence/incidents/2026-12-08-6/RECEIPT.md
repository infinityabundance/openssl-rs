# Memory incident 2026-12-08-6

## What happened

While re-emitting A16 at S = `6ec302378594cbe44c01c9986ca9df528a5a93b7`, the first
driver invocation used `--snapshot-base /tmp/...`. `/tmp` is tmpfs on this host, so
the ~3.8 GB snapshot checkout was charged to the court cgroup as shmem. The scope
was killed by the kernel at 3.8 s during `git worktree add` (git core-dumped).
No evidence was written; the driver's `finally` path removed the worktree.

## Observed quantities

| quantity | value |
|---|---|
| command | `freeze_all.py --reemit --identity 6ec302378… --only A16 --snapshot-base /tmp/…` |
| `available` before | NOT_RECORDED |
| cap | 4 GiB (`MemoryMax=4G`, `MemorySwapMax=0`) |
| cgroup `memory.peak` | ~4 GiB (cap reached; `max 6230`, `oom` / `oom_kill` recorded) |
| observed process peak | NOT_RECORDED (killed inside `git worktree add`) |
| OOM evidence | scope OOM kill at 3.8 s; git core dump |
| what was lost | the snapshot worktree only; no evidence bytes installed |
| reduced unit | same generator, disk-backed `--snapshot-base /var/tmp/...`, same 4 GiB cap |
| modules subsequently run | the A16 producer twice and the named verification modules (see `forensics/A16-REEMISSION-MEMORY-2026-12-08.md`) |

## Discipline applied

- The cause was the tmpfs location, not the workload: the memory-consuming unit was
  removed (disk-backed snapshot) rather than the cap raised.
- The command was not retried at a larger cap.
- The successful disk-backed run peaked at 4 GiB cgroup including a 3.8 GB checkout
  on disk and a producer child `VmHWM` of 757,584 KiB; the *evidence* workload itself
  is now measured at 353.6 MiB (full suite) and 266 MiB (in-process) at a 2 GiB cap.
