# Incident 2026-12-04-1 — global host OOM, editor killed

**Class:** global OOM (kernel `oom-killer`, `CONSTRAINT_NONE`), not a cgroup OOM.
**Time:** 2026-12-04 17:15:22 (kernel log). Receipt written 2026-12-04T23:32Z.
**Disposition:** STOP-WORK on builds for this thread.

## Evidence

```
Dec 04 17:15:22 tvastr kernel: kswapd0 invoked oom-killer: gfp_mask=0xcc0(GFP_KERNEL), order=0, oom_score_adj=0
Dec 04 17:15:22 tvastr kernel: oom-kill:constraint=CONSTRAINT_NONE,...,global_oom,
  task_memcg=/user.slice/.../app-dev.zed.Zed@...service,task=zed-editor,pid=3045475,uid=1000
Dec 04 17:15:22 tvastr kernel: Out of memory: Killed process 3045475 (zed-editor)
  total-vm:223769700kB, anon-rss:22777156kB, file-rss:988kB, pgtables:117712kB, oom_score_adj:200
Dec 04 17:15:25 tvastr kernel: oom_reaper: reaped process 3045475 (zed-editor)
```

Victim: the editor, **22.7 GB anonymous RSS** and a 223 GB virtual size.
Not the court: every running court reports `oom 0 / oom_kill 0`
(`/sys/fs/cgroup/memory.events`), with `max` high-water hits of
`2780`, `29728`, `0`, `0`, `37379` and no kills.

State at the time of writing: `available` 34 GiB, swap 42 GiB free
(recovered after the kill); a fresh editor process is running at 3.5 GB.

## What the session was doing

Continuous court work at **8–9 GiB available**: candidate builds, packaging,
two consumer rebuilds, and repeated 4 GiB-cap court builds. At that headroom
the court's declared peak (4.0 GiB) was **not below half of available** — the
§24.4 reuse clause requires *below* — so the margin between the court, the
editor and swap was effectively zero.

## Violations to record

1. **The reuse clause was applied past its condition.** Reusing a 4 GiB court
   at 8–9 GiB available leaves under 5 GiB of host reserve. That is not
   headroom; it is the same condition that produced this incident.
2. **Repeated builds at a shrinking margin.** Each dispatch was individually
   justified by the derived cap; the sequence was not. Available fell across
   the session while the work continued.
3. `free -g` was checked per unit, but the **per-process** holder was never
   re-measured after the session-start diagnostic. It grew to 22.7 GB.

## What was lost

The editor process and its unsaved state at the time of the kill. No
repository work was lost: every unit up to `d306a73fa` was committed and
pushed before the kill, and the working tree was clean.

## Reduced unit that replaces it

- **No further builds in this thread.** Remaining work is source reading,
  records and ledger only.
- If a build is needed: a **2 GiB-cap** court, at `available >= 14 GiB`, with
  the reuse clause read as *declared peak < 1 GiB*, not *< half*.
- Pre-command diagnostics per command class, not once per session:
  `free -g`, `ps -eo rss,comm --sort=-rss | head -3`, and the cgroup
  `memory.events` of any court being reused.

## Units actually run before the incident

`fmt`, `clippy`, `cargo test --lib` (2780–2800 depending on commit), the
ct release gate, `cargo package` and `cargo publish`, the curl and OpenSSH
consumer rebuilds, and the `split_owner_deps.py` derivations. All are
recorded in their commits; none is invalidated by this incident, but none
ran with adequate reserve.

## Claim discipline

The test results obtained in this window are unaffected as *test results* —
the runs completed and reported. The **resource discipline** under which they
ran was inadequate and is not a pass. The corrective rule is above.

## Editor cap applied, and why 12 GiB was not viable

The direct fix was to cap the editor rather than shrink the courts. Measured
before touching it:

```
unit:    app-dev.zed.Zed@9ca1a3fb...service   (MemoryMax=infinity)
cgroup:  memory.current 12,879,024,128 B
         memory.stat    anon 11,286,413,312 B   file 890,433,536 B
process: zed-editor RSS 9,145,656 KiB
```

`MemoryMax=12G` was applied and immediately shown to sit **at or below the
editor's live working set** — anon was already 11.3 GiB, so the cap would
have killed the editor within minutes, reproducing the incident by another
route. It was raised to `MemoryMax=20G` in the same minute, leaving about
8 GiB of headroom above the observed working set while still bounding the
runaway that reached 22.7 GB.

Two facts worth keeping:

* A freshly started editor reached 11.3 GiB of anonymous memory quickly, so
  the growth is not a slow leak over a long session — it happens early.
* Any cap below roughly 16 GiB is not a remedy here, it is a deadline.

Command used (reversible; `MemoryMax=infinity` restores the old behaviour):

```
systemctl --user set-property app-dev.zed.Zed@<id>.service MemoryMax=20G
```
