# Incident — closure memory blow-up — 2026-12-11

Run `48775243946` at `a41668e5e` **FAILED**. The candidate built, OpenSSH
built, and the run then died in `build_summary` before a receipt was written.
This is a record of a regression introduced by a performance change, and of the
property that change broke. The fix is `8e70e18d1`; this document does not
claim the closing run has happened.

## What happened

| | |
|---|---|
| run | `48775243946` |
| head | `a41668e5e` |
| stage reached | candidate built, OpenSSH built, then `build_summary` |
| failure | `MemoryError` raised at `work.append((caller, callee, live, has_deps))` |
| traceback line | `forensics/tools/consumer_closure.py:1387` at `a41668e5e` |
| receipt | none written |
| fail-closed upload check | `exited 1 without writing court/closure/openssh-closure.json` |

The upload check firing is the intended behaviour: the producer did not write
`court/closure/openssh-closure.json`, and the consumer refused to treat an
absent receipt as a result. It is not a second defect.

The process aborted against its ~9.5 GiB `RLIMIT_DATA`; Python reports a failed
allocation as `MemoryError`. That is a **data-limit** abort, not by itself a
cgroup OOM kill, and the two mechanisms are recorded separately.

## The failed expression

At `a41668e5e`, the resolver's first pass built a list of per-call tuples:

```python
live.append((k, vals))
if live:
    work.append((caller, callee, live, has_deps))
```

Each entry held the caller, the callee, the materialised live-argument list and
a flag. For the full OpenSSH family this grew until the next allocation failed.

## Why the slice measurement did not catch it

The optimisation `08158fc24` replaced a streamed sweep with exactly this
per-call tuple list. It was validated on a **6,000-function slice**: wall time
improved, the fixpoint matched, and the record identity was unchanged. On that
slice the tuple list stayed well below the ~9.5 GiB data limit, so the
measurement could not observe the unbounded accumulation.

The accumulation is the one `release_call_log` (`72daca73d`) exists to prevent.
The slice established *speed and identity*, not the memory bound of the full
workload, and the change was not re-measured at that bound.

## The fix (`8e70e18d1`)

`build_summary` keeps **one integer index per dependency-carrying call**
(`dep_idx`) instead of the per-call tuple. Calls stream out of `self.calls` as
before, and the live values are recomputed when a call is processed:

```python
if has_deps:
    dep_idx.append(i)
...
for i in dep_idx:
    caller, callee, args, _call_site = self.calls[i]
    ...
```

Both the first-pass and the re-resolve branches use this form. Retained state is
now O(number of dependency-carrying calls) in integers, released when
`build_summary` returns, rather than O(all calls) in tuples holding argument
lists. The commit reports 78 discipline tests passing.

The 143 → 20 and 20 → 11 closure results were produced under the streamed
property. Restoring that property at `8e70e18d1` makes a new run possible; it
does not, on its own, reproduce those results at this head.

## Lesson

**A performance change to a memory-bounded producer must be validated for peak
memory, not only for wall time and record identity.** A representative slice
proves neither the memory bound nor the absence of accumulation: the slice must
be large enough to approach the enforced limit, or the change must be measured
under the full workload at the real cap and the observed peak recorded.

A related invariant: any state retained across a resolver round must be bounded
by a declared quantity (dependency-carrying calls), and `release_call_log`'s
guarantee must be preserved by name in reviews of `build_summary` — a tuple that
carries a materialised argument list is the regression, however fast it is.
