# Incident 2026-12-05-2 — the editor was OOM-killed

Recorded under `AGENTS.md` §24. The previous incident in this series is
`evidence/incidents/2026-12-04-1/`.

## What happened

The `zed-editor` process was killed by the kernel's memory killer. The
cgroup reports it directly:

```
$ systemctl --user show app-dev.zed.Zed@9ca1a3fb…service -p Result
Result=oom-kill
```

`dmesg` is not readable in this environment, so the kernel message itself
could not be retained. The unit `Result=oom-kill` is the authoritative
record.

## Measured state immediately before

| quantity | value |
|---|---|
| host `available` | **13 GiB** |
| swap used | **45 / 45 GiB** (exhausted) |
| editor `MemoryCurrent` | **21,220,495,360 B ≈ 19.8 GiB** |
| editor `MemoryMax` | 21,474,836,480 B (20 GiB) — **at the cap** |
| editor `MemorySwapCurrent` | **39,905,832,960 B ≈ 37.2 GiB** |
| editor `MemorySwapMax` | **infinity** |

## Cause

The editor was held at its 20 GiB RAM cap *and* allowed unbounded swap. It
had already pushed 37.2 GiB into swap, and the host's 45 GiB of swap was
full. With no page-out capacity left, the next allocation failed and the
kernel chose the largest cgroup — the editor — as the victim.

`MemoryMax` limits RAM only. It is not a bound on total cgroup memory
unless `MemorySwapMax` is also set, so the cap that was believed to be
protecting the host was protecting only half of it. This is the
corrective the reviewer identified, and the measurement confirms it.

My contribution: the preceding turns ran test suites and builds at
**13–14 GiB available** with swap already full. Each was individually
admissible under §24.4 (`cap = min(4g, available − 8g) = 4g`; declared
4 GiB peak below half of available), but the sequence left no headroom
for the editor, and the final failure landed on it. The rule was followed
per command and was still insufficient per session — the same shape as
the 2026-12-04 incident.

## Loss

- The editor process and any unsaved editor state.
- **No committed work**: every change was pushed before the kill; `staging`
  was at `870053b0f` and the OOM did not touch the repository.
- No court reported an OOM (`oom 0`, `oom_kill 0` throughout): the kill was
  global, outside any court cgroup.

## Corrective action, applied

A new editor unit came up **with both limits infinite**
(`MemoryMax=infinity`, `MemorySwapMax=infinity`) — the cap was lost on
restart. Both were re-applied while the process was small
(`MemoryCurrent` 5.0 GiB, `MemorySwapCurrent` 116 MiB), so no mass
swap-in was forced:

```
systemctl --user set-property app-dev.zed.Zed@1ced70e6…service \
    MemoryMax=20G MemorySwapMax=4G
```

Verified after:

```
MemoryMax=21474836480   (20 GiB)
MemorySwapMax=4294967296 (4 GiB)
MemoryCurrent=5322326016     (5.0 GiB)
MemorySwapCurrent=121462784  (116 MiB)
```

A cgroup OOM is now preferable to a host OOM: the editor is contained, and
the host — and every court — survives.

**The cap must be re-applied after every editor restart.** It is not
persistent. A restart is exactly when it had silently disappeared.

### Made persistent (2026-12-06)

A template drop-in now carries the limits, so every instance inherits
them at start:

```
~/.config/systemd/user/app-dev.zed.Zed@.service.d/limits.conf
[Service]
MemoryMax=20G
MemorySwapMax=8G
```

`MemorySwapMax` is **8G, not 4G**. When the drop-in was first verified the
running editor already held 3.75 GiB of swap, so a 4 GiB allowance was a
few hundred megabytes from containing-killing it. 8 GiB still bounds the
editor at 28 GiB total against a 45 GiB host, leaving 17 GiB for the
courts and everything else, without making the cap the next outage.

Verified after `daemon-reload`: the failed instance's `systemctl show`
now reports the drop-in values (20 GiB / 8 GiB), and the running instance
reports the same after a live `set-property`.

## Reduced unit of work

Until the host is measured healthy again:

- no build, no full test discovery, no benchmark, no new court, and no
  concurrent heavy command (§24.2);
- a heavy command may start only when `available >= 20 GiB`, because the
  4 GiB court plus the editor's 24 GiB ceiling must both fit;
- one command at a time, `CARGO_BUILD_JOBS<=4`, `--test-threads<=4`,
  `CARGO_PROFILE_TEST_DEBUG=0`.

## State after recovery

Measured after the kill, before any heavy command:

| quantity | value |
|---|---|
| host `available` | 36 GiB |
| swap used | 8 / 45 GiB |

No build was run to obtain that. The module list reported to §24.3 for
this period is empty: nothing heavy ran after the incident.

## Claim discipline

This receipt is not a pass for anything. It records a failure, the
measurement that explains it, the corrective that was applied, and the
reduced unit that replaces the previous one.
