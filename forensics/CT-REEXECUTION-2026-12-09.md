# CT re-execution attempt against retained 0.0.65 assets — 2026-12-09

Single verification subagent. Branch `staging`, HEAD `8ce8ea1e4`. No commit/push, no Rust build, no court, no gate measurement. Python / `sha256sum` / `docker` CLI only.

## A. libcrypto identity and libssl handling

| quantity | observed now | recorded by run `2029c25a6ad2fc85` | match |
|---|---|---|---|
| `libcrypto` sha256 | `147b7b72276c308523ae693d1ddedd58c3fbf427889db03f65a3500c76e497b4` | same | **byte-identical** |
| `libcrypto` size | 17,358,200 B | 17,358,200 B | yes |
| `libssl` sha256 | `3dbc6e457d6ec10fde8e097f871583522a89543e91d864ef27191d1b2b74211a` | `0b1f22b8728c232fff0a27b0dd15a4256946e3032692daa139613c42ee893ee1` | **differs** |

`sha256sum -c SHA256SUMS` in `/var/tmp/ossl-release-0.0.65`: all three files `OK`, rc 0. The retained libcrypto is exactly the DSO run `2029c25a` recorded.

**Is libssl required?** The CLI makes `--libssl`/`--libssl-sha256` mandatory (`ct_release_gate.py:4999-5002`): the path must exist and hash to the supplied digest, and it is bound into the run identity. It is **not exercised**: `forensics/ct-release-gate/RECEIPT.md:42-45` states "`libssl` is an identity input only: none of the four entry points loads it, and the gate does not exercise TLS"; drivers link only `-l:libcrypto.so.3` (`compile_driver`), `check_link` validates only `libcrypto`, and the harness C sources contain no `SSL_` symbol. The gate does **not** require the original `0b1f22b8…`; it requires the supplied libssl to match its supplied digest. The split libssl `3dbc6e45…` is thus an acceptable, *recorded* substitute — not a silent one, because it changes the run identity.

## B. Gate attempt and exact refusal

Command (documented interface; argv bound to the original build):

```
python3 forensics/tools/ct_release_gate.py \
  --libcrypto /var/tmp/ossl-release-0.0.65/libcrypto-147b7b72….so.3 \
  --libcrypto-sha256 147b7b72…e497b4 \
  --libssl    /var/tmp/ossl-release-0.0.65/libssl-3dbc6e45….so.3 \
  --libssl-sha256 3dbc6e45…b74211a \
  --canary-dso court/tmp/pfp31/canary-memory.so \
  --canary-sha256 9905dc99…2e8b86 \
  --source-commit a86024f45… --src-fingerprint 68897a0d…
```

Observed: `REFUSED RG_CT_NOT_IN_COURT run this gate inside the court …`, **rc 2**, `real 0.073s`; `check_tools()` fires before any digest/identity work. Blockers, each observed:

1. **No court reachable.** `/.dockerenv` absent. `bash docker/openssl-rs-court.sh status` → `permission denied … /var/run/docker.sock`, rc 1. Socket is `root:docker 0660`; uid 1000 is not in `docker`; `sudo -n` needs a password. The launcher is also mode 644 (not executable) — infra note.
2. **No valgrind on the host.** `which valgrind` empty; the gate would refuse `RG_CT_VALGRIND_MISSING`. It exists only in `openssl-rs-court-tools:1`.
3. **Canary DSO absent.** The required `9905dc99…` DSO is not on disk: the recorded path `court/ctgate-dc301132/canary-b/distribution/libcrypto.so.3` does not exist; `find / -xdev` and a hash sweep of `/var/tmp` + `court/tmp` `.so` files found nothing. Rebuilding it needs `…/PFP-31/build_canary.sh`, i.e. a Rust build inside a court — forbidden here and unavailable.
4. **No libcrypto-only mode.** `--libcrypto`, `--libssl`, `--canary-dso` are all `required=True`; there is no libcrypto-only switch.

Identity preconditions, verified independently and all matching: gate sha256 `b629054b…`, witness table `e5d64709…` (839 witnesses; 39 keyed to `147b7b72…`), `src_fingerprint` `68897a0d…`, RSA fixture `e21dc604…`. Recomputing the identity with the **original** libssl digest reproduces `2029c25a6ad2fc85` exactly; with the split libssl it would be `f8763c239964152b` (computed, **not executed**).

## C. Cap / resources

`free -g` before: `available` 21 GiB. The 8 GiB hard cap is admissible (`8 + 12 = 20 ≤ 21`). No heavy command ran; the refusal took 0.073 s at negligible RSS, so **no peak was measurable** and none is reported as a measurement. Nothing was retried; no cap was raised.

## D. Status

**Unchanged.** No executed-now CT claim exists. The 13 recorded cases (`bn-modexp`; `rsa-crt{,-exp,-primes,-dec,-blind,-dec-blind}`; `rsa-noncrt{,-blind}`; `ecdsa-sign`; `mlkem-decap-{512,768,1024}`) remain the 2026-12-06 record at `2029c25a6ad2fc85` and were **not** re-executed. `REL-01` is not moved; the 0.0.65 monolithic claim stays `NOT_RECONSTRUCTIBLE_AT_HEAD`. Byte-identical retention makes a genuine re-measurement possible once a court exists, but possibility is not evidence.

## E. Residual / next step

To execute (only in a court with `openssl-rs-court-tools:1`): rebuild canary `9905dc99…` (Rust, §6.1 admission), copy the two release DSOs inside the bind-mounted checkout (they currently sit in `/var/tmp`, outside `/work`), then run the command above. Expect identity `f8763c239964152b` (split libssl `3dbc6e45…`); record that libssl difference beside any result. Claim `PASS 13/13` only if all 13 rows and the five controls (`cmpcmp` PASS, `cmpnaive` FIRED, `length-taint` PASS, `recomb` SILENT, `canary-B` FIRED) are observed in that run.

## NOT_RUN

CT gate measurement; valgrind; canary rebuild; any Rust build / `fmt` / `clippy` / test; court creation; re-execution of `2029c25a`; any commit or push.
