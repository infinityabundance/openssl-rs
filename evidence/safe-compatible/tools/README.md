# tools — call-witness shim

`sc_trace.c` is an `LD_PRELOAD` logging shim used only to produce the OpenSSH
execution witness in `../openssh/dynamic-reachability.md`. It is instrumentation:
it reimplements no crypto, is not linked into any candidate artefact, and is not
part of the crate.

Build (inside the court):

```sh
gcc -shared -fPIC -O2 -o /court/safecompat/libsc_trace.so \
    /work/evidence/safe-compatible/tools/sc_trace.c -ldl
```

Run (one process, e.g. a consumer-direct signing path):

```sh
LD_PRELOAD=/court/safecompat/libsc_trace.so ssh-keygen -Y sign -f key -n file msg
```

Each wrapper prints `SCALL <name> from=<caller module>` (resolved with `dladdr`
on `__builtin_return_address(0)`) and forwards to `dlsym(RTLD_NEXT, <name>)`.
The caller-module attribute is essential: `LD_PRELOAD` interposes both
consumer PLT calls and libcrypto-internal PLT calls, so `from=consumer:*` is a
consumer-direct call and `from=lib:libcrypto.so.3` is an in-process call inside
the frozen DSO. Build sha256 of the version used:
`57acc707692075002d2a627c75bd596f79a7ae57d48378865da4e1051c3244c5`.

Do not preload it into `sshd`: doing so changes server behaviour (observed
22 pass / 9 fail in a discarded run). Preload only the client for kex traces.
