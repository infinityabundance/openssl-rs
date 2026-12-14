# CT re-execution at the public-only candidate (2026-12-13)

Run **49055469973** (head `b84e87da0`, tree `5819ad05b`) — **PASS WITH SKIP**.

Because the P-256 fused arm is now restricted to public operands, the fused CT
row drives the **verification** workload and is a selection proof, not a CT
taint. The secret-signing arm is the separate mandatory generic row.

| field | value |
|---|---|
| libcrypto | `ecc96ff17fbe767dbc80ef8e9be6329e89eb35e3dd46412d1e00e0f9f5faa8e8` |
| libssl | `f52a352879ae515452c528f7c7e87bdc1b62a2ed1f4db99f97e2efab0ec83a9a` |
| canary | `eccab67e9e8f3d03805af99ed360e09f0fbb11af0a305adb419c9704f596170a` |
| verdict | `PASS WITH SKIP` |
| skip | `p256-fused-mul` — `public_operands_only+instrument_cpu_lacks_bmi2_adx` (NOT measured, NOT a CT pass) |

Rows measured: `bn-modexp` PASS, `aes-gcm` PASS, `aes-gcm-portable` PASS,
ML-KEM 512/768/1024 PASS, `p256-fused-mul-generic` PASS; controls
`control-bn-cmpnaive` FIRED, `control-length-taint` PASS, `control-recomb`
SILENT, `control-canary-B` FIRED.

Scope is unchanged: one Linux x86-64 runner, one release profile, the listed
entry points only. This is **not** a whole-library constant-time proof, and the
fused arm is **not** measured under this instrument. A native CT entry for the
fused kernel becomes mandatory if it is ever extended to secret operands.

The earlier 13- and 16-row PASSes remain historical evidence at their own
identities; this is the first PASS at the public-only candidate.
