/*
 * mmapshift.c — a no-op preload used by the portability control.
 *
 * Preloading the resulting shared object moves the candidate DSO's load base
 * while leaving the measured code path unchanged.  It has no constructors and
 * no intercepted symbols, so it only exercises the fact that a witness is
 * stored as a load-image-relative offset, not a runtime address.
 *
 * Build:
 *   cc -shared -fPIC -O0 -o libmmapshift.so mmapshift.c
 * Run the gate with:
 *   CT_GATE_LD_PRELOAD=<abs path>/libmmapshift.so
 */
int openssl_rs_ctgate_mmapshift_marker(void) { return 0; }
