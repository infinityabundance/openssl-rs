#!/bin/sh
set -eu
P=/work/forensics/authorities/prefix/openssl-3.6.4-production
gcc -O1 -Wall -Wextra \
    -I"$P/include" \
    /work/evidence/frc3/negd/probe.c \
    -L"$P/lib" -lcrypto -Wl,-rpath,"$P/lib" \
    -o /work/evidence/frc3/negd/probe
/work/evidence/frc3/negd/probe
