#!/bin/sh
set -eu
P=/work/forensics/authorities/prefix/openssl-3.6.4-production
gcc -O1 -Wall -Wextra \
    -I"$P/include" \
    /work/court/frc4/fivelimb/probe.c \
    -L"$P/lib" -lcrypto -Wl,-rpath,"$P/lib" \
    -o /work/court/frc4/fivelimb/probe
/work/court/frc4/fivelimb/probe
