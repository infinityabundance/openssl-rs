#!/usr/bin/perl
# Stream-filter a Lackey --trace-mem=yes log down to the signing region.
#
# The region is the harness's bench loop: five ECDSA_do_sign_ex calls (the
# validation call before the loop is excluded) bracketed by the matching
# ECDSA_SIG_free calls.  It is located *positionally* in the trace, not with
# client-request markers (Lackey has none), by counting calls into the two
# exported symbols from outside the subject DSO and ending on the return into
# the harness after the sixth (last) ECDSA_SIG_free.
#
# Usage: lackey_region.pl SIGN_OFF FREE_OFF TEXT_LO TEXT_HI < log > region
#   offsets/ranges are object-relative hex (no 0x) from the subject DSO.
#
# Output lines:
#   P subject=<hex> harness=<hex>   load bases, from valgrind's svma/avma
#   M <off>                         one DSO instruction executed in the region
#   A <iaddr> <L|S> <daddr> <size>  one data access performed in the region
#   Z sign_entries=.. free_entries=.. instr_total=.. dso_instr=.. done=..
use strict;
use warnings;

my ($sign_off, $free_off, $text_lo, $text_hi) = map { hex($_) } @ARGV;
die "need 4 args\n" unless defined $text_hi;

my ($base, $hbase) = (-1, -1);
my ($want, $prev_in) = (0, 0);
my ($sign_n, $free_n, $active, $pending) = (0, 0, 0, 0);
my ($n_instr, $n_dso, $last_i) = (0, 0, 0);

while (my $l = <STDIN>) {
    if ($l =~ m{Reading syms from (\S+)\s*$}) {
        my $p = $1;
        $want = ($p =~ m{libcrypto\.so\.3$}) ? 1
              : ($p =~ m{/mrt_sign$})     ? 2
              : 0;
        next;
    }
    if ($want) {
        if ($l =~ /^--\d+--\s+svma (0x[0-9a-f]+), avma (0x[0-9a-f]+)/) {
            my $b = hex($2) - hex($1);
            if ($want == 1) {
                $base = $b;
                printf "P subject=%x\n", $b;
            } else {
                $hbase = $b;
                printf "P harness=%x\n", $b;
            }
            $want = 0;
            next;
        }
        next if $l =~ /^--\d+--/;
        $want = 0;
    }

    if ($l =~ /^I\s+([0-9a-f]+),(\d+)/) {
        my $a = hex($1);
        $last_i = $a;
        my $in = ($base >= 0 && $a >= $base + $text_lo && $a < $base + $text_hi) ? 1 : 0;
        if ($in) {
            my $off = $a - $base;
            if (!$prev_in && $off == $sign_off) { $sign_n++; $active = 1 if $sign_n == 2; }
            if (!$prev_in && $off == $free_off) {
                $free_n++;
                $pending = 1 if $free_n == 6;
            }
            if ($active) { $n_dso++; print "M $off\n"; }
        } elsif ($pending && $active && $hbase >= 0
                 && $a >= $hbase && $a < $hbase + 0x100000) {
            $active = 0;   # back in the harness after the last free
        }
        $prev_in = $in;
        $n_instr++ if $active;
        next;
    }

    if ($active && $l =~ /^\s([LS])\s+([0-9a-f]+),(\d+)/) {
        printf "A %x %s %s %s\n", $last_i, $1, $2, $3;
    }
}
printf "Z sign_entries=%d free_entries=%d instr_total=%d dso_instr=%d active=%d\n",
    $sign_n, $free_n, $n_instr, $n_dso, $active;
