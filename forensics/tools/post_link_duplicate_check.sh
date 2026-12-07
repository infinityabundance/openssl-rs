#!/bin/sh
# post_link_duplicate_check — fail-closed duplicate-definition detection at the
# point where a libssl DSO is produced.
#
# Why this exists
# ---------------
# The libssl link recipes still carry `-Wl,--allow-multiple-definition`, which
# lets the linker accept a duplicate definition silently (see
# docs/TODO-LEDGER.md, SPLIT-LINK-NO-MULTIPLE-DEFINITION). The flag cannot be
# removed without a link, so detection is placed on the artifact that was just
# linked, before any receipt or downstream measurement binds to it. The `nm`
# logic lives in split_artifact_check.py; this file only maps that tool's exit
# status to the build.
#
# Usage — source this file, then call:
#
#   post_link_duplicate_check <libssl.so.3> <paired-libcrypto.so.3> \
#       <split|monolithic> <path-to-split_artifact_check.py>
#
#   split        a duplicate definition is a failure (expect 0)
#   monolithic   duplicates are expected because libssl is linked from the same
#                whole archive as libcrypto; the count is reported and the check
#                fails only when it grows beyond the recorded baseline.
#
# Exit status: 0 pass; 1 failure; 2 the check could not run (tool, artifact or
# `nm` absent, no `.symtab`, unreadable authority list). The inability case
# prints `NOT_RUN` and a warning naming what was skipped, and it is never
# reported as a pass. `set -e` callers therefore abort on both 1 and 2.
#
# SPDX-License-Identifier: Apache-2.0

post_link_duplicate_check() {
	_pldc_libssl=$1
	_pldc_libcrypto=$2
	_pldc_scope=$3
	_pldc_tool=$4

	if [ ! -f "$_pldc_tool" ]; then
		echo "post-link duplicate check: NOT_RUN — WARNING: skipped duplicate-definition detection on $_pldc_libssl: tool absent ($_pldc_tool)" >&2
		return 2
	fi
	if [ ! -f "$_pldc_libssl" ]; then
		echo "post-link duplicate check: NOT_RUN — WARNING: skipped duplicate-definition detection: artifact absent ($_pldc_libssl)" >&2
		return 2
	fi
	if [ ! -f "$_pldc_libcrypto" ]; then
		echo "post-link duplicate check: NOT_RUN — WARNING: skipped duplicate-definition detection on $_pldc_libssl: paired libcrypto absent ($_pldc_libcrypto)" >&2
		return 2
	fi

	_pldc_rc=0
	case $_pldc_scope in
	split)
		python3 "$_pldc_tool" \
			--libssl "$_pldc_libssl" --libcrypto "$_pldc_libcrypto" \
			--scope split --assertion no-duplicate-definitions || _pldc_rc=$?
		;;
	monolithic)
		python3 "$_pldc_tool" \
			--libssl "$_pldc_libssl" --libcrypto "$_pldc_libcrypto" \
			--scope monolithic --duplicate-baseline recorded \
			--assertion no-duplicate-definitions || _pldc_rc=$?
		;;
	*)
		echo "post-link duplicate check: NOT_RUN — WARNING: skipped duplicate-definition detection on $_pldc_libssl: unknown scope '$_pldc_scope'" >&2
		return 2
		;;
	esac

	case $_pldc_rc in
	0)
		echo "post-link duplicate check: PASS ($_pldc_scope) on $_pldc_libssl"
		;;
	1)
		echo "post-link duplicate check: FAIL — duplicate definitions on $_pldc_libssl exceed expectation; see split-artifact-check output above" >&2
		return 1
		;;
	*)
		echo "post-link duplicate check: NOT_RUN — WARNING: split-artifact-check could not inspect $_pldc_libssl (exit $_pldc_rc; missing nm/.symtab/authority?); duplicate definitions were NOT verified and this is not a pass" >&2
		return 2
		;;
	esac
}
