#!/usr/bin/env bash
#
# mayhem/test.sh — RUN this repo's OWN functional test suite (already built by mayhem/build.sh).
# exit 0 = pass. EDIT per repo. PATCH-grade oracle: after an agent patches the source, the grader
# rebuilds (build.sh) then runs this. DELETE this file if the repo has no meaningful tests.
#
# IMPORTANT:
#  * Must assert BEHAVIOR/OUTPUT, not just exit status. The oracle has to check asserted values /
#    golden-output diffs / known-answer results — so a PATCH that "fixes" a bug by making the program
#    exit(0) (or any no-op) FAILS here. Running inputs and checking only "exit 0 / didn't crash" is
#    NOT a functional test (it's trivially reward-hackable) — use the project's real assertion suite.
#  * Do NOT build here — mayhem/build.sh already compiled the test suite (with the project's normal
#    flags). This script only RUNS the pre-built tests and reports counts. If the test runner is
#    missing, that's a build.sh bug — fail loudly rather than silently rebuilding.
#  * REQUIRED OUTPUT — a CTRF (https://ctrf.io) summary so Mayhem/the PATCH grader reads the counts:
#      - writes a CTRF JSON report to ${CTRF_REPORT:-$SRC/ctrf-report.json}, and
#      - prints a one-line `CTRF {...}` marker to stdout (same JSON, compact).
#    Only `results.summary` (with tests/passed/failed/pending/skipped/other) is required.
#    Use the emit_ctrf helper below; it computes tests = passed+failed+skipped and sets the exit
#    code (0 iff failed==0). Map your framework's output to passed/failed/skipped.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${MAYHEM_JOBS:=$(nproc)}"   # build parallelism; env-overridable, falls back to nproc (use -j"$MAYHEM_JOBS")
cd "$SRC"

# emit_ctrf <tool> <passed> <failed> [skipped] [pending] [other]
# Writes a CTRF report (file + stdout `CTRF {...}` marker) and returns non-zero iff failed>0.
emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

# Runs what mayhem/build.sh built with the project's normal flags in build/mayhem-test:
#  * omralgotest / omrutiltest: upstream's gtest suites (AVL tree, hashtable, pool, hook interface).
#  * known-output checks on the Tril compiler and tracegen, the two parsers the fuzz targets reach.
T="$SRC/build/mayhem-test"
ALGO="$T/fvtest/algotest/omralgotest"; UTIL="$T/fvtest/utiltest/omrutiltest"
TRIL="$T/fvtest/tril/tril/tril_compiler"; TRACEGEN="$T/tools/tracegen/tracegen"
for b in "$ALGO" "$UTIL" "$TRIL" "$TRACEGEN"; do
  [ -x "$b" ] || { echo "missing $b — run mayhem/build.sh first" >&2; emit_ctrf omr-tests 0 1; exit 1; }
done
WORK=$(mktemp -d "${TMPDIR:-/tmp}/omr-test.XXXXXX"); trap 'rm -rf "$WORK"' EXIT
passed=0; failed=0
gtest() { # <binary>: add the suite's own PASSED/FAILED counts; a run that reports nothing is a failure
  local out p f; out=$( (cd "$WORK" && "$1") 2>&1 ); echo "$out" | tail -4
  p=$(echo "$out" | sed -n 's/^\[  PASSED  \] \([0-9]*\) test.*/\1/p' | tail -1)
  f=$(echo "$out" | sed -n 's/^\[  FAILED  \] \([0-9]*\) test.*/\1/p' | tail -1)
  if [ -z "$p" ] || [ "$p" -eq 0 ]; then failed=$((failed+1)); else passed=$((passed+p)); failed=$((failed+${f:-0})); fi
}
check() { # <name> <condition...>
  local n="$1"; shift
  if "$@"; then passed=$((passed+1)); echo "PASS $n"; else failed=$((failed+1)); echo "FAIL $n"; fi
}
gtest "$ALGO"
gtest "$UTIL"

# Tril: parse + compile a known program; the printed AST must match the source and compile must succeed.
"$TRIL" "$SRC/fvtest/tril/examples/incordec/incordec.tril" > "$WORK/tril.out" 2>&1
check tril-ast-method grep -q 'method name="incordec" return="Int32" args="Address"' "$WORK/tril.out"
check tril-ast-tree grep -Eq '\) +istore temp="x"$' "$WORK/tril.out"
check tril-ast-dconst grep -q 'dconst 1.000000' "$WORK/tril.out"
check tril-compiles bash -c "! grep -q 'Error compiling trees' '$WORK/tril.out'"

# tracegen: generate the port library's trace header/pdat from its TDF and check known tracepoints.
mkdir -p "$WORK/tdf" && cp "$SRC/port/common/omrport.tdf" "$WORK/tdf/"
"$TRACEGEN" -file "$WORK/tdf/omrport.tdf" > "$WORK/tracegen.out" 2>&1
check tracegen-header grep -q 'define Trc_PRT_mem_omrmem_allocate_memory_Entry(P1, P2) /\* tracepoint name: omrport.333 \*/' "$WORK/tdf/ut_omrport.h"
check tracegen-pdat-assert grep -qx 'omrport.0 12 1 1 N Assert_PRT_true "\* \*\* ASSERTION FAILED \*\* at %s:%d: %s"' "$WORK/tdf/ut_omrport.pdat"
check tracegen-pdat-exe grep -qx 'executable=omrport' "$WORK/tdf/ut_omrport.pdat"

emit_ctrf omr-tests "$passed" "$failed"
